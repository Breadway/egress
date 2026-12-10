package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"egress/internal/split"
)

// Set at build time for delivery clients:
//
//	go build -ldflags "-X main.embeddedSocksUser=... -X main.embeddedSocksPass=..."
var (
	embeddedSocksUser string
	embeddedSocksPass string
)

// interceptMarker enables interception from the login autostart without
// rewriting its command line. Removing the file disables it again.
const interceptMarker = "intercept-tls"

// cmdProxy runs the per-user split proxy and, on Windows, its tray.
func cmdProxy(args []string) (err error) {
	if runtime.GOOS != "windows" {
		return errors.New("the split proxy is Windows only; Linux and macOS route blocked destinations with host routes")
	}
	fs := newFlagSet("proxy")
	listen := fs.String("listen", "127.0.0.1:1081", "local CONNECT proxy and PAC address")
	relay := fs.String("relay", "127.0.0.1:1080", "local wstunnel forward to the Aegis SOCKS relay")
	authPath := fs.String("socks-auth", filepath.Join(split.ProfileDir(), "socks-auth"), "file with user:password for the relay")
	userFlag := fs.String("socks-user", "", "relay username (overrides the auth file)")
	passFlag := fs.String("socks-pass", "", "relay password (overrides the auth file)")
	tray := fs.Bool("tray", false, "show the Windows tray icon")
	watchdog := fs.Bool("watchdog", false, "restart the proxy if it exits (used by the login autostart)")
	startRelay := fs.Bool("start-relay", false, "start wstunnel for the Aegis SOCKS relay")
	install := fs.Bool("install", false, "write the per-user autostart entry (Windows)")
	intercept := fs.Bool("intercept", false, "intercept TLS to learn path-specific block pages (requires --install-ca)")
	installCA := fs.Bool("install-ca", false, "install the local interception CA in the machine root store and exit")
	debug := fs.Bool("debug", false, "trace commands and log to a file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	setupLogging(resolveDebug(*debug))
	if *installCA {
		interceptor, err := split.LoadOrCreateInterceptor(split.ProfileDir())
		if err != nil {
			return err
		}
		if err := interceptor.Install(); err != nil {
			return err
		}
		// The marker lets the login autostart pick interception up without
		// rewriting its command line.
		if err := os.WriteFile(filepath.Join(split.ProfileDir(), interceptMarker), []byte("on\n"), 0644); err != nil {
			return err
		}
		fmt.Printf("installed the egress interception CA (%s)\n", interceptor.Fingerprint())
		fmt.Println("restart the browser so it picks up the new root certificate")
		return nil
	}
	interceptEnabled := *intercept
	if !interceptEnabled {
		if _, err := os.Stat(filepath.Join(split.ProfileDir(), interceptMarker)); err == nil {
			interceptEnabled = true
		}
	}
	if *watchdog {
		return runProxyWatchdog(*listen)
	}

	// SSID allowlist: an empty list means any network. When the list is set
	// and this is not one of them, leave the machine direct instead of
	// filtering on a network the owner did not name.
	if !proxyNetworkAllowed() {
		return nil
	}
	// A proxy started at login has no console, so a fatal error would
	// otherwise vanish. Record it where the next report can see it.
	defer func() {
		if err != nil {
			appLogger().Printf("proxy: %v", err)
		}
	}()

	user, pass := resolveSocksAuth(*authPath, *userFlag, *passFlag)
	if *install {
		if user == "" || pass == "" {
			return errors.New("--install needs relay credentials: pass --socks-user and --socks-pass")
		}
		if err := writeSocksAuth(*authPath, user, pass); err != nil {
			return err
		}
		if err := installProxyAutostart(*authPath, *relay); err != nil {
			return err
		}
		fmt.Println("installed per-user autostart")
	}
	if user == "" || pass == "" {
		appLogger().Printf("proxy: no relay credentials; blocked destinations will fail")
	}

	plat := newPlatform()
	iface, gateway, err := plat.DefaultRoute()
	if err != nil {
		appLogger().Printf("proxy: no default route yet (%v)", err)
	}
	network, _ := currentNetwork(iface, gateway)
	p := split.NewProxy(network, split.ProfileDir(), *listen, *relay, user, pass, appLogger())
	if interceptEnabled {
		interceptor, ierr := split.LoadOrCreateInterceptor(split.ProfileDir())
		if ierr != nil {
			appLogger().Printf("proxy: TLS interception disabled: %v", ierr)
		} else if !interceptor.Trusted() {
			appLogger().Printf("proxy: TLS interception CA is not trusted; run `egress proxy --install-ca` as administrator")
		} else {
			p.SetInterceptor(interceptor)
			appLogger().Printf("proxy: TLS interception enabled for non-blocked hosts")
		}
	}
	// The tunnel service query costs a process spawn, so do not repeat it per
	// connection; five seconds is far below the time a tunnel stays down.
	var tunnelChecked time.Time
	var tunnelWas bool
	p.SetTunnelUp(func() bool {
		if time.Since(tunnelChecked) < 5*time.Second {
			return tunnelWas
		}
		tunnelWas = plat.TunnelUp()
		tunnelChecked = time.Now()
		return tunnelWas
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *startRelay {
		// The SOCKS relay is the fallback path, not the tunnel. A machine whose
		// tunneler cannot start (the Visual C++ runtime is the usual reason)
		// used to exit here, which failed the whole install and parked it, even
		// though the WireGuard relay leg is now served in-process and needs no
		// external binary. Serve without the fallback and say so.
		stopRelay, relErr := startSocksRelay(ctx, *relay)
		if relErr != nil {
			appLogger().Printf("proxy: relay unavailable, continuing without it: %v", relErr)
		} else {
			defer stopRelay()
		}
	}

	if *tray {
		// The tray is decoration. Serving must not depend on it: creating the
		// icon can fail in an elevated or session-0 context, and when it took
		// the process down with it the machine lost its proxy entirely
		// (EGRESS-102).
		go func() {
			if err := runTray(ctx, p); err != nil && ctx.Err() == nil {
				appLogger().Printf("proxy: tray unavailable: %v", err)
			}
		}()
	}
	appLogger().Printf("proxy: serving PAC and CONNECT on %s", *listen)
	return p.Serve(ctx)
}

func resolveSocksAuth(path, user, pass string) (string, string) {
	// Explicit flags win: `proxy --install` passes a fresh pair.
	if user != "" && pass != "" {
		return user, pass
	}
	// The file on disk is the device's own credential. It is written at
	// install and must survive updates, whose generic builds embed only a
	// bootstrap pair. Preferring the embedded values here would silently
	// replace a device credential on every auto-update.
	if u, p, ok := readAuthFile(path); ok {
		return u, p
	}
	return embeddedSocksUser, embeddedSocksPass
}

// readAuthFile returns the first user:password line, if the file is readable.
func readAuthFile(path string) (string, string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if u, p, ok := strings.Cut(line, ":"); ok {
			return u, p, true
		}
	}
	return "", "", false
}

// runProxyWatchdog keeps the per-user proxy alive. Without it a crash leaves
// the PAC pointing at a dead port until the next login, which looks like "the
// internet is broken" while the tray is gone.
func runProxyWatchdog(listen string) error {
	stop := filepath.Join(split.ProxyDir(), "proxy-stop")
	_ = os.Remove(stop)
	for {
		// Do not race an existing proxy for the port.
		for portOpen(listen) {
			time.Sleep(2 * time.Second)
			if fileExists(stop) {
				return nil
			}
		}
		args := withoutFlag(os.Args[1:], "--watchdog")
		cmd := exec.Command(os.Args[0], args...)
		cmd.SysProcAttr = hiddenWindow()
		_ = cmd.Start()
		err := cmd.Wait()
		if fileExists(stop) {
			return nil
		}
		appLogger().Printf("proxy: exited (%v); restarting in 2s", err)
		time.Sleep(2 * time.Second)
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func withoutFlag(args []string, drop string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a == drop {
			continue
		}
		out = append(out, a)
	}
	return out
}

func portOpen(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// startSocksRelay runs the embedded wstunnel client for the SOCKS relay. It is
// the same binary and TLS path as the WireGuard fallback, only a different
// remote mapping.
func startSocksRelay(ctx context.Context, relayAddr string) (func(), error) {
	path, err := findWstunnel()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, "client",
		"--http-upgrade-path-prefix", "socks",
		"--dns-resolver", "dns://"+dohListenAddr,
		"--dns-resolver-prefer-ipv4",
		"--tls-verify-certificate",
		"-L", "tcp://"+relayAddr+":127.0.0.1:7109",
		"wss://"+dohHost,
	)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}, nil
}

func writeSocksAuth(path, user, pass string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(user+":"+pass+"\n"), 0600)
}
