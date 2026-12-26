package egress

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"egress/internal/split"
)

// interceptListen is the loopback proxy the browser points at when TLS
// interception is enabled on Linux. The Windows proxy uses its own port.
const interceptListen = "127.0.0.1:1081"

// cmdIntercept installs or inspects the local interception CA. On Linux the
// supervisor starts the proxy itself when the marker is present; on Windows the
// per-user proxy reads the same marker.
func cmdIntercept(args []string) error {
	fs := newFlagSet("intercept")
	installCA := fs.Bool("install-ca", false, "install the local interception CA and enable the local proxy")
	removeCA := fs.Bool("remove-ca", false, "disable interception, untrust the CA and delete its key")
	status := fs.Bool("status", false, "report the CA fingerprint, trust and marker")
	debug := fs.Bool("debug", false, "trace")
	if err := fs.Parse(args); err != nil {
		return err
	}
	setupLogging(resolveDebug(*debug))
	if !*installCA && !*removeCA && !*status {
		return errors.New("usage: egress intercept --install-ca | --remove-ca | --status")
	}
	if *removeCA {
		if err := newPlatform().RequirePrivilege(); err != nil {
			return err
		}
		if err := removeInterception(); err != nil {
			return err
		}
		fmt.Println("removed the interception CA; restart the egress service or proxy, and the browser")
		return nil
	}
	interceptor, err := split.LoadOrCreateInterceptor(split.ProfileDir())
	if err != nil {
		return err
	}
	if *installCA {
		if err := interceptor.Install(); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(split.ProfileDir(), interceptMarker), []byte("on\n"), 0644); err != nil {
			return err
		}
		fmt.Printf("installed interception CA %s\n", interceptor.Fingerprint())
		fmt.Printf("restart the egress service, then point the browser proxy at %s\n", interceptListen)
		return nil
	}
	_, markerErr := os.Stat(filepath.Join(split.ProfileDir(), interceptMarker))
	fmt.Printf("CA fingerprint: %s\ntrusted: %v\nenabled: %v\nproxy: %s\n",
		interceptor.Fingerprint(), interceptor.Trusted(), markerErr == nil, interceptListen)
	return nil
}

// removeInterception turns interception off and takes its CA out of the trust
// stores.
func removeInterception() error {
	err := os.Remove(filepath.Join(split.ProfileDir(), interceptMarker))
	if os.IsNotExist(err) {
		err = nil
	}
	return errors.Join(err, split.RemoveInterceptionCA(split.ProfileDir()))
}

func interceptMarkerEnabled() bool {
	_, err := os.Stat(filepath.Join(split.ProfileDir(), interceptMarker))
	return err == nil
}

// startLinuxIntercept runs the local CONNECT proxy inside the supervisor so a
// path or category block can be seen. A detected block calls MarkBlocked on the
// controller, which adds the host routes before the retry.
func startLinuxIntercept(ctx context.Context, splitter *split.Controller, network string) {
	if runtime.GOOS != "linux" {
		return
	}
	interceptor, err := split.LoadOrCreateInterceptor(split.ProfileDir())
	if err != nil {
		appLogger().Printf("intercept: unavailable: %v", err)
		return
	}
	if !interceptor.Trusted() {
		appLogger().Printf("intercept: CA is not trusted; run `egress intercept --install-ca` as root")
		return
	}
	proxy := split.NewProxy(network, split.ProfileDir(), interceptListen, "", "", "", appLogger())
	// On Linux the blocked destination is carried by the WireGuard route, so a
	// direct dial is the tunnel path once MarkBlocked has added the route.
	proxy.SetTunnelUp(func() bool { return newPlatform().TunnelUp() })
	proxy.SetInterceptor(interceptor)
	proxy.SetBlockCallback(func(obs split.BlockObservation) {
		// The path stays in the proxy. Only the host and its evidence reach
		// the controller and the routing table.
		splitter.MarkBlocked(obs.Host, obs.Evidence)
	})
	go func() {
		if err := proxy.Serve(ctx); err != nil && ctx.Err() == nil {
			appLogger().Printf("intercept: %v", err)
		}
	}()
	appLogger().Printf("intercept: proxy on %s, PAC http://%s/proxy.pac", interceptListen, interceptListen)
}
