package health

import (
	"context"
	"egress/internal/core"
	"egress/internal/logx"
	"egress/internal/platform"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func CheckLocalDNS() error {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "udp", core.DoHListenAddr)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	addrs, err := resolver.LookupIP(ctx, "ip4", "example.com")
	if err != nil {
		return err
	}
	if len(addrs) == 0 {
		return errors.New("no addresses returned")
	}
	return nil
}

// exitCheckAttempts bounds how many times the exit lookup retries, and
// exitCheckBackoff spaces the attempts. One blip of a third-party checker
// must not destroy an otherwise working install.
const (
	exitCheckAttempts = 3
	exitCheckBackoff  = 2 * time.Second
)

// ExitUnverifiedPrefix marks an Exit value where the checker was
// unreachable: the address is unknown, not wrong. verifyAll warns instead
// of failing, and grade stays partial instead of rolling back.
const ExitUnverifiedPrefix = "unverified: "

func checkExitIPOnce(timeout time.Duration) (string, error) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 8 * time.Second}
			return d.DialContext(ctx, "tcp4", addr)
		},
	}
	client := &http.Client{Transport: transport, Timeout: timeout}

	req, err := http.NewRequest(http.MethodGet, "https://api.ipify.org", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "text/plain")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("exit check returned %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

// checkExitIP asks the checker for the exit address, retrying transient
// failures. A wrong answer is returned as-is (fatal); an unreachable
// checker is an error the caller downgrades to unverified.
func checkExitIP() (string, error) {
	var err error
	var ip string
	for attempt := 0; attempt < exitCheckAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(exitCheckBackoff)
		}
		if ip, err = checkExitIPOnce(10 * time.Second); err == nil {
			return ip, nil
		}
		logx.Debugf("exit check attempt %d failed: %v", attempt+1, err)
	}
	return "", err
}

// Tunnel convergence budget. On a network where UDP is blocked the supervisor
// needs one failed probe and a relay handshake before the tunnel address
// answers, which was measured at about 26 seconds. Verification used to probe
// once immediately after the service started, so it failed and rolled back an
// install that would have come up fine, destroying the only working path.
// A bounded wait is cheap next to that.
const (
	TunnelConvergeWindow = 60 * time.Second
	TunnelConvergePoll   = 2 * time.Second
)

// Results holds one install verification as data, so the CLI output and
// the phone-home report describe the same run.
type Results struct {
	DNS    string `json:"dns,omitempty"`    // error text, empty when ok
	Tunnel string `json:"tunnel,omitempty"` // "up", "down", or "skipped"
	Probe  string `json:"probe,omitempty"`  // "ok", "failed", or "skipped"
	Exit   string `json:"exit,omitempty"`   // exit IP, error text, or skipped ("")
	// Supervisor holds the error when the boot service is not our live
	// supervisor, even if something else answers on the DNS port.
	Supervisor string `json:"supervisor,omitempty"`
	// Split reports the relay tunnel verdict. It is downgraded when the
	// browser half is known to be unconfigured, so it can never read ok on a
	// run that failed before the per-user setup. Empty when the platform has
	// no split client to check.
	Split string `json:"split,omitempty"`
	// Browser reports the Windows per-user client setup separately from the
	// relay tunnel. A failed install can leave the tunnel up while the browser
	// half never ran, which is how a report said "split: ok" on a device whose
	// browser was not protected. Empty when the platform has nothing to set up.
	Browser string `json:"browser,omitempty"`
}

// BrowserNotConfigured is the browser verdict for a Windows run whose per-user
// client setup never ran. It names the recovery because that is the only thing
// the reader of a parked install report needs.
const BrowserNotConfigured = "not configured; run `egress enable` as administrator to apply the Windows client setup"

// DescribeBrowserPath records the Windows per-user client setup on a run that
// attempted it. applicable is false outside a Windows split install, where
// there is no browser half. It never touches Split: the relay tunnel and the
// browser path fail independently and the report has to say which one did.
func DescribeBrowserPath(r Results, applicable, configured bool, err error) Results {
	if !applicable {
		return r
	}
	switch {
	case err != nil:
		r.Browser = fmt.Sprintf("%v; run `egress enable` as administrator to retry the Windows client setup", err)
	case configured:
		r.Browser = "ok"
	default:
		r.Browser = BrowserNotConfigured
	}
	// A down browser path must not leave the split verdict reading ok just
	// because the relay tunnel is up: that single word is what made a support
	// report say everything worked while the browser was unprotected.
	if r.Browser != "ok" && r.Split == "ok" {
		r.Split = "relay tunnel is up; browser path is not configured"
	}
	return r
}

// describeSplit adds the Windows split client's state to a result set. It is
// deliberately not part of runChecks: install verifies before split setup has
// run, so a split probe there would fail every fresh install.
// DescribeSplit judges the relay tunnel only. The per-user proxy and PAC are
// retired: blocked destinations are routed into WireGuard, so a running relay
// tunnel is what "split works" now means. The Windows client setup is reported
// separately in Browser, because a run can fail before it and leave the tunnel
// up while the browser path is unconfigured.
func DescribeSplit(r Results, tcfg core.TunnelConfig) Results {
	if !tcfg.Split {
		return r
	}
	switch r.Tunnel {
	case "up":
		r.Split = "ok"
	case "skipped":
		r.Split = ""
	default:
		r.Split = "the relay tunnel is down"
	}
	return r
}

func RunChecks(p platform.Interface, tcfg core.TunnelConfig) Results {
	var r Results
	if err := CheckLocalDNS(); err != nil {
		r.DNS = err.Error()
	}
	if err := CheckSupervisorLive(p, 0); err != nil {
		r.Supervisor = err.Error()
	}
	if tcfg.PrivateKey == "" {
		r.Tunnel = "skipped"
		r.Probe = "skipped"
		return r
	}
	refreshTunnel(&r, p, tcfg)
	return r
}

// refreshTunnel rereads the tunnel-derived fields without repeating the DNS
// and supervisor checks, so a convergence wait only pays for what can still
// change.
func refreshTunnel(r *Results, p platform.Interface, tcfg core.TunnelConfig) {
	if tcfg.PrivateKey == "" {
		r.Tunnel = "skipped"
		r.Probe = "skipped"
		return
	}
	if p.TunnelUp() {
		r.Tunnel = "up"
	} else {
		r.Tunnel = "down"
	}
	if p.Ping(core.AegisTunnelIP) {
		r.Probe = "ok"
	} else {
		r.Probe = "failed"
	}
	// Split is the only mode: ordinary traffic stays on the physical link, so
	// the public exit address is not Aegis and is not checked.
	r.Exit = "split"
}

// tunnelUnsettled reports whether a retry could still change the outcome. A
// failed supervisor or DNS check is a real failure and must not be waited on.
func tunnelUnsettled(r Results) bool {
	if r.DNS != "" || r.Supervisor != "" {
		return false
	}
	if r.Tunnel == "down" {
		return true
	}
	// In split mode a ping failure is only a warning: some networks drop ICMP
	// at the exit, and the tunnel handshake is the authority there.
	return r.Probe == "failed" && r.Exit != "split"
}

// convergeTunnel re-runs the tunnel and probe checks until they settle or the
// window expires. refresh is injected so the loop is testable without a live
// platform. A zero window means a single check, the old behaviour.
func convergeTunnel(r Results, window, poll time.Duration, refresh func(*Results)) Results {
	if window <= 0 || poll <= 0 || !tunnelUnsettled(r) {
		return r
	}
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		time.Sleep(poll)
		refresh(&r)
		if !tunnelUnsettled(r) {
			return r
		}
	}
	return r
}

// grade maps check results to the status the admin UI shows.
func (r Results) Grade() string {
	// DNS answering while our supervisor is down means a foreign process
	// holds the port: never report that as healthy.
	if r.DNS != "" || r.Supervisor != "" {
		return "failed"
	}
	if r.Split != "" && r.Split != "ok" {
		return "failed"
	}
	// A parked install can have an up tunnel and an unconfigured browser, which
	// used to grade functional. Never report a browser path that is not set up
	// as healthy.
	if r.Browser != "" && r.Browser != "ok" {
		return "failed"
	}
	if (r.Tunnel == "up" || r.Tunnel == "skipped") &&
		(r.Probe == "ok" || r.Probe == "skipped") &&
		(r.Exit == "" || r.Exit == core.AegisIPv4 || r.Exit == "split") {
		return "functional"
	}
	return "partial"
}

func (r Results) failed() bool {
	if r.DNS != "" {
		return true
	}
	return r.Grade() != "functional"
}

func VerifyAll(p platform.Interface, tcfg core.TunnelConfig, checkSplit bool) error {
	return VerifyAllWithin(p, tcfg, checkSplit, 0)
}

// VerifyAllWithin is VerifyAll with a bounded window for the tunnel and probe
// to converge, used by install where the WebSocket fallback is still coming
// up. A zero window keeps the immediate behaviour.
// shouldConverge reports whether waiting can still change the outcome. A
// --no-tunnel install never starts WireGuard, so a down tunnel is expected
// there and waiting would only burn the full window; the exception is a
// Windows split install, whose relay tunnel is still expected to come up.
func shouldConverge(r Results, tcfg core.TunnelConfig, goos string) bool {
	if tcfg.NoTunnel && !(goos == "windows" && tcfg.Split) {
		return false
	}
	return tunnelUnsettled(r)
}

func VerifyAllWithin(p platform.Interface, tcfg core.TunnelConfig, checkSplit bool, window time.Duration) error {
	r := RunChecks(p, tcfg)
	if window > 0 && shouldConverge(r, tcfg, runtime.GOOS) {
		fmt.Printf("[wait] %s is not reachable yet; waiting up to %s for the tunnel to converge\n",
			core.AegisTunnelIP, window)
		r = convergeTunnel(r, window, TunnelConvergePoll, func(r *Results) {
			refreshTunnel(r, p, tcfg)
		})
	}
	if checkSplit {
		r = DescribeSplit(r, tcfg)
	}
	failed := false

	if r.DNS != "" {
		fmt.Printf("[FAIL] dns through %s: %v\n", core.DoHListenAddr, r.DNS)
		failed = true
	} else {
		fmt.Printf("[ok]   dns through %s\n", core.DoHListenAddr)
	}

	if r.Supervisor != "" {
		fmt.Printf("[FAIL] supervisor: %v\n", r.Supervisor)
		failed = true
	} else {
		fmt.Println("[ok]   supervisor is ours and running")
	}

	if checkSplit && r.Split != "" {
		if r.Split == "ok" {
			fmt.Println("[ok]   split routing: relay tunnel is up")
		} else {
			fmt.Printf("[FAIL] split client: %s\n", r.Split)
			failed = true
		}
	}

	if r.Browser != "" {
		if r.Browser == "ok" {
			fmt.Println("[ok]   browser path: Windows client setup is applied")
		} else {
			fmt.Printf("[FAIL] browser path: %s\n", r.Browser)
			failed = true
		}
	}

	if tcfg.PrivateKey != "" && !tcfg.NoTunnel {
		if r.Tunnel == "up" {
			fmt.Println("[ok]   wireguard tunnel is up")
		} else {
			fmt.Println("[FAIL] wireguard tunnel is down")
			failed = true
		}

		if r.Probe == "ok" {
			fmt.Printf("[ok]   %s answers through the tunnel\n", core.AegisTunnelIP)
		} else if tcfg.Split {
			// A split client only routes learned destinations into the tunnel,
			// and some networks drop ICMP at the exit. A fresh handshake and
			// moving counters prove the tunnel carries traffic; failing here
			// said "broken" on a device that was working.
			fmt.Printf("[warn] %s did not answer a ping; the tunnel handshake is the authority for split mode\n",
				core.AegisTunnelIP)
		} else {
			fmt.Printf("[FAIL] %s does not answer through the tunnel\n", core.AegisTunnelIP)
			failed = true
		}

		switch {
		case tcfg.Split && r.Exit == "split":
			fmt.Println("[ok]   split routing: only learned-blocked destinations use the tunnel")
		case r.Exit == core.AegisIPv4:
			fmt.Printf("[ok]   exit address is %s\n", r.Exit)
		case r.Exit == "":
			fmt.Printf("[FAIL] exit address: no result\n")
			failed = true
		case strings.HasPrefix(r.Exit, ExitUnverifiedPrefix):
			fmt.Printf("[warn] exit address %s; tunnel and probe passed so keeping the install\n",
				strings.TrimPrefix(r.Exit, ExitUnverifiedPrefix))
		default:
			fmt.Printf("[FAIL] exit address: %s\n", r.Exit)
			failed = true
		}
	}

	if failed {
		return errors.New("verification failed")
	}
	return nil
}

// CheckSystemDNS resolves through /etc/resolv.conf, which is what every other
// program on the machine uses. The egress listener can be healthy while this
// path is not: Tailscale's MagicDNS once took the file over and stopped
// answering, and a scan failed with a resolv.conf it should not have trusted.
// The CLI reports this; egress's own lookups no longer depend on it.
func CheckSystemDNS() error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if _, err := net.DefaultResolver.LookupHost(ctx, "example.com"); err != nil {
		if servers := resolvServers(); servers != "" {
			hint := ""
			if tailscaleDNSEnabled() {
				hint = "; Tailscale MagicDNS is enabled, run `tailscale set --accept-dns=false` so egress can own DNS"
			}
			return fmt.Errorf("%v (resolv.conf: %s%s)", err, servers, hint)
		}
		return err
	}
	return nil
}

func tailscaleDNSEnabled() bool {
	out, err := exec.Command("tailscale", "dns", "status").Output()
	return err == nil && strings.Contains(string(out), "Tailscale DNS: enabled")
}

// resolvServers returns the nameserver lines for the error message. Empty when
// the platform has no resolv.conf.
func resolvServers() string {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	var servers []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			servers = append(servers, fields[1])
		}
	}
	return strings.Join(servers, ", ")
}
