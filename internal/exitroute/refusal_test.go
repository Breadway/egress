package exitroute

import (
	"context"
	"testing"
	"time"
)

func TestCloudRefusalPrefersAnExitThatIsServed(t *testing.T) {
	now := time.Now()
	fresh := map[string]int64{"k1": now.Unix()}
	for _, tc := range []struct {
		name  string
		cloud ProbeResult
		exit  ProbeResult
		want  string
	}{
		{"exit gets the page", ProbeResult{Handshake: true, Status: 403}, ProbeResult{Handshake: true, Status: 200}, SiteExit},
		{"rate limited in the cloud", ProbeResult{Handshake: true, Status: 429}, ProbeResult{Handshake: true, Status: 200}, SiteExit},
		{"refused everywhere", ProbeResult{Handshake: true, Status: 403}, ProbeResult{Handshake: true, Status: 403}, SiteCloud},
		{"exit is down", ProbeResult{Handshake: true, Status: 403}, ProbeResult{}, SiteCloud},
		{"cloud serves it", ProbeResult{Handshake: true, Status: 200}, ProbeResult{Handshake: true, Status: 200}, SiteCloud},
		{"incomplete certificate chain", ProbeResult{Untrusted: true}, ProbeResult{Untrusted: true}, SiteCloud},
		{"intercepted at the exit", ProbeResult{}, ProbeResult{Untrusted: true}, SiteUnserved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, Exit{ID: "hestia", PubKey: "k1", Enabled: true})
			h.l.probeFn = func(_ context.Context, _, _ string, mark int) ProbeResult {
				if mark == CloudMark {
					return tc.cloud
				}
				return tc.exit
			}
			r := resolved{domain: "a.example", ips: []string{"151.101.1.1"}, prefixes: []string{"151.101.1.0/24"}, cloud: tc.cloud}
			site := h.l.decide(context.Background(), r, fresh, now)
			if site.State != tc.want {
				t.Fatalf("state = %s, want %s", site.State, tc.want)
			}
			if got := h.l.state.Assignments["151.101.1.0/24"] == "hestia"; got != (tc.want == SiteExit) {
				t.Fatalf("assigned to the exit = %v", got)
			}
		})
	}
}
