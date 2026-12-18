package egress

import (
	"context"
	"io"
	"log"
	"net"
	"testing"

	"egress/internal/split"
)

func TestClassifySite(t *testing.T) {
	cases := []struct {
		name      string
		servedBy  string
		exitLabel string
		peerExit  bool
		via       string
		label     string
		cloud     bool
	}{
		{"direct exit without servedBy", "", "Charon", false, "cloud", "Charon", true},
		{"direct exit with servedBy", "Charon", "Charon", false, "cloud", "Charon", true},
		{"friend exit", "Xavier", "Xavier", true, "friend", "Xavier", false},
		{"cloud relay", "", "", false, "cloud", "Cloud relay", true},
		{"aegis name", "aegis", "", false, "cloud", "Cloud relay", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			via, label, cloud := classifySite(tc.servedBy, tc.exitLabel, tc.peerExit)
			if via != tc.via || label != tc.label || cloud != tc.cloud {
				t.Fatalf("classifySite(%q, %q, %v) = (%q, %q, %v), want (%q, %q, %v)",
					tc.servedBy, tc.exitLabel, tc.peerExit, via, label, cloud, tc.via, tc.label, tc.cloud)
			}
		})
	}
}

// The Protection screen must carry the verdict scope and evidence, so a
// locally seen block is distinguishable from a peer report.
func TestProtectionCarriesScopeAndEvidence(t *testing.T) {
	splitter := split.NewTestController(t.TempDir(), "net-test", "wlan0", nil, log.New(io.Discard, "", 0))
	t.Cleanup(splitter.WaitProbesForTest)
	splitter.SetResolveForTest(func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.IPv4(198, 51, 100, 10)}, nil
	})
	splitter.MarkBlocked("blocked.example", "tls-stall")

	sources := newGUISources(context.Background(), nil, nil, splitter, nil, nil, nil, nil, nil)
	protection := sources.Protection()
	if len(protection.Sites) != 1 {
		t.Fatalf("sites = %+v, want one blocked site", protection.Sites)
	}
	site := protection.Sites[0]
	if site.Domain != "blocked.example" || site.Scope != "local" || site.Evidence != "tls-stall" {
		t.Fatalf("site = %+v, want blocked.example with local scope and tls-stall evidence", site)
	}
}
