package split

import (
	"io"
	"log"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Diagnose counts effective verdicts only: an expired block lease must not
// inflate the blocked count, and the scope breakdown must say where the live
// blocks came from.
func TestProfileSummaryCountsOnlyEffectiveBlocksByScope(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	p := NewProfile("test-net")
	p.Entries["local.example"] = DomainEntry{
		State: StateBlocked, Evidence: EvidenceInterceptPage, Scope: ScopeLocal,
		Expires: now.Add(time.Hour),
	}
	p.Entries["peer.example"] = DomainEntry{
		State: StateBlocked, Evidence: EvidenceIPRejected, Scope: ScopePeer,
		Expires: now.Add(time.Hour),
	}
	p.Entries["gone.example"] = DomainEntry{
		State: StateBlocked, Evidence: EvidenceTLSStall, Scope: ScopeLocal,
		Expires: now.Add(-time.Hour),
	}
	p.Entries["ok.example"] = DomainEntry{State: StateAllowed, LastOK: now}
	if err := p.Save(filepath.Join(dir, "split-test-net.json")); err != nil {
		t.Fatal(err)
	}

	summary := strings.Join(ProfileSummary(dir), "\n")
	for _, want := range []string{
		"blocked domains: 2, contested: 0",
		"blocked by scope: local=1 peer=1",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary is missing %q\nsummary:\n%s", want, summary)
		}
	}
}

// The tray counts must agree with routing: expired blocks are neither
// counted nor listed.
func TestProxyStatsIgnoreExpiredBlocks(t *testing.T) {
	p := NewProxy("net", t.TempDir(), "127.0.0.1:0", "", "", "", log.New(io.Discard, "", 0))
	now := time.Now()
	p.mu.Lock()
	p.profile.Entries["live.example"] = DomainEntry{
		State: StateBlocked, Evidence: EvidenceInterceptPage, Scope: ScopeLocal,
		Expires: now.Add(time.Hour),
	}
	p.profile.Entries["stale.example"] = DomainEntry{
		State: StateBlocked, Evidence: EvidenceTLSStall, Scope: ScopeLocal,
		Expires: now.Add(-time.Minute),
	}
	p.profile.Entries["ok.example"] = DomainEntry{State: StateAllowed, LastOK: now}
	p.mu.Unlock()

	blocked, contested, allowed := p.Stats()
	if blocked != 1 || contested != 0 || allowed != 1 {
		t.Fatalf("Stats = blocked %d contested %d allowed %d, want 1 0 1", blocked, contested, allowed)
	}
	top := p.TopDomains(10)
	if len(top) != 1 || top[0] != "live.example" {
		t.Fatalf("TopDomains = %v, want [live.example]", top)
	}
}
