package split

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestController(t *testing.T, network, iface string) (*Controller, *RouteManager, *[]string) {
	t.Helper()
	dir := t.TempDir()
	var callsMu sync.Mutex
	var calls []string
	rm := &RouteManager{
		dev:    "wg0",
		log:    log.New(io.Discard, "", 0),
		routes: map[string]time.Time{},
		run: func(args ...string) error {
			callsMu.Lock()
			calls = append(calls, strings.Join(args, " "))
			callsMu.Unlock()
			return nil
		},
	}
	c := newControllerWithHooks(dir, network, iface, rm, log.New(io.Discard, "", 0), func(context.Context) []splitProtocolReport {
		return nil
	})
	c.probeFn = func(ctx context.Context, domain string, opts ProbeOptions) ProbeResult {
		return ProbeResult{Domain: domain, State: StateAllowed}
	}
	t.Cleanup(func() {
		c.probeWG.Wait()
	})
	return c, rm, &calls
}

// TestShareableBlocksExcludesExpiredAndNonLocal verifies EGRESS-326:
// expired local block verdicts and non-local hints must not be selected for
// startup split-report replay.
func TestShareableBlocksExcludesExpiredAndNonLocal(t *testing.T) {
	now := time.Now()
	p := NewProfile("net")
	p.Entries["live.example"] = DomainEntry{
		State:    StateBlocked,
		Evidence: EvidenceIPRejected,
		Scope:    ScopeLocal,
		Expires:  now.Add(time.Hour),
	}
	p.Entries["expired.example"] = DomainEntry{
		State:    StateBlocked,
		Evidence: Evidence(EvidenceInterceptPage + ":fortigate"),
		Scope:    ScopeLocal,
		Expires:  now.Add(-time.Minute),
	}
	p.Entries["peer.example"] = DomainEntry{
		State:    StateBlocked,
		Evidence: EvidenceIPRejected,
		Scope:    ScopePeer,
		Expires:  now.Add(time.Hour),
	}

	got := shareableBlocks(p, Overrides{}, now)
	if len(got) != 1 || got[0].domain != "live.example" {
		t.Fatalf("shareableBlocks = %+v, want only live.example", got)
	}

	// Verify shareKnownBlocks only uploads live.example.
	var mu sync.Mutex
	var reported []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rep splitReport
		if err := json.NewDecoder(r.Body).Decode(&rep); err == nil {
			mu.Lock()
			for _, d := range rep.Domains {
				reported = append(reported, d.Domain)
			}
			mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, _, _ := newTestController(t, "net", "wlan0")
	c.mu.Lock()
	c.profile = p
	c.mu.Unlock()
	c.reporter.reportURL = srv.URL

	c.shareKnownBlocks(context.Background())
	mu.Lock()
	defer mu.Unlock()
	if len(reported) != 1 || reported[0] != "live.example" {
		t.Fatalf("startup replay sent %v, want only [live.example]", reported)
	}
}

// TestShareReportsOptOutStopsQueueAndMultiBatchReplay verifies EGRESS-327:
// disabling sharing clears queued observations, prevents flush from sending,
// stops multi-batch startup replay mid-flight, and keeps read-only feed refresh working.
func TestShareReportsOptOutStopsQueueAndMultiBatchReplay(t *testing.T) {
	t.Run("nonempty queue discarded on opt-out", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		c, _, _ := newTestController(t, "net-a", "wlan0")
		c.reporter.reportURL = srv.URL
		c.reporter.Report("queued1.example", EvidenceIPRejected)
		c.reporter.Report("queued2.example", EvidenceCertSubstitution)
		c.reporter.SetProtocols([]splitProtocolReport{{Protocol: "udp", State: "blocked", Evidence: "timeout"}})
		if c.reporter.pending() != 2 {
			t.Fatalf("pending = %d, want 2", c.reporter.pending())
		}

		c.SetShareReports(false)
		if c.reporter.pending() != 0 {
			t.Fatalf("pending after opt-out = %d, want 0", c.reporter.pending())
		}
		if err := c.reporter.flush(context.Background()); err != nil {
			t.Fatalf("flush error: %v", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("report server hit %d times after opt-out, want 0", hits.Load())
		}
	})

	t.Run("multi-batch startup replay stops after opt-out", func(t *testing.T) {
		oldDelay := shareBatchDelay
		shareBatchDelay = time.Millisecond
		defer func() { shareBatchDelay = oldDelay }()

		c, _, _ := newTestController(t, "net-a", "wlan0")
		now := time.Now()
		c.mu.Lock()
		for i := 0; i < splitReportBatch+7; i++ {
			dom := fmt.Sprintf("site-%02d.example", i)
			c.profile.Entries[dom] = DomainEntry{
				State:    StateBlocked,
				Evidence: EvidenceIPRejected,
				Scope:    ScopeLocal,
				Expires:  now.Add(time.Hour),
			}
		}
		c.mu.Unlock()

		var batches atomic.Int32
		var sentCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var rep splitReport
			_ = json.NewDecoder(r.Body).Decode(&rep)
			batches.Add(1)
			sentCount.Add(int32(len(rep.Domains)))
			// User turns off sharing right after the first batch arrives.
			c.SetShareReports(false)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()
		c.reporter.reportURL = srv.URL

		c.shareKnownBlocks(context.Background())
		if batches.Load() != 1 {
			t.Fatalf("batches sent = %d, want 1 (batch 2 must not run after opt-out)", batches.Load())
		}
		if sentCount.Load() != splitReportBatch {
			t.Fatalf("domains sent = %d, want %d", sentCount.Load(), splitReportBatch)
		}
		if c.reporter.pending() != 0 {
			t.Fatalf("pending after opt-out = %d, want 0", c.reporter.pending())
		}
	})

	t.Run("read-only feed refresh keeps working when sharing is off", func(t *testing.T) {
		seedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(feedResponse{
				Version: 2,
				Domains: []feedDomain{{Domain: "peer-hint.example", ServedBy: "hestia"}},
			})
		}))
		defer seedSrv.Close()

		c, _, _ := newTestController(t, "net-a", "wlan0")
		c.reporter.seedURL = seedSrv.URL
		c.SetShareReports(false)

		if err := c.reporter.fetchFeed(context.Background()); err != nil {
			t.Fatalf("fetchFeed failed while sharing disabled: %v", err)
		}
		c.mu.Lock()
		entry, ok := c.profile.Entries["peer-hint.example"]
		c.mu.Unlock()
		if !ok || entry.ServedBy != "hestia" {
			t.Fatalf("feed hint not merged while sharing disabled: ok=%v entry=%+v", ok, entry)
		}
	})
}

// TestSwitchSeparatesQueuedReportsAndFencesAck verifies EGRESS-323:
// observations queued on netA keep netA's NetworkID/aliases even when flushed
// after switching to netB, and an in-flight flush ack for netA does not
// delete netB's queued observations or protocol dirty flag.
func TestSwitchSeparatesQueuedReportsAndFencesAck(t *testing.T) {
	inFlightStarted := make(chan struct{})
	releaseInFlight := make(chan struct{})
	var mu sync.Mutex
	var reports []splitReport
	var once sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rep splitReport
		if err := json.NewDecoder(r.Body).Decode(&rep); err == nil {
			mu.Lock()
			reports = append(reports, rep)
			mu.Unlock()
		}
		once.Do(func() {
			close(inFlightStarted)
			<-releaseInFlight
		})
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, _, _ := newTestController(t, "net-a", "wlan0")
	c.reporter.reportURL = srv.URL
	c.SwitchNetwork("net-a", "wlan0", []string{"alias-a"})
	c.reporter.Report("shared-domain.example", EvidenceIPRejected)
	c.reporter.SetProtocols([]splitProtocolReport{{Protocol: "udp", State: "blocked", Evidence: "a"}})

	flushDone := make(chan error, 1)
	go func() {
		flushDone <- c.reporter.flush(context.Background())
	}()

	<-inFlightStarted

	// Switch to net-b while net-a's flush is in flight, and queue the same
	// domain plus protocol report on net-b.
	c.SwitchNetwork("net-b", "wlan0", []string{"alias-b"})
	c.reporter.Report("shared-domain.example", EvidenceCertSubstitution)
	c.reporter.Report("only-b.example", EvidenceIPRejected)
	c.reporter.SetProtocols([]splitProtocolReport{{Protocol: "udp", State: "ok", Evidence: "b"}})

	close(releaseInFlight)
	if err := <-flushDone; err != nil {
		t.Fatalf("first flush failed: %v", err)
	}

	// net-b's queue must still hold both domains (not deleted by net-a's ack).
	if got := c.reporter.pendingFor("net-b"); got != 2 {
		t.Fatalf("net-b pending after net-a ack = %d, want 2", got)
	}

	// Flush net-b now.
	if err := c.reporter.flush(context.Background()); err != nil {
		t.Fatalf("second flush failed: %v", err)
	}
	if c.reporter.pending() != 0 {
		t.Fatalf("remaining pending = %d, want 0", c.reporter.pending())
	}

	func() {
		mu.Lock()
		defer mu.Unlock()
		if len(reports) != 2 {
			t.Fatalf("got %d reports, want 2: %+v", len(reports), reports)
		}
		r0, r1 := reports[0], reports[1]
		if r0.NetworkID != NetworkID("net-a") {
			t.Errorf("report 0 NetworkID = %q, want net-a (%q)", r0.NetworkID, NetworkID("net-a"))
		}
		if len(r0.Aliases) != 1 || r0.Aliases[0] != NetworkID("alias-a") {
			t.Errorf("report 0 aliases = %v, want [%s]", r0.Aliases, NetworkID("alias-a"))
		}
		if len(r0.Domains) != 1 || r0.Domains[0].Domain != "shared-domain.example" {
			t.Errorf("report 0 domains = %+v", r0.Domains)
		}

		if r1.NetworkID != NetworkID("net-b") {
			t.Errorf("report 1 NetworkID = %q, want net-b (%q)", r1.NetworkID, NetworkID("net-b"))
		}
		if len(r1.Aliases) != 1 || r1.Aliases[0] != NetworkID("alias-b") {
			t.Errorf("report 1 aliases = %v, want [%s]", r1.Aliases, NetworkID("alias-b"))
		}
		if len(r1.Domains) != 2 {
			t.Errorf("report 1 domains = %+v, want 2 domains", r1.Domains)
		}
		if len(r1.Protocols) != 1 || r1.Protocols[0].State != "ok" {
			t.Errorf("report 1 protocols = %+v, want net-b's ok state (clobbered by net-a ack?)", r1.Protocols)
		}
		reports = nil
	}()

	// Also verify queuing on net-a then switching BEFORE flush labels net-a's
	// observations with net-a, never net-b.
	c.SwitchNetwork("net-a2", "wlan0", nil)
	c.reporter.Report("before-switch.example", EvidenceIPRejected)
	c.SwitchNetwork("net-b2", "wlan0", nil)
	c.reporter.Report("after-switch.example", EvidenceIPRejected)
	if err := c.reporter.flush(context.Background()); err != nil {
		t.Fatalf("post-switch flush failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reports) != 2 {
		t.Fatalf("post-switch reports = %d, want 2: %+v", len(reports), reports)
	}
	if reports[0].NetworkID != NetworkID("net-a2") || reports[0].Domains[0].Domain != "before-switch.example" {
		t.Errorf("report 0 mislabeled: %+v", reports[0])
	}
	if reports[1].NetworkID != NetworkID("net-b2") || reports[1].Domains[0].Domain != "after-switch.example" {
		t.Errorf("report 1 mislabeled: %+v", reports[1])
	}
}

// TestStaleFeedResponseRejectedAcrossSwitch verifies EGRESS-323:
// a feed GET started on netA that returns after switching to netB must not
// contaminate netB's profile, exits, assignments, served map, or trigger probes.
func TestStaleFeedResponseRejectedAcrossSwitch(t *testing.T) {
	seedStarted := make(chan struct{})
	releaseSeed := make(chan struct{})
	seedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(seedStarted)
		<-releaseSeed
		_ = json.NewEncoder(w).Encode(feedResponse{
			Version:     2,
			NetworkID:   NetworkID("net-a"),
			Domains:     []feedDomain{{Domain: "from-a.example", ServedBy: "exit-a"}},
			Protocols:   []feedProtocol{{Protocol: "udp", State: "blocked"}},
			Exits:       []DirectExit{{ID: "exit-a", Endpoint: "1.2.3.4:443", PubKey: "k"}},
			Assignments: map[string]string{"1.2.3.0/24": "exit-a"},
			Served:      map[string]string{"from-a.example": "exit-a"},
			Refresh:     []feedDomain{{Domain: "refresh-a.example"}},
		})
	}))
	defer seedSrv.Close()

	c, _, _ := newTestController(t, "net-a", "wlan0")
	c.reporter.seedURL = seedSrv.URL
	var refreshProbed atomic.Int32
	c.probeFn = func(ctx context.Context, domain string, opts ProbeOptions) ProbeResult {
		if domain == "refresh-a.example" {
			refreshProbed.Add(1)
		}
		return ProbeResult{Domain: domain, State: StateAllowed}
	}

	fetchDone := make(chan error, 1)
	go func() {
		fetchDone <- c.reporter.fetchFeed(context.Background())
	}()

	<-seedStarted
	c.SwitchNetwork("net-b", "wlan0", nil)
	close(releaseSeed)

	if err := <-fetchDone; err != nil {
		t.Fatalf("fetchFeed err: %v", err)
	}
	time.Sleep(30 * time.Millisecond)

	c.mu.Lock()
	_, hasDomain := c.profile.Entries["from-a.example"]
	proto := c.profile.Protocols["udp"]
	exits := len(c.exits)
	assigns := len(c.assignments)
	served := len(c.served)
	c.mu.Unlock()

	if hasDomain || proto != "" || exits != 0 || assigns != 0 || served != 0 || refreshProbed.Load() != 0 {
		t.Fatalf("stale net-a feed contaminated net-b: hasDomain=%v proto=%q exits=%d assigns=%d served=%d probed=%d",
			hasDomain, proto, exits, assigns, served, refreshProbed.Load())
	}
}

// TestStaleLeasedRefreshAndRouteFencedAcrossSwitch verifies EGRESS-323:
// (1) a leased refresh held open during probing across a switch does not report
// or commit to the new profile;
// (2) a leased refresh held open during ReportObservationFor across a switch
// still sends under the old network ID and does NOT commit to the new profile;
// (3) stale probe and route mutations are fenced across transitions.
func TestStaleLeasedRefreshAndRouteFencedAcrossSwitch(t *testing.T) {
	t.Run("switch while refresh probe is running", func(t *testing.T) {
		var reportsMu sync.Mutex
		var reports []splitReport
		reportSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var rep splitReport
			_ = json.NewDecoder(r.Body).Decode(&rep)
			reportsMu.Lock()
			reports = append(reports, rep)
			reportsMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}))
		defer reportSrv.Close()

		c, _, _ := newTestController(t, "net-a", "wlan0")
		c.reporter.reportURL = reportSrv.URL
		probeStarted := make(chan struct{})
		releaseProbe := make(chan struct{})
		c.probeFn = func(ctx context.Context, domain string, opts ProbeOptions) ProbeResult {
			if domain != "leased.example" {
				return ProbeResult{Domain: domain, State: StateAllowed}
			}
			close(probeStarted)
			<-releaseProbe
			return ProbeResult{Domain: domain, State: StateBlocked, Evidence: EvidenceIPRejected}
		}

		c.refreshSitesGen(c.generation.Load(), "net-a", []string{"alias-a"}, []feedDomain{{Domain: "leased.example"}})
		<-probeStarted
		c.SwitchNetwork("net-b", "wlan0", nil)
		close(releaseProbe)
		time.Sleep(30 * time.Millisecond)

		c.mu.Lock()
		st := c.profile.State("leased.example", time.Now())
		c.mu.Unlock()
		if st != StateUnknown {
			t.Fatalf("net-b profile polluted by stale refresh probe: state=%s", st)
		}
		reportsMu.Lock()
		nReports := len(reports)
		reportsMu.Unlock()
		if nReports != 0 {
			t.Fatalf("stale refresh probe sent %d reports after switch", nReports)
		}
	})

	t.Run("switch while refresh ReportObservation is in flight", func(t *testing.T) {
		postStarted := make(chan struct{})
		releasePost := make(chan struct{})
		var reportsMu sync.Mutex
		var reports []splitReport
		reportSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var rep splitReport
			_ = json.NewDecoder(r.Body).Decode(&rep)
			reportsMu.Lock()
			reports = append(reports, rep)
			reportsMu.Unlock()
			close(postStarted)
			<-releasePost
			w.WriteHeader(http.StatusNoContent)
		}))
		defer reportSrv.Close()

		c, _, _ := newTestController(t, "net-a", "wlan0")
		c.reporter.reportURL = reportSrv.URL
		c.probeFn = func(ctx context.Context, domain string, opts ProbeOptions) ProbeResult {
			if domain != "inflight.example" {
				return ProbeResult{Domain: domain, State: StateAllowed}
			}
			return ProbeResult{Domain: domain, State: StateBlocked, Evidence: EvidenceIPRejected}
		}

		c.refreshSitesGen(c.generation.Load(), "net-a", []string{"alias-a"}, []feedDomain{{Domain: "inflight.example"}})
		<-postStarted
		// Switch to net-b AFTER ReportObservationFor passed the generation check
		// and started the HTTP POST, BEFORE recordProbeOutcome runs.
		c.SwitchNetwork("net-b", "wlan0", nil)
		close(releasePost)
		time.Sleep(40 * time.Millisecond)

		c.mu.Lock()
		st := c.profile.State("inflight.example", time.Now())
		c.mu.Unlock()
		if st != StateUnknown {
			t.Fatalf("net-b profile polluted after in-flight ReportObservation: state=%s", st)
		}
		reportsMu.Lock()
		defer reportsMu.Unlock()
		if len(reports) != 1 || reports[0].NetworkID != NetworkID("net-a") {
			t.Fatalf("outgoing report = %+v, want NetworkID for net-a", reports)
		}
	})

	t.Run("stale probe and route add fenced across switch", func(t *testing.T) {
		c, rm, _ := newTestController(t, "net-a", "wlan0")
		genA := c.generation.Load()
		probeStarted := make(chan struct{})
		releaseProbe := make(chan struct{})
		c.probeFn = func(ctx context.Context, domain string, opts ProbeOptions) ProbeResult {
			if domain != "blocked-on-a.example" {
				return ProbeResult{Domain: domain, State: StateAllowed}
			}
			close(probeStarted)
			<-releaseProbe
			return ProbeResult{
				Domain:   domain,
				State:    StateBlocked,
				Evidence: EvidenceIPRejected,
				IPs:      []string{"203.0.113.55"},
			}
		}

		c.Observe("blocked-on-a.example")
		<-probeStarted
		c.SwitchNetwork("net-b", "wlan0", nil)
		close(releaseProbe)
		time.Sleep(40 * time.Millisecond)

		// Also simulate a late AddGen from genA after the switch.
		rm.AddGen(genA, []net.IP{net.IPv4(203, 0, 113, 99)}, time.Hour, time.Now())

		if rm.Count() != 0 {
			t.Fatalf("stale route leaked onto net-b: routes=%v", rm.Prefixes())
		}
		c.mu.Lock()
		st := c.profile.State("blocked-on-a.example", time.Now())
		c.mu.Unlock()
		if st != StateUnknown {
			t.Fatalf("net-b profile polluted by stale probe: state=%s", st)
		}
	})
}
