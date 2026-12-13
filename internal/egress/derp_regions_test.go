package egress

import (
	"testing"
	"time"
)

func TestNormalizeDERPRegionPlan(t *testing.T) {
	plan := normalizeDERPRegionPlan(derpRegionPlan{
		Priority: []string{"FRA", " syd ", "fra", ""},
		Current:  "nowhere",
	})
	if plan.Preferred != "fra" || plan.Current != "fra" {
		t.Fatalf("plan = %+v", plan)
	}
	if len(plan.Priority) != 2 || plan.Priority[1] != "syd" {
		t.Fatalf("priority = %v", plan.Priority)
	}
}

func TestOrderDERPRegionsUsesPublishedPriority(t *testing.T) {
	regions := []derpRegion{
		{MapID: "1", ID: 1, Code: "syd"},
		{MapID: "2", ID: 2, Code: "sin"},
		{MapID: "3", ID: 3, Code: "fra"},
	}
	got := orderDERPRegionsWith(regions, "", []string{"fra", "syd", "sin"})
	if got[0].Code != "fra" || got[1].Code != "syd" || got[2].Code != "sin" {
		t.Fatalf("order = %v", got)
	}
	// An empty published list keeps the built-in deterministic order.
	got = orderDERPRegionsWith(regions, "", nil)
	if got[0].Code != "syd" || got[1].Code != "sin" || got[2].Code != "fra" {
		t.Fatalf("fallback order = %v", got)
	}
}

func TestRegionHintPrefersExplicitThenPlan(t *testing.T) {
	tr := &derpTransport{desired: "sin", plan: derpRegionPlan{Current: "sin"}}
	if got := tr.regionHintLocked(); got != "sin" {
		t.Fatalf("plan hint = %q", got)
	}
	tr.preferred = "fra"
	if got := tr.regionHintLocked(); got != "fra" {
		t.Fatalf("explicit hint = %q", got)
	}
}

func TestSustainedFailureReportsOncePerEpoch(t *testing.T) {
	tr := &derpTransport{
		plan:       derpRegionPlan{Current: "syd", Epoch: 7, Priority: []string{"syd", "sin"}},
		planLoaded: true,
	}
	for i := 1; i <= 2; i++ {
		if _, _, report := tr.noteFailure(); report {
			t.Fatalf("reported after %d failures, want threshold %d", i, derpFailureThreshold)
		}
	}
	region, epoch, report := tr.noteFailure()
	if !report || region != "syd" || epoch != 7 {
		t.Fatalf("third failure = %q %d %v", region, epoch, report)
	}
	if _, _, report := tr.noteFailure(); report {
		t.Fatal("reported twice for one epoch")
	}
	tr.mu.Lock()
	tr.plan = derpRegionPlan{Current: "sin", Epoch: 8, Priority: []string{"syd", "sin"}}
	tr.mu.Unlock()
	report = false
	for i := 0; i < derpFailureThreshold && !report; i++ {
		region, epoch, report = tr.noteFailure()
	}
	if !report || region != "sin" || epoch != 8 {
		t.Fatalf("new epoch failure = %q %d %v", region, epoch, report)
	}
}

func TestFailureWindowResets(t *testing.T) {
	tr := &derpTransport{
		plan:        derpRegionPlan{Current: "syd", Epoch: 1},
		planLoaded:  true,
		failures:    derpFailureThreshold - 1,
		lastFailure: time.Now().Add(-derpFailureWindow - time.Minute),
	}
	if _, _, report := tr.noteFailure(); report {
		t.Fatal("a failure outside the window continued the old streak")
	}
	tr.mu.Lock()
	if tr.failures != 1 {
		t.Fatalf("failures = %d, want 1 after reset", tr.failures)
	}
	tr.mu.Unlock()
}
