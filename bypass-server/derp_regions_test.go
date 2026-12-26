package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func getRegionPlan(t *testing.T, s *server) derpRegionPlan {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/api/derp-regions", nil)
	w := httptest.NewRecorder()
	s.apiDERPRegions(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("get plan = %d: %s", w.Code, w.Body)
	}
	var plan derpRegionPlan
	if err := json.Unmarshal(w.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	return plan
}

func postRegion(t *testing.T, s *server, handler http.HandlerFunc, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	signAs(t, s, r, key)
	w := httptest.NewRecorder()
	handler(w, r)
	return w
}

func TestRegionPlanIsPublished(t *testing.T) {
	s := peersTestServer(t)
	plan := getRegionPlan(t, s)
	if plan.Current != "syd" || plan.Preferred != "syd" || plan.Epoch != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	if len(plan.Priority) != len(derpRegionPriority) || plan.Priority[0] != "syd" || plan.Priority[1] != "sin" {
		t.Fatalf("priority = %v", plan.Priority)
	}
}

func TestSustainedFailureRotatesOncePerEpoch(t *testing.T) {
	s := peersTestServer(t, device{ID: "alice", PubKey: "alice-key", IP: "10.88.0.20", Status: "bound"})
	if w := postRegion(t, s, s.apiDERPRegionFailure, "stranger", `{"region":"syd","epoch":1}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("stranger = %d, want 401", w.Code)
	}
	if w := postRegion(t, s, s.apiDERPRegionFailure, "alice-key", `{"region":"syd","epoch":1}`); w.Code != http.StatusOK {
		t.Fatalf("failure = %d: %s", w.Code, w.Body)
	}
	if plan := getRegionPlan(t, s); plan.Current != "sin" || plan.Epoch != 2 {
		t.Fatalf("after failure = %+v", plan)
	}
	// A second device reporting the old epoch must not skip a region.
	if w := postRegion(t, s, s.apiDERPRegionFailure, "alice-key", `{"region":"syd","epoch":1}`); w.Code != http.StatusOK {
		t.Fatalf("stale failure = %d", w.Code)
	}
	if plan := getRegionPlan(t, s); plan.Current != "sin" || plan.Epoch != 2 {
		t.Fatalf("stale failure moved the plan: %+v", plan)
	}
	if w := postRegion(t, s, s.apiDERPRegionFailure, "alice-key", `{"region":"sin","epoch":2}`); w.Code != http.StatusOK {
		t.Fatalf("second failure = %d", w.Code)
	}
	if plan := getRegionPlan(t, s); plan.Current != "fra" || plan.Epoch != 3 {
		t.Fatalf("after second failure = %+v", plan)
	}
}

func TestReturnToPreferredNeedsBackoffAndProbe(t *testing.T) {
	s := peersTestServer(t, device{ID: "alice", PubKey: "alice-key", IP: "10.88.0.20", Status: "bound"})
	if w := postRegion(t, s, s.apiDERPRegionFailure, "alice-key", `{"region":"syd","epoch":1}`); w.Code != http.StatusOK {
		t.Fatalf("failure = %d", w.Code)
	}
	// Inside the backoff a probe changes nothing.
	if w := postRegion(t, s, s.apiDERPRegionProbe, "alice-key", `{"region":"syd","ok":true}`); w.Code != http.StatusOK {
		t.Fatalf("probe = %d", w.Code)
	}
	if plan := getRegionPlan(t, s); plan.Current != "sin" || plan.RetryAfterSeconds == 0 {
		t.Fatalf("probe before backoff returned: %+v", plan)
	}
	// A failed or misplaced probe changes nothing either.
	old := derpRegionProbeBackoff
	derpRegionProbeBackoff = 0
	defer func() { derpRegionProbeBackoff = old }()
	if w := postRegion(t, s, s.apiDERPRegionProbe, "alice-key", `{"region":"syd","ok":false}`); w.Code != http.StatusOK {
		t.Fatalf("failed probe = %d", w.Code)
	}
	if w := postRegion(t, s, s.apiDERPRegionProbe, "alice-key", `{"region":"fra","ok":true}`); w.Code != http.StatusOK {
		t.Fatalf("wrong-region probe = %d", w.Code)
	}
	if plan := getRegionPlan(t, s); plan.Current != "sin" {
		t.Fatalf("bad probe returned: %+v", plan)
	}
	// After the backoff a successful probe returns everyone.
	if w := postRegion(t, s, s.apiDERPRegionProbe, "alice-key", `{"region":"syd","ok":true}`); w.Code != http.StatusOK {
		t.Fatalf("probe = %d", w.Code)
	}
	if plan := getRegionPlan(t, s); plan.Current != "syd" || plan.Epoch != 3 || plan.RetryAfterSeconds != 0 {
		t.Fatalf("after successful probe = %+v", plan)
	}
}

func TestRegionStateNormalizesUnknownCurrent(t *testing.T) {
	st := normalizeDERPRegionState(derpRegionState{Priority: []string{"FRA", "syd", "fra"}, Current: "nowhere"})
	if st.Current != "fra" || len(st.Priority) != 2 || st.Priority[0] != "fra" || st.Priority[1] != "syd" {
		t.Fatalf("normalized = %+v", st)
	}
	if st.Epoch != 1 {
		t.Fatalf("epoch = %d, want 1", st.Epoch)
	}
}

func TestRegionPlanRetryAfterIsBounded(t *testing.T) {
	old := derpRegionProbeBackoff
	derpRegionProbeBackoff = time.Minute
	defer func() { derpRegionProbeBackoff = old }()
	st := derpRegionState{
		Version: 1, Priority: []string{"syd", "sin"}, Current: "sin", Epoch: 2,
		RotatedAt: time.Now().Add(-30 * time.Second).UTC().Format(time.RFC3339),
	}
	plan := planFromState(st, time.Now())
	if plan.RetryAfterSeconds <= 0 || plan.RetryAfterSeconds > 30 {
		t.Fatalf("retry after = %d, want 1..30", plan.RetryAfterSeconds)
	}
}
