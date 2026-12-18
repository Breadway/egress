package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// derpRegionPriority is the region order every egress endpoint follows. The
// first entry is the preferred (home) region; the rest are fallbacks in the
// order they are tried. Both ends of a relayed pair must share a region, so
// this list and the current region live on the control plane and every hub,
// exit and client reads them from here instead of ranking a map locally.
var derpRegionPriority = []string{"syd", "sin", "fra", "iad", "sfo", "tok"}

// derpRegionProbeBackoff is how long a fallback region stays selected before a
// successful probe may move everyone back to the preferred region. It is a
// var so tests can shorten it.
var derpRegionProbeBackoff = 10 * time.Minute

// derpRegionState is the published relay plan. Epoch changes on every move, so
// an endpoint can tell a stale failure report or probe from a current one and
// two ends never disagree about which region is active.
type derpRegionState struct {
	Version   int      `json:"version"`
	Priority  []string `json:"priority"`
	Current   string   `json:"current"`
	Epoch     int      `json:"epoch"`
	RotatedAt string   `json:"rotated_at,omitempty"`
}

var derpRegionsMu sync.Mutex

func (s *server) derpRegionsPath() string { return filepath.Join(s.state, "derp_regions.json") }

func defaultDERPRegionState() derpRegionState {
	priority := append([]string(nil), derpRegionPriority...)
	return derpRegionState{Version: 1, Priority: priority, Current: priority[0], Epoch: 1}
}

// normalizeDERPRegionState repairs a missing or partial state file and keeps
// Current inside Priority, so a hand-edited or older file cannot strand every
// endpoint on an unknown region.
func normalizeDERPRegionState(st derpRegionState) derpRegionState {
	if st.Version == 0 {
		st.Version = 1
	}
	var priority []string
	seen := map[string]bool{}
	for _, code := range st.Priority {
		code = strings.ToLower(strings.TrimSpace(code))
		if code == "" || seen[code] {
			continue
		}
		seen[code] = true
		priority = append(priority, code)
	}
	if len(priority) == 0 {
		priority = append([]string(nil), derpRegionPriority...)
	}
	st.Priority = priority
	if st.Epoch <= 0 {
		st.Epoch = 1
	}
	current := strings.ToLower(strings.TrimSpace(st.Current))
	for _, code := range priority {
		if code == current {
			st.Current = code
			return st
		}
	}
	st.Current = priority[0]
	return st
}

func loadDERPRegionState(path string) (derpRegionState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return defaultDERPRegionState(), nil
		}
		return derpRegionState{}, err
	}
	var st derpRegionState
	if err := json.Unmarshal(data, &st); err != nil {
		return derpRegionState{}, err
	}
	return normalizeDERPRegionState(st), nil
}

func saveDERPRegionState(path string, st derpRegionState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0640)
}

// nextDERPRegion returns the region after current in the priority list. At the
// end of the list it stays put: wrapping would oscillate between two regions
// that both just failed.
func nextDERPRegion(priority []string, current string) string {
	for i, code := range priority {
		if strings.EqualFold(code, current) {
			if i+1 < len(priority) {
				return priority[i+1]
			}
			return priority[i]
		}
	}
	if len(priority) > 0 {
		return priority[0]
	}
	return ""
}

type derpRegionPlan struct {
	Version           int      `json:"version"`
	Priority          []string `json:"priority"`
	Current           string   `json:"current"`
	Preferred         string   `json:"preferred"`
	Epoch             int      `json:"epoch"`
	RetryAfterSeconds int      `json:"retry_after_seconds"`
	RotatedAt         string   `json:"rotated_at,omitempty"`
}

func planFromState(st derpRegionState, now time.Time) derpRegionPlan {
	st = normalizeDERPRegionState(st)
	plan := derpRegionPlan{
		Version: st.Version, Priority: st.Priority, Current: st.Current,
		Preferred: st.Priority[0], Epoch: st.Epoch,
	}
	if st.Current == plan.Preferred || st.RotatedAt == "" {
		return plan
	}
	rotated, err := time.Parse(time.RFC3339, st.RotatedAt)
	if err != nil {
		return plan
	}
	if left := derpRegionProbeBackoff - now.Sub(rotated); left > 0 {
		plan.RetryAfterSeconds = int(left.Seconds())
	}
	return plan
}

// apiDERPRegions publishes the relay plan. GET is public: the list and current
// region are not secrets, and the hub bridge runs without a device credential.
// A failure or probe report is authenticated as a bound device.
func (s *server) apiDERPRegions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	derpRegionsMu.Lock()
	defer derpRegionsMu.Unlock()
	st, err := loadDERPRegionState(s.derpRegionsPath())
	if err != nil {
		http.Error(w, "region plan unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, planFromState(st, time.Now()))
}

// apiDERPRegionFailure moves every endpoint to the next region after one
// device reports a sustained relay failure. The client only reports after
// repeated failures, and the epoch check makes the first report for an epoch
// win, so a second device cannot skip a region.
func (s *server) apiDERPRegionFailure(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := s.callerDevice(r); !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="egress"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var in struct {
		Region string `json:"region"`
		Epoch  int    `json:"epoch"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<10)).Decode(&in); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	derpRegionsMu.Lock()
	defer derpRegionsMu.Unlock()
	st, err := loadDERPRegionState(s.derpRegionsPath())
	if err != nil {
		http.Error(w, "region plan unavailable", http.StatusServiceUnavailable)
		return
	}
	if in.Epoch != st.Epoch || !strings.EqualFold(strings.TrimSpace(in.Region), st.Current) {
		writeJSON(w, planFromState(st, time.Now()))
		return
	}
	next := nextDERPRegion(st.Priority, st.Current)
	if next != "" && !strings.EqualFold(next, st.Current) {
		st.Current = next
		st.Epoch++
		st.RotatedAt = time.Now().UTC().Format(time.RFC3339)
		if err := saveDERPRegionState(s.derpRegionsPath(), st); err != nil {
			http.Error(w, "could not save region plan", http.StatusInternalServerError)
			return
		}
	}
	writeJSON(w, planFromState(st, time.Now()))
}

// apiDERPRegionProbe returns everyone to the preferred region only after the
// backoff and a successful probe from a client. A failed probe changes
// nothing; the client backs off and tries again.
func (s *server) apiDERPRegionProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := s.callerDevice(r); !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="egress"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var in struct {
		Region string `json:"region"`
		OK     bool   `json:"ok"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<10)).Decode(&in); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	derpRegionsMu.Lock()
	defer derpRegionsMu.Unlock()
	st, err := loadDERPRegionState(s.derpRegionsPath())
	if err != nil {
		http.Error(w, "region plan unavailable", http.StatusServiceUnavailable)
		return
	}
	preferred := st.Priority[0]
	if !in.OK || !strings.EqualFold(strings.TrimSpace(in.Region), preferred) || st.Current == preferred {
		writeJSON(w, planFromState(st, time.Now()))
		return
	}
	if st.RotatedAt != "" {
		rotated, perr := time.Parse(time.RFC3339, st.RotatedAt)
		if perr == nil && time.Since(rotated) < derpRegionProbeBackoff {
			writeJSON(w, planFromState(st, time.Now()))
			return
		}
	}
	st.Current = preferred
	st.Epoch++
	st.RotatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := saveDERPRegionState(s.derpRegionsPath(), st); err != nil {
		http.Error(w, "could not save region plan", http.StatusInternalServerError)
		return
	}
	writeJSON(w, planFromState(st, time.Now()))
}
