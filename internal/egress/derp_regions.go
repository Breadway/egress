package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"egress/internal/core"
)

// derpRegionPlan is the control plane's relay plan. Every endpoint reads the
// same plan, so a fallback move is decided once instead of independently on
// each end of a relayed pair (a one-sided move would break the pairing).
type derpRegionPlan struct {
	Version           int      `json:"version"`
	Priority          []string `json:"priority"`
	Current           string   `json:"current"`
	Preferred         string   `json:"preferred"`
	Epoch             int      `json:"epoch"`
	RetryAfterSeconds int      `json:"retry_after_seconds"`
	RotatedAt         string   `json:"rotated_at,omitempty"`
}

func normalizeDERPRegionPlan(plan derpRegionPlan) derpRegionPlan {
	var priority []string
	seen := map[string]bool{}
	for _, code := range plan.Priority {
		code = strings.ToLower(strings.TrimSpace(code))
		if code == "" || seen[code] {
			continue
		}
		seen[code] = true
		priority = append(priority, code)
	}
	if len(priority) == 0 {
		priority = append([]string(nil), regionPriority...)
	}
	plan.Priority = priority
	plan.Preferred = priority[0]
	current := strings.ToLower(strings.TrimSpace(plan.Current))
	plan.Current = ""
	for _, code := range priority {
		if code == current {
			plan.Current = code
			break
		}
	}
	if plan.Current == "" {
		plan.Current = priority[0]
	}
	return plan
}

// fetchDERPRegionPlan reads the published plan. GET is deliberately
// unauthenticated so the hub bridge, which has a relay identity but no device
// credential, follows the same region as the clients.
func fetchDERPRegionPlan(ctx context.Context) (derpRegionPlan, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://bypass.breadway.dev/api/derp-regions", nil)
	if err != nil {
		return derpRegionPlan{}, err
	}
	resp, err := (&http.Client{
		Timeout:   12 * time.Second,
		Transport: &http.Transport{DialContext: core.ControlDialContext},
	}).Do(req)
	if err != nil {
		return derpRegionPlan{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return derpRegionPlan{}, fmt.Errorf("derp regions: %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return derpRegionPlan{}, err
	}
	var plan derpRegionPlan
	if err := json.Unmarshal(data, &plan); err != nil {
		return derpRegionPlan{}, err
	}
	return normalizeDERPRegionPlan(plan), nil
}

func reportDERPRegionFailure(ctx context.Context, region string, epoch int) error {
	body, err := json.Marshal(struct {
		Region string `json:"region"`
		Epoch  int    `json:"epoch"`
	}{Region: region, Epoch: epoch})
	if err != nil {
		return err
	}
	return peerAPI(ctx, http.MethodPost, "/api/derp-regions/failure", body, nil)
}

func reportDERPRegionProbe(ctx context.Context, region string, ok bool) error {
	body, err := json.Marshal(struct {
		Region string `json:"region"`
		OK     bool   `json:"ok"`
	}{Region: region, OK: ok})
	if err != nil {
		return err
	}
	return peerAPI(ctx, http.MethodPost, "/api/derp-regions/probe", body, nil)
}
