package egress

import "testing"

// TestOrderDERPRegionsIsDeterministic is the client-side half of EGRESS-309:
// both ends of a relayed pair must rank regions the same way so a fallback
// move can be coordinated. The order must not depend on map iteration order.
func TestOrderDERPRegionsIsDeterministic(t *testing.T) {
	regions := []derpRegion{
		{MapID: "9", ID: 9, Code: "tok"},
		{MapID: "3", ID: 3, Code: "fra"},
		{MapID: "1", ID: 1, Code: "syd"},
		{MapID: "7", ID: 7, Code: "sfo"},
		{MapID: "2", ID: 2, Code: "sin"},
		{MapID: "8", ID: 8, Code: "iad"},
	}
	want := []string{"syd", "sin", "fra", "iad", "sfo", "tok"}
	for run := 0; run < 20; run++ {
		got := orderDERPRegions(regions, "")
		for i, r := range got {
			if r.Code != want[i] {
				t.Fatalf("run %d: order[%d] = %s, want %s", run, i, r.Code, want[i])
			}
		}
	}
}

// TestOrderDERPRegionsPrefersWanted proves the explicit preference (flag or
// EGRESS_DERP_REGION) still wins over the shared list.
func TestOrderDERPRegionsPrefersWanted(t *testing.T) {
	regions := []derpRegion{
		{MapID: "1", ID: 1, Code: "syd"},
		{MapID: "2", ID: 2, Code: "sin"},
		{MapID: "3", ID: 3, Code: "fra"},
	}
	got := orderDERPRegions(regions, "FRA")
	if len(got) == 0 || got[0].Code != "fra" {
		t.Fatalf("wanted region not first: %v", got)
	}
	// The rest keep the shared order.
	if got[1].Code != "syd" || got[2].Code != "sin" {
		t.Fatalf("fallback order = %v, want syd, sin", got[1:])
	}
}

// TestOrderDERPRegionsUnknownByID proves a region outside the list is not lost
// and sorts deterministically by region id.
func TestOrderDERPRegionsUnknownByID(t *testing.T) {
	regions := []derpRegion{
		{MapID: "b", ID: 20, Code: "zzz"},
		{MapID: "a", ID: 10, Code: "yyy"},
		{MapID: "c", ID: 30, Code: "syd"},
	}
	got := orderDERPRegions(regions, "")
	if got[0].Code != "syd" || got[1].Code != "yyy" || got[2].Code != "zzz" {
		t.Fatalf("order = %v, want syd, yyy, zzz", got)
	}
}

func TestOrderDERPRegionsEmpty(t *testing.T) {
	if got := orderDERPRegions(nil, "syd"); len(got) != 0 {
		t.Fatalf("empty map returned %v", got)
	}
}
