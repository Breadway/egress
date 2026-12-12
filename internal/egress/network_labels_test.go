package egress

import (
	"os"
	"testing"

	"egress/internal/netid"
	"egress/internal/split"
)

// A legacy profile file is named with the sanitized id ("unknown_192.168.1.1")
// while the store keeps the raw alias ("unknown|192.168.1.1"). The label must
// still match, and an unrelated file must not.
func TestLabelForProfileMatchesLegacyAlias(t *testing.T) {
	dir := t.TempDir()
	store, err := netid.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw := netid.Raw{
		SSID:       "Home Wi-Fi",
		GatewayIP:  "192.168.1.1",
		Subnet:     "192.168.1.0/24",
		GatewayMAC: "aa:bb:cc:dd:ee:ff",
	}
	rec, err := store.Resolve(raw, []string{"unknown|192.168.1.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	legacy := split.ProfilePathIn(dir, "unknown|192.168.1.1")
	if err := os.WriteFile(legacy, []byte(`{"version":1,"entries":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := labelForProfile(store, dir, legacy); got != "Home Wi-Fi" {
		t.Fatalf("legacy label = %q, want the recorded SSID", got)
	}

	byID := split.ProfilePathIn(dir, rec.ID)
	if err := os.WriteFile(byID, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := labelForProfile(store, dir, byID); got != "Home Wi-Fi" {
		t.Fatalf("label by id = %q", got)
	}

	other := split.ProfilePathIn(dir, "00000000000000000000000000000000")
	if err := os.WriteFile(other, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := labelForProfile(store, dir, other); got != "" {
		t.Fatalf("unrelated file label = %q, want empty", got)
	}
}
