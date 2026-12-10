package egress

import (
	"os"
	"path/filepath"
	"testing"
)

// The hub bridge only links clients that are bound and have announced a relay
// key, because the relay can only route to a known DERP identity.
func TestHubClientKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "devices.json")
	data := `{"devices":[
		{"id":"d-1","label":"laptop","status":"bound","derp_pubkey":"key-1","ip":"10.88.0.2"},
		{"id":"d-2","label":"","status":"bound","derp_pubkey":"key-2","ip":"10.88.0.20"},
		{"id":"d-3","label":"invite","status":"issued","derp_pubkey":"key-3"},
		{"id":"d-4","label":"old","status":"bound","ip":"10.88.0.30"}
	]}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	keys, err := hubClientKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys["key-1"] != "laptop" || keys["key-2"] != "10.88.0.20" {
		t.Fatalf("keys = %v, want the two bound devices with relay keys", keys)
	}
}
