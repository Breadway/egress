package egress

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
)

func TestExitSlotRegionMoveClosesSlots(t *testing.T) {
	closed := 0
	m := &exitSlotManager{
		log: log.New(io.Discard, "", 0), region: "syd",
		slots: map[string]*exitClientSlot{"d-1": {client: "d-1", cancel: func() { closed++ }}},
	}
	m.updateRegion("sin")
	if m.region != "sin" || closed != 1 || len(m.slots) != 0 {
		t.Fatalf("after move: region=%q closed=%d slots=%d", m.region, closed, len(m.slots))
	}
	// Repeating the same region must not close anything again.
	m.updateRegion("sin")
	if closed != 1 {
		t.Fatalf("same-region update closed %d slots, want 1", closed)
	}
	// An empty region (plan not loaded yet) is ignored.
	m.updateRegion("")
	if m.region != "sin" {
		t.Fatalf("empty region changed it to %q", m.region)
	}
}

func TestExitSlotKeyPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exit-clients", "d-test.key")
	priv1, pub1, err := loadOrCreateExitSlotKey(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	priv2, pub2, err := loadOrCreateExitSlotKey(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if priv1 != priv2 || pub1 != pub2 {
		t.Fatalf("slot key changed across loads: %x/%x vs %x/%x", priv1[:4], priv2[:4], []byte(pub1)[:4], []byte(pub2)[:4])
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key mode = %o, want 600", info.Mode().Perm())
	}
}
