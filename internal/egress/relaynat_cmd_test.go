package egress

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRelayNATRenderFlagsTakeEffect is the regression for the subcommand being
// left in the argument list: fs.Parse stopped at "render", so every flag was
// ignored, the defaults were used, and --out was never written.
func TestRelayNATRenderFlagsTakeEffect(t *testing.T) {
	dir := t.TempDir()
	status := filepath.Join(dir, "status.json")
	registry := filepath.Join(dir, "exits.json")
	out := filepath.Join(dir, "out.nft")
	if err := os.WriteFile(status, []byte(`{"assignments":{"104.21.2.0/24":"hestia"}}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(registry, []byte(`{"exits":[{"id":"hestia","address":"10.99.0.2"}]}`), 0644); err != nil {
		t.Fatal(err)
	}

	err := cmdRelayNAT([]string{
		"render",
		"--status", status,
		"--registry", registry,
		"--out", out,
		"--dev", "wg7",
	})
	if err != nil {
		t.Fatalf("cmdRelayNAT: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("--out was ignored and nothing was written: %v", err)
	}
	text := string(data)
	for _, want := range []string{
		`iifname "wg7"`,
		"104.21.2.0/24",
		"10.99.0.2:7106",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("rendered rules do not contain %q (a flag was ignored):\n%s", want, text)
		}
	}
}

// TestRelayNATRenderRejectsUnknownSubcommand keeps the usage error honest now
// that only args[1:] is parsed.
func TestRelayNATRenderRejectsUnknownSubcommand(t *testing.T) {
	if err := cmdRelayNAT([]string{"emit"}); err == nil {
		t.Fatal("expected a usage error for an unknown subcommand")
	}
	if err := cmdRelayNAT(nil); err == nil {
		t.Fatal("expected a usage error with no subcommand")
	}
}
