package egress

import (
	"errors"
	"strings"
	"testing"
)

func TestExitNATBlocksPrivateDestinationsFirst(t *testing.T) {
	var chain []string
	run := func(name string, args ...string) error {
		line := strings.Join(args, " ")
		switch {
		case strings.HasPrefix(line, "-C "), strings.Contains(line, " -C "), strings.HasPrefix(line, "-D "):
			return errors.New("no such rule")
		case strings.HasPrefix(line, "-I FORWARD 1 "):
			chain = append([]string{strings.TrimPrefix(line, "-I FORWARD 1 ")}, chain...)
		}
		return nil
	}
	if err := ensureExitNATWith(run, "wg0", "eth0"); err != nil {
		t.Fatal(err)
	}
	if len(chain) != len(exitBlockedRanges)+1 || !strings.HasSuffix(chain[len(chain)-1], "ACCEPT") {
		t.Fatalf("the accept rule must come last:\n%s", strings.Join(chain, "\n"))
	}
	if !strings.Contains(strings.Join(chain, "\n"), "! -o wg0 -d 192.168.0.0/16 -j DROP") {
		t.Fatalf("the home LAN is not blocked:\n%s", strings.Join(chain, "\n"))
	}

	failing := func(name string, args ...string) error {
		if args[len(args)-1] == "DROP" {
			return errors.New("iptables failed")
		}
		return nil
	}
	if err := ensureExitNATWith(failing, "wg0", "eth0"); err == nil {
		t.Fatal("sharing must not start when the LAN cannot be blocked")
	}
}
