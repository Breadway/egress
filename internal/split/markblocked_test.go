package split

import (
	"context"
	"io"
	"log"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// A block page on an otherwise allowed host must become a route before the
// proxy retries, or the retry leaves directly and sees the same page.
func TestMarkBlockedAddsRoutes(t *testing.T) {
	rm := NewRouteManager("wg0", log.New(io.Discard, "", 0))
	var replaced []string
	rm.run = func(args ...string) error {
		if len(args) >= 2 && args[0] == "replace" {
			replaced = append(replaced, args[1])
		}
		return nil
	}
	c := &Controller{
		profile: NewProfile("test"),
		path:    filepath.Join(t.TempDir(), "profile.json"),
		routes:  rm,
		log:     log.New(io.Discard, "", 0),
		resolve: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("203.0.113.9")}, nil
		},
		blockedIPs: map[string][]string{},
	}
	c.MarkBlocked("example.com", "intercept-page:fortigate")
	if len(replaced) != 1 || replaced[0] != "203.0.113.9" {
		t.Fatalf("routes replaced = %v, want the resolved address", replaced)
	}
	if got := c.profile.State("example.com", time.Now()); got != StateBlocked {
		t.Fatalf("state = %q, want blocked", got)
	}
}
