package split

import (
	"context"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestRecheckDemotesOnlyAProvenDirectPath(t *testing.T) {
	for _, tc := range []struct {
		name  string
		probe DomainState
		up    bool
		want  int64
	}{
		{"direct works", StateAllowed, false, 1},
		{"tls still filtered", StateBlocked, false, 0},
		{"tunnel carried it", StateAllowed, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewProxy("n", t.TempDir(), "", "", "", "", log.New(io.Discard, "", 0))
			p.profile.AddBlocked("example.com", EvidenceTLSStall, time.Now())
			p.SetTunnelUp(func() bool { return tc.up })
			probed := make(chan struct{}, 4)
			p.probe = func(context.Context, string, ProbeOptions) ProbeResult {
				probed <- struct{}{}
				return ProbeResult{State: tc.probe}
			}
			p.recheckBlocked("example.com")
			p.recheckBlocked("example.com")
			if !tc.up {
				<-probed
			}
			deadline := time.Now().Add(2 * time.Second)
			for p.Demoted() < tc.want && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			time.Sleep(20 * time.Millisecond)
			if p.Demoted() != tc.want || len(probed) != 0 {
				t.Fatalf("demoted = %d, want %d; extra probes = %d", p.Demoted(), tc.want, len(probed))
			}
		})
	}
}

func TestRemoveInterceptionCADeletesTheKey(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the anchor directories are Linux only")
	}
	anchors := t.TempDir()
	old := linuxAnchorDirs
	linuxAnchorDirs = []string{anchors}
	defer func() { linuxAnchorDirs = old }()
	t.Setenv("SUDO_USER", "")
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	if _, err := LoadOrCreateInterceptor(dir); err != nil {
		t.Fatal(err)
	}
	anchor := filepath.Join(anchors, "egress-mitm.crt")
	if err := os.WriteFile(anchor, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := RemoveInterceptionCA(dir); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{anchor, filepath.Join(dir, mitmCAKey), filepath.Join(dir, mitmCAPEM)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s is still there", path)
		}
	}
}
