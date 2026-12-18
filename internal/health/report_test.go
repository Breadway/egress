package health

import (
	"egress/internal/platform"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func spoolPayload(ts string) []byte {
	data, _ := json.Marshal(map[string]string{"ts": ts})
	return data
}

// TestSpoolPathContract pins the cross-process promise: install, the
// supervisor and flush must all resolve the same file, inside a directory
// both sides can use. On Windows that rules out TempDir, which is per-user
// while install runs elevated and the supervisor runs as SYSTEM.
func TestSpoolPathContract(t *testing.T) {
	path := pendingReportPath()
	if filepath.Base(path) != "egress-pending-report.json" {
		t.Errorf("spool file = %q", path)
	}
	if filepath.Dir(path) != platform.SpoolDir() {
		t.Errorf("spool dir = %q, want spoolDir %q", filepath.Dir(path), platform.SpoolDir())
	}
	if info, err := os.Stat(platform.SpoolDir()); err == nil && !info.IsDir() {
		t.Errorf("spoolDir %q is not a directory", platform.SpoolDir())
	}
}

func TestSpooledReportStale(t *testing.T) {
	now := time.Now().UTC()
	fresh := spoolPayload(now.Format(time.RFC3339))
	if spooledReportStale(fresh, now, now) {
		t.Error("fresh report must not be stale")
	}
	old := spoolPayload(now.Add(-8 * 24 * time.Hour).Format(time.RFC3339))
	if !spooledReportStale(old, now.Add(-8*24*time.Hour), now) {
		t.Error("8-day-old report must be stale")
	}
	// TS wins over a fresh mtime: an old payload with a new mtime is still stale.
	if !spooledReportStale(old, now, now) {
		t.Error("old TS with fresh mtime must still be stale")
	}
	// Garbage TS falls back to mtime.
	garbage := spoolPayload("not-a-time")
	if spooledReportStale(garbage, now, now) {
		t.Error("garbage TS with fresh mtime must not be stale")
	}
	if !spooledReportStale(garbage, now.Add(-8*24*time.Hour), now) {
		t.Error("garbage TS with old mtime must be stale")
	}
	if !spooledReportStale(nil, now, now) {
		t.Error("empty payload must be stale")
	}
}

func TestSpoolDirOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("EGRESS_SPOOL_DIR", dir)
	if got := platform.SpoolDir(); got != dir {
		t.Fatalf("SpoolDir = %q, want %q", got, dir)
	}
	if got, want := pendingReportPath(), filepath.Join(dir, "egress-pending-report.json"); got != want {
		t.Fatalf("pendingReportPath = %q, want %q", got, want)
	}
}

// TestFlushPendingReportDoesNotBlock proves a slow report send runs off the
// caller (the supervisor tick) and stays single-flight while in progress.
func TestFlushPendingReportDoesNotBlock(t *testing.T) {
	t.Setenv("EGRESS_SPOOL_DIR", t.TempDir())
	spoolMu.Lock()
	oldRetry, oldInFlight := spoolRetryAfter, spoolInFlight
	spoolRetryAfter, spoolInFlight = time.Time{}, false
	spoolMu.Unlock()
	oldSend := sendReport
	t.Cleanup(func() {
		spoolMu.Lock()
		spoolRetryAfter, spoolInFlight = oldRetry, oldInFlight
		spoolMu.Unlock()
		sendReport = oldSend
	})

	SpoolReport(spoolPayload(time.Now().UTC().Format(time.RFC3339)))
	path := pendingReportPath()
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	sendReport = func([]byte) error {
		calls.Add(1)
		close(started)
		<-release
		return nil
	}

	flushed := make(chan struct{})
	go func() { FlushPendingReport(); close(flushed) }()
	select {
	case <-flushed:
	case <-time.After(2 * time.Second):
		t.Fatal("FlushPendingReport blocked the caller")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("background report send did not start")
	}
	FlushPendingReport()
	if got := calls.Load(); got != 1 {
		t.Fatalf("concurrent flush calls = %d, want 1", got)
	}
	close(release)

	deadline := time.Now().Add(2 * time.Second)
	for {
		spoolMu.Lock()
		inFlight := spoolInFlight
		spoolMu.Unlock()
		if !inFlight {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background flush did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("spool file still exists after delivery: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("sendReport calls = %d, want 1", got)
	}
}
