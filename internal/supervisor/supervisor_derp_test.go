package supervisor

import (
	"context"
	"errors"
	"io"
	"log"
	"testing"
	"time"

	"egress/internal/core"
)

type endpointFake struct {
	relayFake
	endpoints []string
}

func (f *endpointFake) EnsureEndpoint(addr string) error {
	f.endpoints = append(f.endpoints, addr)
	return nil
}

func newDERPSup(f *endpointFake) *Supervisor {
	return New(f, nil, nil, log.New(io.Discard, "", 0), true, true)
}

func TestHubDERPAttachesAndLeaves(t *testing.T) {
	f := &endpointFake{}
	sup := newDERPSup(f)
	stopped := false
	sup.SetHubDERP(func() (string, func(), error) {
		return "127.0.0.1:9999", func() { stopped = true }, nil
	})

	if err := sup.enterHubDERP(); err != nil {
		t.Fatal(err)
	}
	if sup.derpAddr != "127.0.0.1:9999" || sup.derpStop == nil {
		t.Fatalf("link not recorded: addr=%q stop=%v", sup.derpAddr, sup.derpStop != nil)
	}
	if len(f.endpoints) == 0 || f.endpoints[len(f.endpoints)-1] != "127.0.0.1:9999" {
		t.Fatalf("endpoints = %v, want the derp address", f.endpoints)
	}

	sup.leaveHubDERP("")
	if !stopped {
		t.Fatal("stop was not called")
	}
	if sup.derpStop != nil || sup.derpAddr != "" {
		t.Fatal("link was not cleared")
	}
}

func TestHubDERPErrorLeavesNothingAttached(t *testing.T) {
	f := &endpointFake{}
	sup := newDERPSup(f)
	sup.SetHubDERP(func() (string, func(), error) {
		return "", nil, errors.New("no hub relay key learned yet")
	})
	if err := sup.enterHubDERP(); err == nil {
		t.Fatal("want an error without a relay key")
	}
	if sup.derpStop != nil || sup.derpAddr != "" {
		t.Fatal("a failed attach must not leave a link")
	}
}

// A UDP trial from the DERP path must restore the DERP endpoint, not the
// WebSocket relay, or WireGuard is left pointed at a path nobody is serving.
func TestTrialUDPAtRestoresGivenEndpoint(t *testing.T) {
	f := &endpointFake{}
	sup := newDERPSup(f)
	sup.tcfg = core.TunnelConfig{ClientIP: "10.88.0.2/32"}
	if sup.trialUDPAt(context.Background(), "127.0.0.1:9999") {
		t.Fatal("ping is down, the trial must fail")
	}
	if len(f.endpoints) < 2 || f.endpoints[len(f.endpoints)-1] != "127.0.0.1:9999" {
		t.Fatalf("endpoints = %v, want the trial address then the restore", f.endpoints)
	}
}

// switchFake answers pings only on the endpoints listed in up.
type switchFake struct {
	relayFake
	current string
	up      map[string]bool
}

func (f *switchFake) EnsureEndpoint(addr string) error { f.current = addr; return nil }
func (f *switchFake) Ping(string) bool                 { return f.up[f.current] }

type idleTunneler struct{}

func (idleTunneler) Ensure(context.Context) error { return nil }
func (idleTunneler) Stop()                        {}

func TestHealthyHubDERPStillTriesUDP(t *testing.T) {
	const derp = "127.0.0.1:9999"
	f := &switchFake{current: derp, up: map[string]bool{derp: true}}
	sup := New(f, nil, idleTunneler{}, log.New(io.Discard, "", 0), true, true)
	f.up[sup.tcfg.DirectEndpoint()] = true
	stopped := false
	sup.derpAddr, sup.derpStop = derp, func() { stopped = true }

	failures, lastTrial := 0, time.Now()
	if got := sup.tickHubDERP(context.Background(), &failures, &lastTrial); got != pathDERP || f.current != derp {
		t.Fatalf("a trial ran before TrialInterval: path %v, endpoint %s", got, f.current)
	}
	lastTrial = time.Now().Add(-core.TrialInterval)
	if got := sup.tickHubDERP(context.Background(), &failures, &lastTrial); got != pathUDP {
		t.Fatalf("path = %v, want udp", got)
	}
	if !stopped || sup.Path() != "direct" {
		t.Fatalf("stopped=%v path=%s", stopped, sup.Path())
	}
}
