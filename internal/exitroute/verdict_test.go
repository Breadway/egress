package exitroute

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// A filter's page is a refusal whatever status it uses, while an application
// 403 without one still proves the path reached the site.
func TestWorksRejectsBlockPageAtAnyStatus(t *testing.T) {
	for _, status := range []int{200, 302, 403, 451} {
		if (ProbeResult{Handshake: true, Status: status, BlockPage: "fortigate"}).Works() {
			t.Errorf("status %d with a block page must not work", status)
		}
	}
	if !(ProbeResult{Handshake: true, Status: 403}).Works() {
		t.Error("an application 403 without a block page reaches the site")
	}
	if (ProbeResult{Status: 200}).Works() {
		t.Error("no handshake must not work")
	}
}

// One blocked address must not hide a working one.
func TestProbeAnyPrefersAWorkingAddress(t *testing.T) {
	l := &Learner{}
	calls := 0
	l.probeFn = func(_ context.Context, _, ip string, _ int) ProbeResult {
		calls++
		if ip == "203.0.113.1" {
			return ProbeResult{Handshake: true, Status: 200, BlockPage: "fortigate"}
		}
		return ProbeResult{Handshake: true, Status: 200}
	}
	res := l.probeAny(context.Background(), "example.com", []string{"203.0.113.1", "203.0.113.2"}, 0)
	if !res.Works() {
		t.Fatalf("probeAny returned the block page: %+v", res)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want both addresses tried", calls)
	}
}

// A 200-status block page whose title sits past the old read window is still
// recognised.
func TestReadBlockPageReadsDeep200(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		body := strings.Repeat(" ", 10000) +
			`<html><head><title>Web Filter Violation</title></head><body>FortiGuard</body></html>`
		fmt.Fprintf(server, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n%s", body)
		server.Close()
	}()
	br := bufio.NewReader(client)
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	l := &Learner{opts: Options{Timeout: time.Second}}
	if got := l.readBlockPage(client, br, 200); got != "fortigate" {
		t.Fatalf("signature = %q, want fortigate", got)
	}
}

// A redirect whose Location is the filter's block page is a refusal.
func TestReadBlockPageChecksRedirectLocation(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		fmt.Fprint(server, "HTTP/1.1 302 Found\r\nLocation: https://blocked.fortinet.com/blocked\r\nContent-Length: 0\r\n\r\n")
		server.Close()
	}()
	br := bufio.NewReader(client)
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	l := &Learner{opts: Options{Timeout: time.Second}}
	if got := l.readBlockPage(client, br, 302); got != "fortigate" {
		t.Fatalf("signature = %q, want fortigate", got)
	}
}
