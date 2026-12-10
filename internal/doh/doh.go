package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"egress/internal/core"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Resolver is both the DoH client and the local plain-DNS server on
// 127.0.0.1:7103. Queries arrive over UDP or TCP, go out as RFC 8484 POSTs, and
// the answers come back untouched, so EDNS, DNSSEC and large responses all
// behave the same way they do upstream.
//
// The bootstrap is in-process: dns.breadway.dev is resolved by dialling the
// network gateway directly, never the system resolver. That is what makes the
// DoH client independent of whatever DNS the system is currently using, so it
// cannot deadlock against its own listener, and no per-domain routing rule is
// needed.
type Resolver struct {
	url        string
	listenAddr string

	mu        sync.RWMutex
	host      string
	gateway   string
	addrs     []string
	localAddr string

	client    *http.Client
	fallbacks []*fallback
	log       *log.Logger
	// failures counts consecutive failed lookups across queries. The
	// supervisor uses it to notice a wedged client that is still serving a
	// listening socket.
	failures atomic.Int32
	// lookup swaps in tests: production is exchange, tests echo canned
	// answers so TCP/UDP framing is covered without network.
	lookup func(context.Context, []byte) ([]byte, error)
	// Ready and NotReady bookend the serving loop: the installer uses the
	// marker to prove the process answering is the one it started.
	Ready    func() error
	NotReady func()
	// observer, when set, sees every forwarded answer. Split mode uses it to
	// learn blocked domains and route their addresses.
	observer func(domain string, ips []net.IP, ttl time.Duration)
}

func New(gateway string, logger *log.Logger) *Resolver {
	r := &Resolver{
		url:        core.DoHURL,
		listenAddr: core.DoHListenAddr,
		host:       core.DoHHost,
		gateway:    gateway,
		// Seed with every known address, then the last addresses that worked,
		// so the very first query works even if the gateway resolver is
		// unavailable, slow, or returns a blocked one.
		addrs: mergeAddresses(loadSavedAddrs(), core.KnownAddrs...),
		log:   logger,
	}
	transport := r.newTransport()
	r.client = &http.Client{Transport: transport, Timeout: 10 * time.Second}
	r.fallbacks = parseFallbacks(core.DoHFallbackBootstrap)
	r.lookup = r.exchange
	return r
}

// newTransport builds the HTTP/2 DoH transport. A fresh one is installed by
// Reset when pooled connections stop working.
func (r *Resolver) newTransport() *http.Transport {
	return &http.Transport{
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{ServerName: core.DoHHost, MinVersion: tls.VersionTLS12},
		DialContext:           r.dial,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
		TLSHandshakeTimeout:   8 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// LocalAddr is the address Serve actually bound. It matters when listenAddr
// asks for port zero, where the kernel chooses the port.
func (r *Resolver) LocalAddr() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.localAddr
}

func (r *Resolver) SetGateway(gateway string) {
	if gateway == "" {
		return
	}
	r.mu.Lock()
	r.gateway = gateway
	r.mu.Unlock()
}

// CloseIdle drops pooled DoH connections. The supervisor calls it on network
// change so queries do not keep using established connections bound to the
// old interface.
func (r *Resolver) CloseIdle() {
	r.mu.RLock()
	client := r.client
	r.mu.RUnlock()
	if client != nil {
		client.CloseIdleConnections()
	}
}

// ConsecutiveFailures reports how many lookups have failed in a row since the
// last answer. A listening port on 127.0.0.1:7103 does not prove the upstream
// path works, so the supervisor watches this instead of the socket.
func (r *Resolver) ConsecutiveFailures() int {
	return int(r.failures.Load())
}

// SetObserver installs a callback for every forwarded answer. Split mode sets
// this to learn blocked destinations.
func (r *Resolver) SetObserver(fn func(domain string, ips []net.IP, ttl time.Duration)) {
	r.mu.Lock()
	r.observer = fn
	r.mu.Unlock()
}

// observe parses one query/answer pair and hands the A records to the observer.
// Parsing a 100-byte message is cheap next to the HTTPS round trip.
func (r *Resolver) observe(query, resp []byte) {
	r.mu.RLock()
	fn := r.observer
	r.mu.RUnlock()
	if fn == nil {
		return
	}
	domain := core.DNSQueryName(query)
	if domain == "" {
		return
	}
	ips, ttl := core.DNSAnswerIPv4(resp)
	if len(ips) == 0 {
		return
	}
	fn(domain, ips, ttl)
}

// Reset rebuilds the HTTP client and re-runs the bootstrap. A long-lived pool
// can fill with connections a NAT or middlebox has silently discarded, and a
// fresh transport is the only way out short of restarting the process. The
// seeded Aegis address survives a failed bootstrap, so Reset never leaves the
// resolver without a target.
func (r *Resolver) Reset() {
	r.mu.Lock()
	old := r.client
	r.client = &http.Client{Transport: r.newTransport(), Timeout: 10 * time.Second}
	r.mu.Unlock()
	if old != nil {
		old.CloseIdleConnections()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.refresh(ctx); err != nil {
		r.log.Printf("doh reset: bootstrap failed, keeping %v: %v", r.targets(), err)
	}
}

func (r *Resolver) targets() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.addrs...)
}

// dialTargets puts the authenticated tunnel address first. It stays reachable
// when a restrictive network blocks Aegis's public address; TLS still verifies
// dns.breadway.dev, so a wrong address fails closed.
func (r *Resolver) dialTargets() []string {
	return append([]string{core.AegisTunnelIP}, r.targets()...)
}

// dial ignores the address the transport asks for and connects to one of the
// resolved Aegis addresses instead. TLS still verifies dns.breadway.dev, so a
// wrong address fails closed.
func (r *Resolver) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	var lastErr error

	for _, ip := range r.dialTargets() {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}

	if err := r.refresh(ctx); err != nil {
		if lastErr == nil {
			lastErr = err
		}
		return nil, lastErr
	}

	for _, ip := range r.dialTargets() {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no address for " + core.DoHHost)
	}
	return nil, lastErr
}

// refresh resolves the DoH host through the gateway resolver only. It is never
// called from refresh itself, so it cannot recurse.
func (r *Resolver) refresh(ctx context.Context) error {
	r.mu.RLock()
	gateway := r.gateway
	r.mu.RUnlock()

	var resolver *net.Resolver
	if gateway != "" {
		gw := gateway
		resolver = &net.Resolver{
			PreferGo:     true,
			StrictErrors: false,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 3 * time.Second}
				return d.DialContext(ctx, "udp", net.JoinHostPort(gw, "53"))
			},
		}
	} else {
		// No gateway (boot before the default route exists, or supervise
		// started early): the system resolver may be this process's own
		// listener, which would deadlock the bootstrap against itself.
		// Keep the seeded Aegis address instead.
		r.log.Printf("no gateway for bootstrap; keeping the seeded address")
		return nil
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	ips, err := resolver.LookupHost(lookupCtx, r.host)
	if err != nil {
		return err
	}

	v4 := make([]string, 0, len(ips))
	for _, ip := range ips {
		if net.ParseIP(ip).To4() != nil {
			v4 = append(v4, ip)
		}
	}
	if len(v4) == 0 {
		return errors.New("no IPv4 address for " + r.host)
	}

	r.mu.Lock()
	r.addrs = mergeAddresses(v4, core.KnownAddrs...)
	saved := append([]string(nil), r.addrs...)
	r.mu.Unlock()
	saveAddrs(saved)
	r.log.Printf("bootstrap %s via gateway %q: %v", r.host, gateway, v4)
	return nil
}

// savedAddrsPath keeps the last working addresses across restarts. The
// resolver is the thing that has to work when everything else is down, so it
// cannot depend on a fresh bootstrap.
func savedAddrsPath() string { return filepath.Join(core.StateDir(), "doh-addrs.json") }

func loadSavedAddrs() []string {
	data, err := os.ReadFile(savedAddrsPath())
	if err != nil {
		return nil
	}
	var addrs []string
	if err := json.Unmarshal(data, &addrs); err != nil {
		return nil
	}
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		if net.ParseIP(addr) != nil {
			out = append(out, addr)
		}
	}
	return out
}

func saveAddrs(addrs []string) {
	data, err := json.Marshal(addrs)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(savedAddrsPath()), 0700); err != nil {
		return
	}
	tmp := savedAddrsPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return
	}
	_ = os.Rename(tmp, savedAddrsPath())
}

// mergeAddresses puts the seeded known addresses first, then the bootstrap
// answer. The gateway can return an address the network now blocks, and the
// seeded addresses are the ones the operator knows are allowed, so they must
// be tried before the stale answer rather than after it.
func mergeAddresses(addrs []string, seeds ...string) []string {
	seen := make(map[string]bool, len(addrs)+len(seeds))
	out := make([]string, 0, len(addrs)+len(seeds))
	for _, seed := range seeds {
		if seed == "" || seen[seed] {
			continue
		}
		seen[seed] = true
		out = append(out, seed)
	}
	for _, addr := range addrs {
		if seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	return out
}

func (r *Resolver) exchange(ctx context.Context, query []byte) ([]byte, error) {
	body, err := r.exchangeOnce(ctx, query)
	if err == nil {
		r.failures.Store(0)
		return body, nil
	}
	// A pooled connection can die underneath a long-lived process (NAT or
	// middlebox idle timeout). The log line says "reused connection died",
	// and retrying on the same pool keeps hitting it, so drop the pool and
	// try one fresh connection before counting the lookup as failed. Skip
	// the retry when the caller's deadline is already spent: the next query
	// will use the fresh pool anyway.
	r.CloseIdle()
	if ctx.Err() == nil {
		body, retryErr := r.exchangeOnce(ctx, query)
		if retryErr == nil {
			r.failures.Store(0)
			return body, nil
		}
		err = retryErr
	}
	// The primary path is dead for this query. Try a public resolver rather
	// than handing the application a failure: on a blocked network the
	// difference is "no internet" versus "works, unfiltered". The fallback
	// chain gets its own bounded context: the caller's deadline has usually
	// been spent by the primary and its retry, and inheriting it would fail
	// every fallback instantly and arm their cooldowns.
	fbCtx, cancel := context.WithTimeout(context.Background(), fallbackBudget)
	defer cancel()
	if body, ferr := r.exchangeFallbacks(fbCtx, query); ferr == nil {
		r.failures.Store(0)
		return body, nil
	}
	failures := r.failures.Add(1)
	if failures >= core.DoHResetAfterFailures {
		r.log.Printf("doh: %d consecutive lookup failures, rebuilding the client", failures)
		r.Reset()
	}
	return nil, err
}

func (r *Resolver) exchangeOnce(ctx context.Context, query []byte) ([]byte, error) {
	// Trace how far each lookup gets: TCP connect, TLS handshake, first
	// response byte, or a reused pool connection. On failure the stages say
	// whether the path is dead (no connect), the handshake stalls, or the
	// server never answers. Same log volume as before: one line per failed
	// lookup, nothing on success.
	var stages dohStages
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			stages.reused = info.Reused
		},
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				stages.tcp = true
			}
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				stages.tls = true
			}
		},
		GotFirstResponseByte: func() {
			stages.http = true
		},
	}
	ctx = httptrace.WithClientTrace(ctx, trace)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	r.mu.RLock()
	client := r.client
	r.mu.RUnlock()

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DoH lookup failed (%s): %v", stages.describe(), err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH returned %s", resp.Status)
	}
	if len(body) < 12 {
		return nil, errors.New("short DNS response")
	}
	r.log.Printf("doh: query %d bytes, answer %d bytes", len(query), len(body))
	return body, nil
}

// ednsUDPSize returns the buffer size the client advertised via EDNS, or
// 512 when the query carries none. Malformed queries get the default: the
// answer still goes out, just conservatively sized.
func ednsUDPSize(query []byte) int {
	const defaultSize = 512
	if len(query) < 12 {
		return defaultSize
	}
	qd := int(binary.BigEndian.Uint16(query[4:6]))
	an := int(binary.BigEndian.Uint16(query[6:8]))
	ns := int(binary.BigEndian.Uint16(query[8:10]))
	ar := int(binary.BigEndian.Uint16(query[10:12]))

	pos := 12
	for i := 0; i < qd; i++ {
		end, ok := skipDNSName(query, pos)
		if !ok || end+4 > len(query) {
			return defaultSize
		}
		pos = end + 4 // type + class
	}
	for i := 0; i < an+ns; i++ {
		end, ok := skipDNSName(query, pos)
		if !ok || end+10 > len(query) {
			return defaultSize
		}
		rdlen := int(binary.BigEndian.Uint16(query[end+8 : end+10]))
		pos = end + 10 + rdlen
		if pos > len(query) {
			return defaultSize
		}
	}
	for i := 0; i < ar; i++ {
		if pos >= len(query) {
			return defaultSize
		}
		if query[pos] == 0 {
			pos++ // OPT uses the root name
		} else {
			end, ok := skipDNSName(query, pos)
			if !ok {
				return defaultSize
			}
			pos = end
		}
		if pos+10 > len(query) {
			return defaultSize
		}
		rrtype := binary.BigEndian.Uint16(query[pos : pos+2])
		size := int(binary.BigEndian.Uint16(query[pos+2 : pos+4]))
		rdlen := int(binary.BigEndian.Uint16(query[pos+8 : pos+10]))
		if rrtype == 41 { // OPT
			if size < 512 {
				return defaultSize
			}
			return size
		}
		pos += 10 + rdlen
		if pos > len(query) {
			return defaultSize
		}
	}
	return defaultSize
}

// skipDNSName advances past a possibly-compressed domain name, reporting
// where it ends. A compression pointer terminates the name.
func skipDNSName(msg []byte, pos int) (int, bool) {
	for {
		if pos >= len(msg) {
			return 0, false
		}
		l := int(msg[pos])
		if l == 0 {
			return pos + 1, true
		}
		if l&0xC0 == 0xC0 {
			if pos+1 >= len(msg) {
				return 0, false
			}
			return pos + 2, true
		}
		if l&0xC0 != 0 || pos+1+l > len(msg) {
			return 0, false
		}
		pos += 1 + l
	}
}

// TruncateUDP cuts resp to size with the TC bit set when it had to cut, so
// the client retries over TCP instead of receiving a silently truncated
// datagram. Short responses pass through untouched.
func TruncateUDP(resp []byte, size int) []byte {
	if len(resp) <= size || len(resp) < 12 {
		return resp
	}
	out := append([]byte(nil), resp[:size]...)
	out[2] |= 0x02 // TC
	return out
}

type dohStages struct {
	reused bool
	tcp    bool
	tls    bool
	http   bool
}

func (s dohStages) describe() string {
	if s.http {
		return "server answered, body failed"
	}
	if s.tls {
		return "TLS done, no response"
	}
	if s.tcp {
		return "TCP connected, TLS stalled"
	}
	if s.reused {
		return "reused connection died"
	}
	return "no TCP connection"
}

func (r *Resolver) Serve(ctx context.Context) error {
	udp, err := net.ListenPacket("udp", r.listenAddr)
	if err != nil {
		return fmt.Errorf("udp %s: %w", r.listenAddr, err)
	}
	addr := r.listenAddr
	if _, port, herr := net.SplitHostPort(r.listenAddr); herr == nil && port == "0" {
		addr = udp.LocalAddr().String()
	}
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		udp.Close()
		return fmt.Errorf("tcp %s: %w", addr, err)
	}
	r.mu.Lock()
	r.localAddr = addr
	r.mu.Unlock()

	go func() {
		<-ctx.Done()
		udp.Close()
		tcp.Close()
	}()

	// The adapter is pointed at 127.0.0.1, which is port 53. Serving only the
	// internal port left every application on the DHCP secondary, which on a
	// filtered network is the resolver this tool exists to avoid. Bind the
	// system port too; failure is not fatal, because 7103 still serves the
	// components that dial it by name.
	if host, port, herr := net.SplitHostPort(addr); herr == nil && host != "" && port != "0" {
		systemAddr := net.JoinHostPort(host, "53")
		if sysUDP, uerr := net.ListenPacket("udp", systemAddr); uerr == nil {
			go func() {
				<-ctx.Done()
				sysUDP.Close()
			}()
			go r.serveUDP(sysUDP)
			r.log.Printf("DoH resolver also answering system DNS on %s", systemAddr)
		} else {
			r.log.Printf("could not take %s (%v); system DNS will use the fallback", systemAddr, uerr)
		}
		if sysTCP, terr := net.Listen("tcp", systemAddr); terr == nil {
			go func() {
				<-ctx.Done()
				sysTCP.Close()
			}()
			go r.serveTCP(sysTCP)
		}
	}

	go r.serveTCP(tcp)
	r.log.Printf("DoH resolver listening on %s", addr)
	if r.Ready != nil {
		if err := r.Ready(); err != nil {
			r.log.Printf("could not write the readiness marker: %v", err)
		}
	}
	r.serveUDP(udp)
	if r.NotReady != nil {
		r.NotReady()
	}
	return nil
}

func (r *Resolver) serveUDP(conn net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		query := make([]byte, n)
		copy(query, buf[:n])
		go func(query []byte, addr net.Addr) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			resp, err := r.lookup(ctx, query)
			if err != nil {
				r.log.Printf("DoH lookup failed: %v", err)
				return
			}
			r.observe(query, resp)
			// A non-EDNS client with a 512-byte buffer cannot use an
			// oversized datagram: recvfrom truncates it and the client
			// retries instead of falling back to TCP. Cut to the
			// advertised size with TC set so the retry goes over TCP.
			resp = TruncateUDP(resp, ednsUDPSize(query))
			if _, err := conn.WriteTo(resp, addr); err != nil {
				r.log.Printf("udp write: %v", err)
			}
		}(query, addr)
	}
}

func (r *Resolver) serveTCP(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go r.handleTCP(conn)
	}
}

func (r *Resolver) handleTCP(conn net.Conn) {
	defer conn.Close()
	for {
		conn.SetDeadline(time.Now().Add(30 * time.Second))

		var header [2]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(header[:]))
		if size == 0 {
			return
		}
		query := make([]byte, size)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		resp, err := r.lookup(ctx, query)
		cancel()
		if err != nil {
			r.log.Printf("DoH lookup failed: %v", err)
			return
		}
		r.observe(query, resp)
		if len(resp) > 65535 {
			return
		}

		var prefix [2]byte
		binary.BigEndian.PutUint16(prefix[:], uint16(len(resp)))
		if _, err := conn.Write(prefix[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

// SetFallbackSpec replaces the public fallback chain, for a signed profile that
// names its own resolvers. An empty spec disables fallbacks.
func (r *Resolver) SetFallbackSpec(spec string) {
	fbs := parseFallbacks(spec)
	r.mu.Lock()
	r.fallbacks = fbs
	r.mu.Unlock()
}
