package split

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"egress/internal/core"
)

// SetInterceptor enables HTTPS interception for destinations the proxy has not
// already classified as blocked. The CA must be trusted by the browser.
func (p *Proxy) SetInterceptor(i *Interceptor) {
	p.mu.Lock()
	p.interceptor = i
	p.mu.Unlock()
}

func (p *Proxy) interceptorFor() *Interceptor {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.interceptor
}

// BlockObservation is what the proxy saw when it marked a host. It stays in
// memory: the path never reaches the profile, the feed or the logs.
type BlockObservation struct {
	Host     string
	Path     string
	Route    string
	Evidence string
}

// SetBlockCallback lets the caller route a host the moment its block page is
// seen. The Linux supervisor uses it to add the host's routes before the retry.
func (p *Proxy) SetBlockCallback(fn func(BlockObservation)) {
	p.mu.Lock()
	p.blockFn = fn
	p.routed = map[string]bool{}
	p.mu.Unlock()
}

// ensureBlockedRoute asks the supervisor to add a host's routes once. The
// proxy can learn a block from a probe as well as from an intercepted page, and
// both need the route before the next dial.
func (p *Proxy) ensureBlockedRoute(obs BlockObservation) {
	obs.Host = core.NormalizeDomain(obs.Host)
	if obs.Host == "" {
		return
	}
	p.mu.Lock()
	if p.routed == nil {
		p.routed = map[string]bool{}
	}
	if p.routed[obs.Host] {
		p.mu.Unlock()
		return
	}
	p.routed[obs.Host] = true
	fn := p.blockFn
	p.mu.Unlock()
	if fn != nil {
		fn(obs)
	}
}

const (
	// maxPathBlocks bounds the in-memory path memory so a hostile site cannot
	// grow it without limit.
	maxPathBlocks = 256
	pathBlockTTL  = 30 * time.Minute
)

func pathKey(host, path string) string { return host + " " + path }

// recordPathBlock remembers that a path answered with a filter page. It is a
// short-lived routing hint, not stored history.
func (p *Proxy) recordPathBlock(host, path string) {
	if path == "" {
		return
	}
	key := pathKey(host, path)
	now := time.Now()
	p.mu.Lock()
	if p.pathBlocks == nil {
		p.pathBlocks = map[string]time.Time{}
	}
	if _, ok := p.pathBlocks[key]; !ok {
		p.pathOrder = append(p.pathOrder, key)
	}
	p.pathBlocks[key] = now.Add(pathBlockTTL)
	if len(p.pathBlocks) > maxPathBlocks {
		// Rebuild instead of evicting a FIFO key: a relearned key keeps its
		// old order slot, and popping it would delete the fresh entry.
		live := make([]string, 0, len(p.pathBlocks))
		for k, exp := range p.pathBlocks {
			if now.After(exp) {
				delete(p.pathBlocks, k)
				continue
			}
			live = append(live, k)
		}
		sort.Slice(live, func(i, j int) bool { return p.pathBlocks[live[i]].After(p.pathBlocks[live[j]]) })
		if len(live) > maxPathBlocks {
			for _, k := range live[maxPathBlocks:] {
				delete(p.pathBlocks, k)
			}
			live = live[:maxPathBlocks]
		}
		p.pathOrder = live
	}
	p.mu.Unlock()
}

// pathIsBlocked reports whether this exact path was recently seen blocked.
func (p *Proxy) pathIsBlocked(host, path string) bool {
	key := pathKey(host, path)
	p.mu.Lock()
	defer p.mu.Unlock()
	expires, ok := p.pathBlocks[key]
	if !ok {
		return false
	}
	// An expired key stays in the map so its order slot is reused on relearn,
	// instead of appending a duplicate and growing pathOrder without bound.
	return time.Now().Before(expires)
}

// serveMITM terminates TLS for one CONNECT, reads the real request, and watches
// the response for an appliance block page. A block marks the host and the
// request is retried through the exit so the user does not see the page.
func (p *Proxy) serveMITM(w http.ResponseWriter, r *http.Request, host, target string) {
	interceptor := p.interceptorFor()
	if interceptor == nil {
		http.Error(w, "interception is not configured", http.StatusInternalServerError)
		return
	}
	cfg, err := interceptor.ServerConfig(host)
	if err != nil {
		http.Error(w, "interception: "+err.Error(), http.StatusInternalServerError)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		client.Close()
		return
	}
	// Bytes the client sent after CONNECT (the ClientHello) are already in the
	// hijacked reader. Preserve them as the TLS server's input.
	conn := &bufferedConn{Conn: client, r: buf.Reader}
	tlsClient := tls.Server(conn, cfg)
	_ = tlsClient.SetDeadline(time.Now().Add(20 * time.Second))
	if err := tlsClient.Handshake(); err != nil {
		tlsClient.Close()
		return
	}
	_ = tlsClient.SetDeadline(time.Time{})

	br := bufio.NewReader(tlsClient)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			tlsClient.Close()
			return
		}
		req.RequestURI = ""
		if req.URL.Scheme == "" {
			req.URL.Scheme = "https"
		}
		if req.URL.Host == "" {
			req.URL.Host = target
		}
		keep, err := p.forwardMITM(tlsClient, req, host, target)
		if err != nil || !keep {
			tlsClient.Close()
			return
		}
	}
}

// forwardMITM sends one request upstream, inspects an HTML response for a
// filter page, and either streams it to the client or retries it through the
// exit. The return value says whether the client connection stays usable.
func (p *Proxy) forwardMITM(client *tls.Conn, req *http.Request, host, target string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// A request body is replayed when a block page forces a retry. A body too
	// large to hold is streamed and simply not retried, never truncated.
	const maxReplayBody = 8 << 20
	var body []byte
	replayable := true
	if req.Body != nil && req.Body != http.NoBody {
		switch {
		case req.ContentLength >= 0 && req.ContentLength <= maxReplayBody:
			body, _ = io.ReadAll(io.LimitReader(req.Body, req.ContentLength))
			req.Body.Close()
			req.Body = io.NopCloser(bytes.NewReader(body))
			req.ContentLength = int64(len(body))
		case req.ContentLength < 0:
			body, _ = io.ReadAll(io.LimitReader(req.Body, maxReplayBody+1))
			if len(body) > maxReplayBody {
				replayable = false
				req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), req.Body))
			} else {
				req.Body.Close()
				req.Body = io.NopCloser(bytes.NewReader(body))
				req.ContentLength = int64(len(body))
			}
		default:
			replayable = false
		}
	}

	path := req.URL.Path
	// A path that already answered with a filter page goes straight to the
	// exit for a while instead of paying for the direct attempt again.
	mode := StateBlocked
	if !p.pathIsBlocked(host, path) {
		mode = p.decide(ctx, host)
	}
	route := "direct"
	if mode == StateBlocked {
		if p.tunnelReady() {
			route = "tunnel"
		} else {
			route = "relay"
		}
	}
	upstream, err := p.dialForMode(ctx, mode, target)
	if err != nil {
		writeProxyError(client, http.StatusBadGateway, "upstream: "+err.Error())
		return false, err
	}
	upTLS := tls.Client(upstream, &tls.Config{
		ServerName: host,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
		RootCAs:    p.upstreamRoots,
	})
	if err := upTLS.HandshakeContext(ctx); err != nil {
		upstream.Close()
		writeProxyError(client, http.StatusBadGateway, "upstream tls: "+err.Error())
		return false, err
	}
	defer upTLS.Close()
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	// A filter page is HTML. Ask for identity so the bytes are readable even
	// when the browser would otherwise negotiate gzip or brotli.
	req.Header.Del("Accept-Encoding")
	if err := req.Write(upTLS); err != nil {
		return false, err
	}
	upBr := bufio.NewReader(upTLS)
	resp, err := http.ReadResponse(upBr, req)
	if err != nil {
		upTLS.Close()
		return false, err
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		// A WebSocket or other upgrade: send the 101 and relay the decrypted
		// streams. There is no HTML to inspect. The buffered reader may hold
		// the first frames, so pipe through it.
		fmt.Fprintf(client, "HTTP/1.1 101 Switching Protocols\r\n")
		err := resp.Header.Write(client)
		if err == nil {
			// Header.Write leaves out the blank line that ends the headers.
			_, err = io.WriteString(client, "\r\n")
		}
		if err != nil {
			resp.Body.Close()
			upTLS.Close()
			return false, err
		}
		pipeConns(client, &bufferedConn{Conn: upTLS, r: upBr})
		return false, nil
	}

	if isHTMLResponse(resp.Header.Get("Content-Type")) {
		head, _ := io.ReadAll(io.LimitReader(resp.Body, probeBlockBytes))
		sig := responseBlockSignature(resp.StatusCode, htmlTitle(string(head)), head, resp.Header.Get("Location"))
		if sig != "" {
			p.markBlocked(host, string(EvidenceInterceptPage)+":"+sig, path, route)
			resp.Body.Close()
			if replayable && retrySafe(req, body) {
				if retry, rerr := p.retryMITM(ctx, req, host, target, body); rerr == nil {
					defer retry.Body.Close()
					if err := retry.Write(client); err != nil {
						return false, err
					}
					return keepAlive(req, retry), nil
				} else {
					p.log.Printf("proxy: intercept retry for %s failed: %v", host, rerr)
				}
			} else {
				p.log.Printf("proxy: %s was blocked but the request is not safe to retry", host)
			}
			// The retry failed or was not possible. Send what we have so the
			// request completes rather than hanging the browser.
			resp.Body = io.NopCloser(bytes.NewReader(head))
			resp.ContentLength = int64(len(head))
			resp.Header.Del("Transfer-Encoding")
			resp.Header.Set("Content-Length", strconv.Itoa(len(head)))
		} else {
			resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(head), resp.Body))
		}
	}

	defer resp.Body.Close()
	if err := resp.Write(client); err != nil {
		return false, err
	}
	return keepAlive(req, resp), nil
}

func keepAlive(req *http.Request, resp *http.Response) bool {
	return !req.Close && !resp.Close
}

// retrySafe reports whether repeating the request cannot repeat a side
// effect. A request with no body is safe; GET, HEAD and OPTIONS are safe even
// with one. A POST with a body is not.
func retrySafe(req *http.Request, body []byte) bool {
	// Only idempotent methods. An empty POST, PATCH or DELETE can still have a
	// side effect, so an empty body is not enough on its own.
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

// retryMITM repeats the request through the blocked-destination path after a
// block page has been seen.
func (p *Proxy) retryMITM(ctx context.Context, req *http.Request, host, target string, body []byte) (*http.Response, error) {
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	upstream, err := p.dialForMode(ctx, StateBlocked, target)
	if err != nil {
		return nil, err
	}
	upTLS := tls.Client(upstream, &tls.Config{
		ServerName: host,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
		RootCAs:    p.upstreamRoots,
	})
	if err := upTLS.HandshakeContext(ctx); err != nil {
		upstream.Close()
		return nil, err
	}
	if err := req.Write(upTLS); err != nil {
		upTLS.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(upTLS), req)
	if err != nil {
		upTLS.Close()
		return nil, err
	}
	resp.Body = &connBody{ReadCloser: resp.Body, conn: upTLS}
	return resp, nil
}

// dialForMode opens the upstream for a decision. A blocked destination uses
// the tunnel when it is up, then the SOCKS relay, then direct.
func (p *Proxy) dialForMode(ctx context.Context, mode DomainState, target string) (net.Conn, error) {
	if mode == StateBlocked {
		if conn := p.tryExit(ctx, target); conn != nil {
			return conn, nil
		}
		// A just-blocked host can race the route and peer update. Retry once
		// after a short pause instead of failing the first request.
		select {
		case <-time.After(500 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if conn := p.tryExit(ctx, target); conn != nil {
			return conn, nil
		}
	}
	conn, err := p.dial(ctx, "tcp", target)
	if err == nil {
		p.direct.Add(1)
	}
	return conn, err
}

// tryExit opens a blocked destination through the tunnel, then the SOCKS
// relay. The relay needs a device credential; without one it is skipped
// rather than attempted and logged as a failure.
func (p *Proxy) tryExit(ctx context.Context, target string) net.Conn {
	if p.tunnelReady() {
		if conn, err := p.dial(ctx, "tcp", target); err == nil {
			p.relayed.Add(1)
			return conn
		}
	}
	if !p.relayReady() {
		p.noteNoRelayCreds()
		return nil
	}
	if conn, err := p.socksDial(ctx, p.relayAddr, p.user, p.pass, target); err == nil {
		p.relayed.Add(1)
		return conn
	}
	return nil
}

func (p *Proxy) relayReady() bool { return p.user != "" && p.pass != "" }

func (p *Proxy) noteNoRelayCreds() {
	p.mu.Lock()
	warned := p.warnedNoCreds
	p.warnedNoCreds = true
	p.mu.Unlock()
	if !warned {
		p.log.Printf("proxy: no relay credential; the SOCKS fallback is skipped")
	}
}

// markBlocked records the host so the next request goes through the exit. The
// evidence names the filter whose page was seen.
func (p *Proxy) markBlocked(host, evidence, path, route string) {
	host = core.NormalizeDomain(host)
	if host == "" {
		return
	}
	now := time.Now()
	p.mu.Lock()
	p.profile.AddBlocked(host, Evidence(evidence), now)
	if err := p.profile.Save(p.path); err != nil {
		p.log.Printf("proxy: save profile after block: %v", err)
	}
	p.mu.Unlock()
	p.recordPathBlock(host, path)
	p.ensureBlockedRoute(BlockObservation{Host: host, Path: path, Route: route, Evidence: evidence})
}

func isHTMLResponse(contentType string) bool {
	ct := strings.ToLower(contentType)
	return ct == "" || strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml")
}

// responseBlockSignature checks the body/title with the shared detector and the
// redirect target, which can be the only place the appliance names itself.
func responseBlockSignature(status int, title string, body []byte, location string) string {
	return blockPageSignature(status, title, string(body), location)
}

func writeProxyError(w io.Writer, status int, message string) {
	body := message + "\n"
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

type connBody struct {
	io.ReadCloser
	conn net.Conn
}

func (b *connBody) Close() error {
	err := b.ReadCloser.Close()
	if b.conn != nil {
		b.conn.Close()
	}
	return err
}
