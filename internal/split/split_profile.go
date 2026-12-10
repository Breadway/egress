package split

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"egress/internal/core"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	splitSeedURL     = "https://bypass.breadway.dev/api/seed"
	splitReportURL   = "https://bypass.breadway.dev/api/blocked-report"
	splitReportEvery = 5 * time.Minute
	splitReportBatch = 20
	splitQueueMax    = 400
	splitHTTPTimeout = 10 * time.Second
)

// EvidenceFeed marks a domain learned from another device rather than probed
// here.
const EvidenceFeed Evidence = "feed"

type feedDomain struct {
	Domain    string `json:"domain"`
	Evidence  string `json:"evidence"`
	Count     int    `json:"count"`
	Contested bool   `json:"contested,omitempty"`
	ServedBy  string `json:"served_by,omitempty"`
	Unserved  bool   `json:"unserved,omitempty"`
	// Recheck asks the device that believes the domain is allowed to probe
	// again; Verify asks the device that believes it is blocked to confirm.
	Recheck bool `json:"recheck,omitempty"`
	Verify  bool `json:"verify,omitempty"`
}

type feedProtocol struct {
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Count    int    `json:"count"`
}

// DirectExit is an exit a client dials itself. The endpoint is host:port of
// the TLS listener that carries the WebSocket upgrade, and Path is where the
// relay answers.
type DirectExit struct {
	ID        string `json:"id"`
	Label     string `json:"label,omitempty"`
	Transport string `json:"transport,omitempty"` // tls (default) or derp
	Endpoint  string `json:"endpoint"`
	Path      string `json:"path,omitempty"`
	PubKey    string `json:"pubkey"`
	RelayKey  string `json:"relay_key,omitempty"`
	// Device is the peer-exit device id to announce use against. A registered
	// DERP exit carries it so the exit server knows which client to add.
	Device   string `json:"device,omitempty"`
	Priority int    `json:"priority,omitempty"`
}

type feedResponse struct {
	Version   int            `json:"version"`
	NetworkID string         `json:"network_id"`
	Domains   []feedDomain   `json:"domains"`
	Protocols []feedProtocol `json:"protocols,omitempty"`
	Exits     []DirectExit   `json:"exits,omitempty"`
	// Assignments maps a destination prefix to the exit Charon assigned it.
	// The client routes a learned block to that exit when it needs the
	// residential path, and to the cloud exit otherwise.
	Assignments map[string]string `json:"assignments,omitempty"`
	// Served maps a domain to the exit Charon assigned it. A client uses it
	// with the addresses it resolved itself, so anycast addresses that differ
	// from Charon's prefixes still follow the right exit.
	Served map[string]string `json:"served,omitempty"`
	// HubRelayKey is the hub's DERP identity, used when its public address is
	// unreachable.
	HubRelayKey string `json:"hub_relay_key,omitempty"`
	// Refresh lists due sites this client has been leased to re-verify.
	Refresh []feedDomain `json:"refresh,omitempty"`
}

type splitDomainReport struct {
	Domain   string `json:"domain"`
	State    string `json:"state,omitempty"`
	Evidence string `json:"evidence"`
	Final    bool   `json:"final,omitempty"`
}

type splitProtocolReport struct {
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Evidence string `json:"evidence"`
}

type splitReport struct {
	Device    string                `json:"device"`
	NetworkID string                `json:"network_id"`
	Aliases   []string              `json:"aliases,omitempty"`
	Domains   []splitDomainReport   `json:"domains"`
	Protocols []splitProtocolReport `json:"protocols,omitempty"`
}

// splitReporter batches newly blocked domains and shares the merged feed.
// Reporting is limited to domains this device classified as blocked; no
// requests, timestamps or browsing history leave the machine.
type splitReporter struct {
	mu       sync.Mutex
	feedMu   sync.Mutex
	device   string
	network  string
	aliases  []string
	dir      string
	queue    map[string]Evidence
	client   *http.Client
	log      *log.Logger
	disabled bool

	// protocols is what this device last observed about outbound protocols;
	// protocolsDirty is set when they have not been shared yet.
	protocols      []splitProtocolReport
	protocolsDirty bool
	// refreshFunc receives due-site jobs leased by the server.
	refreshFunc func([]feedDomain)

	// test hooks
	seedURL    string
	reportURL  string
	mergeFunc  func([]feedDomain, []feedProtocol)
	exitsFunc  func([]DirectExit)
	assignFunc func(map[string]string)
	servedFunc func(map[string]string)
	hubKeyFunc func(string)
}

func newSplitReporter(network, dir string, logger *log.Logger) *splitReporter {
	if dir == "" {
		dir = ProfileDir()
	}
	r := &splitReporter{
		device:  deviceIDAt(dir),
		dir:     dir,
		network: network,
		queue:   map[string]Evidence{},
		client: &http.Client{
			Timeout: splitHTTPTimeout,
			Transport: &http.Transport{
				DialContext: core.ControlDialContext,
			},
		},
		log:       logger,
		seedURL:   splitSeedURL,
		reportURL: splitReportURL,
	}
	if _, err := os.Stat(filepath.Join(dir, "split-no-report")); err == nil {
		r.disabled = true
		r.log.Printf("split: reporting disabled by split-no-report")
	}
	return r
}

func (r *splitReporter) SetNetwork(network string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if network == r.network {
		return
	}
	r.network = network
}

// SetAliases converts legacy keys to feed IDs and remembers them for the next
// report and feed fetch. Legacy gateway keys are kept ahead of older canonical
// IDs, and the list is capped to the server's merge limit.
func (r *splitReporter) SetAliases(aliases []string) {
	seen := map[string]bool{}
	ids := make([]string, 0, len(aliases))
	legacy := make([]string, 0, len(aliases))
	for _, alias := range aliases {
		alias = strings.TrimSpace(alias)
		if alias == "" {
			continue
		}
		id := NetworkID(alias)
		if seen[id] {
			continue
		}
		seen[id] = true
		if strings.Contains(alias, "|") {
			legacy = append(legacy, id)
			continue
		}
		ids = append(ids, id)
	}
	const maxAliases = 8
	merged := append(legacy, ids...)
	if len(merged) > maxAliases {
		merged = merged[:maxAliases]
	}
	r.mu.Lock()
	r.aliases = merged
	r.mu.Unlock()
}

func (r *splitReporter) Report(domain string, evidence Evidence) {
	if r.disabled {
		return
	}
	domain = core.NormalizeDomain(domain)
	if domain == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.queue) >= splitQueueMax {
		return
	}
	r.queue[domain] = evidence
}

func (r *splitReporter) pending() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.queue)
}

const (
	// splitFeedEvery bounds how stale the shared table, the exit verdicts and
	// the re-verification leases can get. It used to be fetched only at
	// startup, so a failed first fetch (the resolver is still coming up) or a
	// verdict that changed later never reached the device.
	splitFeedEvery = 10 * time.Minute
)

// Run flushes the queue on a timer and refreshes the feed on its own schedule.
func (r *splitReporter) Run(ctx context.Context) {
	if r.disabled {
		return
	}
	go r.feedLoop(ctx)
	tick := time.NewTicker(splitReportEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_ = r.flush(ctx)
		}
	}
}

// feedLoop fetches at startup (retrying while the resolver comes up), then on
// a timer.
func (r *splitReporter) feedLoop(ctx context.Context) {
	for _, delay := range []time.Duration{0, 15 * time.Second, time.Minute} {
		if delay > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
		if r.fetchFeed(ctx) == nil {
			break
		}
	}
	tick := time.NewTicker(splitFeedEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_ = r.fetchFeed(ctx)
		}
	}
}

func (r *splitReporter) flush(ctx context.Context) error {
	r.mu.Lock()
	if len(r.queue) == 0 && !r.protocolsDirty {
		r.mu.Unlock()
		return nil
	}
	network := r.network
	device := r.device
	aliases := append([]string(nil), r.aliases...)
	batch := make([]splitDomainReport, 0, len(r.queue))
	for domain, evidence := range r.queue {
		batch = append(batch, splitDomainReport{Domain: domain, State: "blocked", Evidence: string(evidence)})
		if len(batch) >= splitReportBatch {
			break
		}
	}
	protocols := r.protocols
	if !r.protocolsDirty {
		protocols = nil
	}
	r.mu.Unlock()

	payload, err := json.Marshal(splitReport{
		Device:    device,
		NetworkID: NetworkID(network),
		Aliases:   aliases,
		Domains:   batch,
		Protocols: protocols,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.reportURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		log.Printf("split: report failed, keeping %d queued: %v", len(batch), err)
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("split: report rejected: %s", resp.Status)
		return errors.New(resp.Status)
	}
	r.mu.Lock()
	for _, d := range batch {
		delete(r.queue, d.Domain)
	}
	r.protocolsDirty = false
	r.mu.Unlock()
	log.Printf("split: reported %d domains for %s", len(batch), network)
	return nil
}

func (r *splitReporter) fetchFeed(ctx context.Context) error {
	if r.disabled {
		return nil
	}
	r.feedMu.Lock()
	defer r.feedMu.Unlock()
	r.mu.Lock()
	network := r.network
	aliases := append([]string(nil), r.aliases...)
	r.mu.Unlock()

	u := r.seedURL + "?n=" + NetworkID(network)
	if len(aliases) > 0 {
		u += "&alias=" + url.QueryEscape(strings.Join(aliases, ","))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		log.Printf("split: feed fetch failed: %v", err)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("split: feed status %s", resp.Status)
		return fmt.Errorf("feed status %s", resp.Status)
	}
	var feed feedResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&feed); err != nil {
		log.Printf("split: feed decode: %v", err)
		return err
	}
	log.Printf("split: feed has %d domains and %d protocol notes", len(feed.Domains), len(feed.Protocols))
	r.merge(feed.Domains, feed.Protocols)
	r.mergeExits(feed.Exits)
	r.mergeAssignments(feed.Assignments)
	r.mergeServed(feed.Served)
	r.mergeHubKey(feed.HubRelayKey)
	r.refreshDue(feed.Refresh)
	return nil
}

// mergeHubKey hands the hub's DERP identity to the controller, which caches it
// so the fallback still works when the control plane is unreachable.
func (r *splitReporter) mergeHubKey(key string) {
	r.mu.Lock()
	cb := r.hubKeyFunc
	r.mu.Unlock()
	if cb != nil && key != "" {
		cb(key)
	}
}

// SetHubKeyFunc receives the hub relay key with the feed.
func (r *splitReporter) SetHubKeyFunc(fn func(string)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hubKeyFunc = fn
}

// mergeAssignments hands Charon's prefix-to-exit map to the controller.
func (r *splitReporter) mergeAssignments(assignments map[string]string) {
	r.mu.Lock()
	cb := r.assignFunc
	r.mu.Unlock()
	if cb != nil {
		cb(assignments)
	}
}

// SetAssignFunc receives Charon's prefix-to-exit assignments with the feed.
func (r *splitReporter) SetAssignFunc(fn func(map[string]string)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.assignFunc = fn
}

// mergeServed hands Charon's domain-to-exit map to the controller.
func (r *splitReporter) mergeServed(served map[string]string) {
	r.mu.Lock()
	cb := r.servedFunc
	r.mu.Unlock()
	if cb != nil {
		cb(served)
	}
}

// SetServedFunc receives Charon's domain-to-exit map with the feed.
func (r *splitReporter) SetServedFunc(fn func(map[string]string)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.servedFunc = fn
}

// mergeExits hands the direct exit list to the controller. Exits are optional
// and may be absent on an older server, which simply means none.
func (r *splitReporter) mergeExits(exits []DirectExit) {
	r.mu.Lock()
	cb := r.exitsFunc
	r.mu.Unlock()
	if cb != nil {
		cb(exits)
	}
}

// merge writes feed entries into the profile as blocked. It is called from the
// reporter goroutine, so the caller does it through the controller to keep the
// profile lock honest.
func (r *splitReporter) merge(domains []feedDomain, protocols []feedProtocol) {
	r.mu.Lock()
	cb := r.mergeFunc
	r.mu.Unlock()
	if cb != nil {
		cb(domains, protocols)
	}
}

// mergeFunc is installed by the split controller.
// SetExitsFunc receives the direct exits published with the feed.
func (r *splitReporter) SetExitsFunc(fn func([]DirectExit)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.exitsFunc = fn
}

func (r *splitReporter) SetMergeFunc(fn func([]feedDomain, []feedProtocol)) {
	r.mu.Lock()
	r.mergeFunc = fn
	r.mu.Unlock()
}

// ReportFinal shares the answer to a re-check or verification the server asked
// for while resolving a conflict. It is sent immediately: the whole point is
// to settle the domain without waiting for the batch timer.
// ReportFinal shares the answer to a re-check or verification the server
// asked for while resolving a conflict.
func (r *splitReporter) ReportFinal(ctx context.Context, domain, state, evidence string) {
	r.ReportObservation(ctx, domain, state, evidence, true)
}

// refreshDue hands leased refresh jobs to the caller. The work itself belongs
// to the controller, which owns probing.
func (r *splitReporter) refreshDue(due []feedDomain) {
	r.mu.Lock()
	cb := r.refreshFunc
	r.mu.Unlock()
	if cb != nil && len(due) > 0 {
		cb(due)
	}
}

func (r *splitReporter) SetRefreshFunc(fn func([]feedDomain)) {
	r.mu.Lock()
	r.refreshFunc = fn
	r.mu.Unlock()
}

// ReportObservation shares one observation. final marks it as the answer to a
// conflict re-check rather than a routine verification.
func (r *splitReporter) ReportObservation(ctx context.Context, domain, state, evidence string, final bool) {
	if r.disabled {
		return
	}
	r.mu.Lock()
	network := r.network
	device := r.device
	aliases := append([]string(nil), r.aliases...)
	r.mu.Unlock()
	payload, err := json.Marshal(splitReport{
		Device:    device,
		NetworkID: NetworkID(network),
		Aliases:   aliases,
		Domains:   []splitDomainReport{{Domain: domain, State: state, Evidence: evidence, Final: final}},
	})
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.reportURL, bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		log.Printf("split: final observation failed: %v", err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
	resp.Body.Close()
	log.Printf("split: conflict answer %s=%s (%s)", domain, state, evidence)
}

// SetProtocols records this device's protocol observations for the next report.
func (r *splitReporter) SetProtocols(protocols []splitProtocolReport) {
	r.mu.Lock()
	r.protocols = protocols
	r.protocolsDirty = true
	r.mu.Unlock()
}

// mergeProtocols records the shared protocol picture. Only states this device
// has no measurement for are filled, so a local observation wins.
func mergeProtocols(p *Profile, protocols []feedProtocol) int {
	if p.Protocols == nil {
		p.Protocols = map[string]string{}
	}
	changed := 0
	for _, proto := range protocols {
		if proto.State == "" || p.Protocols[proto.Protocol] != "" {
			continue
		}
		p.Protocols[proto.Protocol] = proto.State
		changed++
	}
	return changed
}

// ProtocolStates returns the shared protocol picture, for reports and diagnose.
func (p *Profile) ProtocolStates() map[string]string {
	out := map[string]string{}
	for k, v := range p.Protocols {
		out[k] = v
	}
	return out
}

// mergeFeedDomains adds feed entries as blocked. It returns how many were new.
func mergeFeedDomains(p *Profile, domains []feedDomain, now time.Time) (added, updated int) {
	for _, d := range domains {
		domain := core.NormalizeDomain(d.Domain)
		if !plausibleDomain(domain) || probeIgnoredName(domain) {
			continue
		}
		if p.State(domain, now) == StateBlocked {
			entry, ok := p.Entries[domain]
			if !ok {
				continue
			}
			changed := false
			if entry.ServedBy != d.ServedBy {
				entry.ServedBy = d.ServedBy
				changed = true
			}
			if entry.Unserved != d.Unserved {
				entry.Unserved = d.Unserved
				changed = true
			}
			if d.Contested && !entry.Contested {
				entry.Contested = true
				changed = true
			}
			if changed {
				p.Entries[domain] = entry
				updated++
			}
			continue
		}
		// A peer's report is a hint. It must not become a local block and
		// install a route: that is how 141 of 155 school blocks were inherited
		// from other devices. The local probe decides.
		created, changed := p.AddHint(domain, d.ServedBy, d.Unserved, d.Contested, now)
		if created {
			added++
		} else if changed {
			updated++
		}
	}
	return added, updated
}

func plausibleDomain(domain string) bool {
	if len(domain) < 3 || len(domain) > 253 || !strings.Contains(domain, ".") {
		return false
	}
	for _, r := range domain {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
		default:
			return false
		}
	}
	return true
}

func deviceIDAt(dir string) string {
	path := filepath.Join(dir, "device-id")
	if data, err := os.ReadFile(path); err == nil {
		id := strings.TrimSpace(string(data))
		if len(id) >= 16 && len(id) <= 64 {
			return id
		}
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "unknown"
	}
	id := hex.EncodeToString(raw[:])
	if err := os.MkdirAll(dir, 0700); err != nil {
		return id
	}
	if err := os.WriteFile(path, []byte(id+"\n"), 0600); err != nil {
		return id
	}
	return id
}

// DomainState is the split-mode classification for one domain on one network.
type DomainState string

const (
	StateUnknown DomainState = "unknown"
	StateAllowed DomainState = "allowed"
	StateBlocked DomainState = "blocked"
)

// Evidence records why a domain was classified. It is stored in the profile so
// a later audit can tell a TLS stall from a certificate substitution.
type Evidence string

const (
	EvidenceNone             Evidence = ""
	EvidenceConnectStall     Evidence = "connect-stall"
	EvidenceTLSStall         Evidence = "tls-stall"
	EvidenceCertSubstitution Evidence = "cert-substitution"
	EvidenceIPRejected       Evidence = "ip-rejected"
	// EvidenceInterceptPage is a direct connection that looked healthy but
	// returned the filter's own block page. TLS interception with a trusted CA
	// makes that indistinguishable from the real site by status code alone.
	EvidenceInterceptPage Evidence = "intercept-page"
	// EvidenceDNSSinkhole is a blocked probe where the network's own resolver
	// answered a private or loopback address for the name, which the egress
	// resolver did not.
	EvidenceDNSSinkhole Evidence = "dns-sinkhole"
	EvidenceSeed        Evidence = "seed"
)

const (
	// A domain must fail this many probes in a row before it is treated as
	// blocked, so one flaky moment does not tunnel half the internet.
	blockedAfterFailures = 2
	// An allowed verdict expires; the domain is re-probed after this long.
	allowedTTL = 24 * time.Hour
	// A local block is a lease, not a permanent label. Strong evidence lasts a
	// day; a stall is only a hint and expires in minutes; an origin refusal is
	// short because it says nothing about the network.
	blockedTTLStrong = 24 * time.Hour
	blockedTTLStall  = 10 * time.Minute
	blockedTTLOrigin = time.Hour
	// A peer's report is a hint, never a local verdict.
	peerHintTTL = 24 * time.Hour
	// Bounds on the stored profile.
	maxProfileEntries = 2000
)

// Where a verdict came from. Only a local verdict may install a route.
const (
	ScopeLocal = "local"
	ScopePeer  = "peer"
	ScopeExit  = "exit"
)

// What a verdict means. A hint never routes; an origin refusal is the site
// answering, not the network filtering.
const (
	KindNetwork = "network"
	KindOrigin  = "origin"
	KindHint    = "hint"
)

// DomainEntry is one row in a network profile.
type DomainEntry struct {
	// Contested marks a domain the shared table disagrees about. It stays
	// blocked here until a verification says otherwise.
	Contested bool `json:"contested,omitempty"`
	// ServedBy names the exit the exit router is sending this domain through,
	// and Unserved means every exit it tried refused the site. Both come from
	// the shared feed; the local page shows them.
	ServedBy string      `json:"served_by,omitempty"`
	Unserved bool        `json:"unserved,omitempty"`
	State    DomainState `json:"state"`
	Evidence Evidence    `json:"evidence,omitempty"`
	// Scope says where the verdict came from: local, peer or exit. Only a
	// local verdict installs a route.
	Scope string `json:"scope,omitempty"`
	// Kind separates a network filter from an origin refusal or a hint.
	Kind string `json:"kind,omitempty"`
	// Expires bounds the verdict. Zero is a legacy entry, migrated on load.
	Expires   time.Time `json:"expires,omitempty"`
	Failures  int       `json:"failures,omitempty"`
	LearnedAt time.Time `json:"learned_at,omitempty"`
	LastProbe time.Time `json:"last_probe,omitempty"`
	LastOK    time.Time `json:"last_ok,omitempty"`
}

// Profile is the learned block list for one network. It is deliberately small
// and text: domains and evidence, never browsing history.
// probeVersion guards the evidence rules. A verdict is only as good as the
// check that produced it, so when the check improves, old "allowed" verdicts
// must be re-probed. Blocked verdicts are kept: they only ever cause an
// attempt through the relay, which cannot make a working site fail.
const probeVersion = 5

// kindForEvidence maps a local observation to the routing class it justifies.
func kindForEvidence(e Evidence) string {
	switch {
	case e == EvidenceTLSStall || e == EvidenceConnectStall:
		return KindHint
	case e == EvidenceIPRejected:
		return KindOrigin
	case e == EvidenceFeed || e == EvidenceSeed:
		return KindHint
	default:
		return KindNetwork
	}
}

// ttlForEvidence bounds how long one kind of evidence may route traffic.
func ttlForEvidence(e Evidence) time.Duration {
	switch {
	case e == EvidenceTLSStall || e == EvidenceConnectStall:
		return blockedTTLStall
	case e == EvidenceIPRejected:
		return blockedTTLOrigin
	case e == EvidenceFeed || e == EvidenceSeed:
		return peerHintTTL
	default:
		return blockedTTLStrong
	}
}

type Profile struct {
	Version      int                    `json:"version"`
	ProbeVersion int                    `json:"probe_version"`
	Network      string                 `json:"network"`
	Updated      time.Time              `json:"updated"`
	Entries      map[string]DomainEntry `json:"entries"`
	// Protocols is what the network was last seen to allow outbound: udp,
	// tcp, icmp, dns. Shared between devices so a joining client can start
	// in the right mode instead of rediscovering a UDP block.
	Protocols map[string]string `json:"protocols,omitempty"`
	// The control plane's last answer is cached here so an outage degrades to
	// stale routing rather than no routing: prefix assignments, the domain to
	// exit map, and the exit list.
	Assignments map[string]string `json:"assignments,omitempty"`
	Served      map[string]string `json:"served,omitempty"`
	Exits       []DirectExit      `json:"exits,omitempty"`
}

func NewProfile(network string) *Profile {
	return &Profile{Version: 1, ProbeVersion: probeVersion, Network: network,
		Entries: map[string]DomainEntry{}, Protocols: map[string]string{}}
}

// NetworkID is the key the shared table uses. A canonical 32-hex identity is
// already a hash and is passed through; legacy SSID/gateway keys are hashed so
// the server never stores the name. The pepper is obfuscation, not secrecy.
func NetworkID(network string) string {
	n := strings.TrimSpace(network)
	if len(n) == 32 && isHex(n) {
		return n
	}
	sum := sha256.Sum256([]byte("egress-split-v1:" + strings.ToLower(n)))
	return hex.EncodeToString(sum[:])[:32]
}

func isHex(s string) bool {
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// UDPBlocked reports whether the stored protocol picture says outbound UDP is
// blocked on this network. A shared observation from another device is enough:
// starting on the relay path skips a UDP trial that would fail anyway.
func UDPBlocked(network string) bool {
	profile, err := LoadProfile(ProfilePath(network), network)
	if err != nil {
		return false
	}
	return profile.Protocols["udp"] == "blocked"
}

// NetworkKey identifies a network. A readable Wi-Fi SSID is the stable name:
// DHCP can move the gateway on the same network, and keying on it fragmented
// the profile and the shared table. A wired link has no SSID, so the gateway
// remains the fallback.
func NetworkKey(ssid, gateway string) string {
	ssid = strings.TrimSpace(ssid)
	if ssid != "" && !strings.EqualFold(ssid, "unknown") {
		return ssid
	}
	gateway = strings.TrimSpace(gateway)
	if gateway == "" {
		return "unknown"
	}
	return "unknown|" + gateway
}

// MigrateLegacyProfile folds a legacy-keyed profile into the new network key
// the first time the daemon starts after the network identity changed. When
// the destination is absent the legacy bytes are copied verbatim; when it
// already exists, missing domains and protocols are merged in without
// overwriting anything the canonical profile already learned. Callers pass the
// old gateway-keyed names, which differ by whether the SSID could be read.
func MigrateLegacyProfile(dir, network string, legacy ...string) {
	network = strings.TrimSpace(network)
	if network == "" || strings.HasPrefix(network, "unknown") {
		return
	}
	dstPath := ProfilePathIn(dir, network)
	_, statErr := os.Stat(dstPath)
	dstExists := statErr == nil

	var dst *Profile
	if dstExists {
		var err error
		dst, err = LoadProfile(dstPath, network)
		if err != nil {
			// An unreadable canonical profile must not be clobbered by an old
			// copy; the splitter will surface the parse error.
			return
		}
	}

	for _, key := range legacy {
		key = strings.TrimSpace(key)
		if key == "" || key == network {
			continue
		}
		srcPath := ProfilePathIn(dir, key)
		srcData, err := os.ReadFile(srcPath)
		if err != nil {
			continue
		}
		if !dstExists {
			if err := os.MkdirAll(dir, 0700); err != nil {
				return
			}
			_ = os.WriteFile(dstPath, srcData, 0600)
			return
		}
		src, err := LoadProfile(srcPath, network)
		if err != nil {
			continue
		}
		changed := false
		if dst.Entries == nil {
			dst.Entries = map[string]DomainEntry{}
		}
		for domain, entry := range src.Entries {
			if _, ok := dst.Entries[domain]; ok {
				continue
			}
			dst.Entries[domain] = entry
			changed = true
		}
		if dst.Protocols == nil {
			dst.Protocols = map[string]string{}
		}
		for proto, state := range src.Protocols {
			if _, ok := dst.Protocols[proto]; ok {
				continue
			}
			dst.Protocols[proto] = state
			changed = true
		}
		if changed {
			_ = dst.Save(dstPath)
		}
		return
	}
}

// State returns the current state, expiring stale verdicts. A block is a lease
// like an allow, so a wrong verdict does not outlive its evidence.
func (p *Profile) State(domain string, now time.Time) DomainState {
	entry, ok := p.Entries[core.NormalizeDomain(domain)]
	if !ok {
		return StateUnknown
	}
	if !entry.Expires.IsZero() && now.After(entry.Expires) {
		return StateUnknown
	}
	if entry.State == StateAllowed && !entry.LastOK.IsZero() && now.Sub(entry.LastOK) > allowedTTL {
		return StateUnknown
	}
	// A hint still routes, but only inside its short lease (the expiry check
	// above): a TLS stall is often the only signal on a filtered network, and
	// a peer report is never a block because AddHint stores StateUnknown.
	return entry.State
}

// RecordProbe applies a definitive probe result. Transient failures must not be
// recorded: the caller only calls this when the classifier is sure.
func (p *Profile) RecordProbe(domain string, evidence Evidence, blocked bool, now time.Time) {
	domain = core.NormalizeDomain(domain)
	if domain == "" {
		return
	}
	if p.Entries == nil {
		p.Entries = map[string]DomainEntry{}
	}
	if p.Protocols == nil {
		p.Protocols = map[string]string{}
	}
	entry, ok := p.Entries[domain]
	if !ok && len(p.Entries) >= maxProfileEntries {
		return
	}
	entry.LastProbe = now
	if !blocked {
		entry.State = StateAllowed
		entry.Evidence = EvidenceNone
		entry.Failures = 0
		entry.LastOK = now
		entry.Scope = ScopeLocal
		entry.Kind = ""
		entry.Expires = time.Time{}
		p.Entries[domain] = entry
		p.Updated = now
		return
	}
	entry.Failures++
	if entry.Failures >= blockedAfterFailures {
		if entry.State != StateBlocked {
			entry.LearnedAt = now
		}
		entry.State = StateBlocked
		entry.Evidence = evidence
		entry.Scope = ScopeLocal
		entry.Kind = kindForEvidence(evidence)
		entry.Expires = now.Add(ttlForEvidence(evidence))
	}
	p.Entries[domain] = entry
	p.Updated = now
}

// AddBlocked records a domain as blocked without probing, for seed and feed
// entries. It still counts as a full failure streak so a single later success
// can clear it.
func (p *Profile) AddBlocked(domain string, evidence Evidence, now time.Time) {
	domain = core.NormalizeDomain(domain)
	if domain == "" || len(p.Entries) >= maxProfileEntries {
		return
	}
	entry := p.Entries[domain]
	entry.State = StateBlocked
	entry.Evidence = evidence
	entry.Failures = blockedAfterFailures
	entry.Scope = ScopeLocal
	entry.Kind = kindForEvidence(evidence)
	entry.Expires = now.Add(ttlForEvidence(evidence))
	if entry.LearnedAt.IsZero() {
		entry.LearnedAt = now
	}
	p.Entries[domain] = entry
	p.Updated = now
}

// AddHint records what peers or the router report without making it a local
// verdict. It never installs a route; only a local probe or an override does.
// It reports whether the hint was new and whether the stored fields changed.
func (p *Profile) AddHint(domain, servedBy string, unserved, contested bool, now time.Time) (created, changed bool) {
	domain = core.NormalizeDomain(domain)
	if domain == "" {
		return false, false
	}
	if p.Entries == nil {
		p.Entries = map[string]DomainEntry{}
	}
	entry, ok := p.Entries[domain]
	if ok && entry.State == StateBlocked && (entry.Expires.IsZero() || now.Before(entry.Expires)) {
		changed = entry.ServedBy != servedBy || entry.Unserved != unserved || (contested && !entry.Contested)
		entry.ServedBy = servedBy
		entry.Unserved = unserved
		entry.Contested = entry.Contested || contested
		p.Entries[domain] = entry
		return false, changed
	}
	if ok && entry.State == StateAllowed {
		// A local allow outranks a peer report; keep the display fields fresh.
		changed = entry.ServedBy != servedBy || entry.Unserved != unserved
		entry.ServedBy = servedBy
		entry.Unserved = unserved
		p.Entries[domain] = entry
		return false, changed
	}
	if !ok && len(p.Entries) >= maxProfileEntries {
		return false, false
	}
	changed = !ok || entry.ServedBy != servedBy || entry.Unserved != unserved || (contested && !entry.Contested)
	entry.State = StateUnknown
	entry.Evidence = EvidenceFeed
	entry.Scope = ScopePeer
	entry.Kind = KindHint
	entry.Expires = now.Add(peerHintTTL)
	entry.ServedBy = servedBy
	entry.Unserved = unserved
	entry.Contested = contested
	// LastProbe is deliberately left alone: a feed poll is not an observation,
	// and renewing it would keep the domain from being verified.
	p.Entries[domain] = entry
	p.Updated = now
	return !ok, changed
}

// AddAllowed records a domain as reachable without a full probe. It is used
// when the relay fails but the direct path works, so a dead relay cannot keep
// costing a site.
func (p *Profile) AddAllowed(domain string, evidence Evidence, now time.Time) {
	domain = core.NormalizeDomain(domain)
	if domain == "" {
		return
	}
	entry := p.Entries[domain]
	entry.State = StateAllowed
	entry.Evidence = evidence
	entry.Failures = 0
	entry.Scope = ScopeLocal
	entry.Kind = ""
	entry.Expires = time.Time{}
	entry.LastOK = now
	if entry.LearnedAt.IsZero() {
		entry.LearnedAt = now
	}
	p.Entries[domain] = entry
	p.Updated = now
}

// BlockedDomains returns the domains currently routed into the tunnel.
func (p *Profile) BlockedDomains(now time.Time) []string {
	var out []string
	for domain := range p.Entries {
		if p.State(domain, now) == StateBlocked {
			out = append(out, domain)
		}
	}
	return out
}

// ProfileDir is where split profiles live. Linux uses the system state
// directory; Windows uses the install directory; elsewhere the user config
// directory.
func ProfileDir() string {
	switch runtime.GOOS {
	case "linux":
		return "/var/lib/egress"
	case "windows":
		return `C:\ProgramData\egress`
	default:
		if dir, err := os.UserConfigDir(); err == nil {
			return filepath.Join(dir, "egress")
		}
		return "."
	}
}

// ProfilePath is the file for one network key in the system state directory.
func ProfilePath(network string) string {
	return ProfilePathIn(ProfileDir(), network)
}

// ProfilePathIn is the file for one network key in a caller-provided directory.
// The per-user proxy keeps its own profile so it can write without the SYSTEM
// directory's permissions.
func ProfilePathIn(dir, network string) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		case r == '.', r == '-', r == '_':
			return r
		default:
			return '_'
		}
	}, network)
	if safe == "" {
		safe = "unknown"
	}
	return filepath.Join(dir, "split-"+safe+".json")
}

// ProxyDir is the per-user state directory for the split proxy and tray.
func ProxyDir() string {
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "egress")
	}
	return "."
}

// LoadProfile reads the profile for a network. A missing file is a fresh one.
func LoadProfile(path, network string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return NewProfile(network), nil
	}
	if err != nil {
		return nil, err
	}
	var p Profile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if p.Entries == nil {
		p.Entries = map[string]DomainEntry{}
	}
	if p.Protocols == nil {
		p.Protocols = map[string]string{}
	}
	if p.Network == "" {
		p.Network = network
	}
	if p.ProbeVersion < probeVersion {
		// The stored verdicts came from an older check. Allowed ones are
		// re-probed. Blocked ones become leases: a peer or seed report is only
		// a hint, and a local block keeps a bounded life instead of forever.
		now := time.Now()
		for domain, entry := range p.Entries {
			switch {
			case entry.State != StateBlocked:
				delete(p.Entries, domain)
			case entry.Scope == ScopePeer || entry.Evidence == EvidenceFeed || entry.Evidence == EvidenceSeed:
				entry.State = StateUnknown
				entry.Scope = ScopePeer
				entry.Kind = KindHint
				entry.Expires = now.Add(peerHintTTL)
				p.Entries[domain] = entry
			default:
				entry.Scope = ScopeLocal
				if entry.Expires.IsZero() {
					// The lease starts from when the verdict was actually
					// observed, so a restart cannot renew an old block.
					observed := entry.LearnedAt
					if entry.LastProbe.After(observed) {
						observed = entry.LastProbe
					}
					if observed.IsZero() {
						observed = now
					}
					entry.Kind = kindForEvidence(entry.Evidence)
					entry.Expires = observed.Add(ttlForEvidence(entry.Evidence))
				}
				p.Entries[domain] = entry
			}
		}
		p.ProbeVersion = probeVersion
	}
	return &p, nil
}

// Save writes the profile atomically so a crash cannot truncate the list.
func (p *Profile) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
