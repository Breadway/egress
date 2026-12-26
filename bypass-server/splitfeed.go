package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Split-mode feed. Clients report domains they classify as blocked on a given
// network, and fetch the merged list when they join that network, so a fresh
// device does not have to rediscover everything by probing.
//
// Only blocked domains are stored. No browsing history, no client IPs, and the
// endpoint is rate limited per source address.

const (
	splitBodyMax    = 64 << 10
	splitRateMax    = 60
	splitRateWindow = time.Hour
	maxSplitDomains = 2000
	maxSplitReport  = 50
)

// splitNetworkPepper separates the SSID hash from a bare SHA-256. It is not a
// secret: an SSID has a small search space, so this is obfuscation of the
// network name, not proof of secrecy.
const splitNetworkPepper = "egress-split-v1:"

const (
	splitFeedVersion = 2
	splitEntryTTL    = 30 * 24 * time.Hour
	// splitRefreshEvery is the per-site re-verification period. The timer
	// starts when the entry is added and resets when any client observes the
	// domain again, by any means.
	splitRefreshEvery = 7 * 24 * time.Hour
	// splitClaimLease bounds how long one client may hold a refresh job
	// before another may take it.
	splitClaimLease = 15 * time.Minute
	// splitRefreshBatch caps how many jobs one seed response hands out.
	splitRefreshBatch = 10
)

var (
	splitNetworkIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	splitProtocols   = map[string]bool{"udp": true, "tcp": true, "icmp": true, "dns": true, "quic": true}
	splitStates      = map[string]bool{"blocked": true, "allowed": true}
	splitProtoStates = map[string]bool{"ok": true, "blocked": true, "unknown": true}

	splitDomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	splitEvidence = map[string]bool{
		// blocked
		"connect-stall":     true,
		"tls-stall":         true,
		"cert-substitution": true,
		"ip-rejected":       true,
		"seed":              true,
		"feed":              true,
		// allowed: the answer to a re-check or verification
		"connect-ok": true,
		"tls-ok":     true,
		"lookup-ok":  true,
		"ping-ok":    true,
	}
)

// splitDomainReport is one device's observation about one domain. State is
// "blocked" or "allowed"; Final marks the answer to a recheck or verification
// the server asked for while resolving a conflict.
type splitDomainReport struct {
	Domain   string `json:"domain"`
	State    string `json:"state,omitempty"`
	Evidence string `json:"evidence"`
	Final    bool   `json:"final,omitempty"`
}

// splitProtocolReport is one device's observation about outbound protocol
// reachability on this network.
type splitProtocolReport struct {
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Evidence string `json:"evidence"`
}

type splitReport struct {
	Device    string                `json:"device"`
	Network   string                `json:"network,omitempty"`
	NetworkID string                `json:"network_id,omitempty"`
	Aliases   []string              `json:"aliases,omitempty"`
	Domains   []splitDomainReport   `json:"domains"`
	Protocols []splitProtocolReport `json:"protocols,omitempty"`
}

// feedEntry holds the merged state of one domain. Block wins a conflict: a
// single blocked observation among the verification answers keeps the domain
// blocked.
type feedEntry struct {
	State           string   `json:"state"` // blocked or allowed
	Evidence        string   `json:"evidence"`
	Count           int      `json:"count"`
	LastSeen        string   `json:"last_seen"`
	AllowedEvidence string   `json:"allowed_evidence,omitempty"`
	AllowedSeen     string   `json:"allowed_seen,omitempty"`
	Contested       bool     `json:"contested,omitempty"`
	ContestSince    string   `json:"contest_since,omitempty"`
	RecheckAsked    bool     `json:"recheck_asked,omitempty"`
	VerifyAsked     bool     `json:"verify_asked,omitempty"`
	Finals          []string `json:"finals,omitempty"`
	// RefreshDue is when the block should next be re-verified by any client.
	// It starts when the entry is added and resets on any observation, which
	// keeps a stale entry from living forever.
	RefreshDue   string `json:"refresh_due,omitempty"`
	RefreshClaim string `json:"refresh_claim,omitempty"`
	ClaimUntil   string `json:"claim_until,omitempty"`
}

// protocolEntry is the merged reachability of one outbound protocol.
type protocolEntry struct {
	State    string `json:"state"` // ok, blocked, or unknown
	Evidence string `json:"evidence"`
	Count    int    `json:"count"`
	LastSeen string `json:"last_seen"`
}

type networkFeed struct {
	Version   int                      `json:"version"`
	NetworkID string                   `json:"network_id"`
	Updated   string                   `json:"updated"`
	Domains   map[string]feedEntry     `json:"domains"`
	Protocols map[string]protocolEntry `json:"protocols,omitempty"`
}

func (s *server) splitDir() string { return filepath.Join(s.state, "split") }

// networkID returns the hashed network key. Legacy plaintext names are hashed
// on arrival so the server never stores the SSID itself.
func networkID(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if splitNetworkIDRe.MatchString(raw) {
		return raw
	}
	sum := sha256.Sum256([]byte(splitNetworkPepper + raw))
	return hex.EncodeToString(sum[:])[:32]
}

func (s *server) feedPath(id string) string {
	return filepath.Join(s.splitDir(), id+".json")
}

func (s *server) loadFeed(id string) networkFeed {
	feed := networkFeed{Version: splitFeedVersion, NetworkID: id,
		Domains: map[string]feedEntry{}, Protocols: map[string]protocolEntry{}}
	data, err := os.ReadFile(s.feedPath(id))
	if err != nil {
		return feed
	}
	if err := json.Unmarshal(data, &feed); err != nil {
		return networkFeed{Version: splitFeedVersion, NetworkID: id,
			Domains: map[string]feedEntry{}, Protocols: map[string]protocolEntry{}}
	}
	if feed.Domains == nil {
		feed.Domains = map[string]feedEntry{}
	}
	if feed.Protocols == nil {
		feed.Protocols = map[string]protocolEntry{}
	}
	feed.Version = splitFeedVersion
	feed.NetworkID = id
	// Drop stale entries: a block that nobody has seen for a month is a
	// different network or a different censorship regime.
	cutoff := time.Now().UTC().Add(-splitEntryTTL).Format(time.RFC3339)
	pruned := false
	for domain, entry := range feed.Domains {
		if entry.LastSeen < cutoff {
			delete(feed.Domains, domain)
			pruned = true
		}
	}
	for proto, entry := range feed.Protocols {
		if entry.LastSeen < cutoff {
			delete(feed.Protocols, proto)
			pruned = true
		}
	}
	if pruned {
		// Persist the pruning: otherwise expired entries return on the next
		// load and the file grows without bound.
		_ = s.saveFeed(feed)
	}
	return feed
}

func (s *server) saveFeed(feed networkFeed) error {
	if err := os.MkdirAll(s.splitDir(), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(feed, "", "  ")
	if err != nil {
		return err
	}
	path := s.feedPath(feed.NetworkID)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// validSplitNetwork accepts a hashed network id, or a legacy plaintext name
// which callers hash before use.
func validSplitNetwork(network string) bool {
	network = strings.TrimSpace(network)
	if splitNetworkIDRe.MatchString(network) {
		return true
	}
	return len(network) >= 1 && len(network) <= 120
}

func validSplitDomain(domain string) bool {
	return len(domain) <= 253 && splitDomainRe.MatchString(domain)
}

func containsState(states []string, want string) bool {
	for _, s := range states {
		if s == want {
			return true
		}
	}
	return false
}

// mergeAliases folds feeds from legacy network IDs into the canonical feed.
// The old gateway-keyed feeds remain readable for older clients, while a new
// canonical client starts with the domains already learned on this network.
func (s *server) mergeAliases(feed *networkFeed, aliases []string) bool {
	if len(aliases) > 8 {
		aliases = aliases[:8]
	}
	merged := false
	for _, raw := range aliases {
		alias := strings.TrimSpace(strings.ToLower(raw))
		if !splitNetworkIDRe.MatchString(alias) || alias == feed.NetworkID {
			continue
		}
		src := s.loadFeed(alias)
		for domain, entry := range src.Domains {
			if len(feed.Domains) >= maxSplitDomains {
				break
			}
			dst, ok := feed.Domains[domain]
			if !ok {
				feed.Domains[domain] = entry
				merged = true
				continue
			}
			if entry.State == "blocked" && dst.State != "blocked" {
				dst.State = entry.State
				dst.Evidence = entry.Evidence
				dst.LastSeen = entry.LastSeen
				merged = true
			}
			if entry.Count > dst.Count {
				dst.Count = entry.Count
				merged = true
			}
			if entry.LastSeen > dst.LastSeen {
				dst.LastSeen = entry.LastSeen
			}
			feed.Domains[domain] = dst
		}
		for proto, entry := range src.Protocols {
			if _, ok := feed.Protocols[proto]; !ok {
				feed.Protocols[proto] = entry
				merged = true
			}
		}
	}
	return merged
}

// apiBlockedReport merges one device's observations. Blocked and allowed
// observations about the same domain contest it; the blocked device and the
// allowing device are then asked to re-check, and any blocked answer keeps the
// domain blocked.
func (s *server) apiBlockedReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.feedAllowed(w, r) {
		return
	}
	if !s.allow(s.splits, clientIP(r), splitRateMax, splitRateWindow) {
		http.Error(w, "too many reports; try again later", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, splitBodyMax)
	var rep splitReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		http.Error(w, "unreadable", http.StatusBadRequest)
		return
	}
	rep.Device = truncateText(strings.TrimSpace(rep.Device), 64)
	raw := rep.NetworkID
	if raw == "" {
		raw = rep.Network
	}
	if rep.Device == "" || !validSplitNetwork(raw) {
		http.Error(w, "bad device or network", http.StatusBadRequest)
		return
	}
	if len(rep.Domains) == 0 && len(rep.Protocols) == 0 {
		http.Error(w, "nothing to report", http.StatusBadRequest)
		return
	}

	s.feedMu.Lock()
	defer s.feedMu.Unlock()
	feed := s.loadFeed(networkID(raw))
	now := time.Now().UTC().Format(time.RFC3339)
	added := 0
	if s.mergeAliases(&feed, rep.Aliases) {
		feed.Updated = now
		_ = s.saveFeed(feed)
	}

	if len(rep.Domains) > maxSplitReport {
		rep.Domains = rep.Domains[:maxSplitReport]
	}
	for _, d := range rep.Domains {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d.Domain)), ".")
		if !validSplitDomain(domain) || !splitEvidence[d.Evidence] {
			continue
		}
		state := strings.ToLower(strings.TrimSpace(d.State))
		if state == "" {
			state = "blocked"
		}
		if !splitStates[state] {
			continue
		}
		entry, ok := feed.Domains[domain]
		if !ok && len(feed.Domains) >= maxSplitDomains {
			continue
		}
		entry = mergeDomainObservation(entry, state, d.Evidence, d.Final, now)
		feed.Domains[domain] = entry
		added++
	}

	if len(rep.Protocols) > len(splitProtocols) {
		rep.Protocols = rep.Protocols[:len(splitProtocols)]
	}
	for _, p := range rep.Protocols {
		proto := strings.ToLower(strings.TrimSpace(p.Protocol))
		state := strings.ToLower(strings.TrimSpace(p.State))
		if !splitProtocols[proto] || !splitProtoStates[state] {
			continue
		}
		entry := feed.Protocols[proto]
		entry.State = state
		entry.Evidence = truncateText(p.Evidence, 40)
		entry.Count++
		entry.LastSeen = now
		feed.Protocols[proto] = entry
		added++
	}
	if added == 0 {
		http.Error(w, "nothing usable", http.StatusBadRequest)
		return
	}
	feed.Updated = now
	if err := s.saveFeed(feed); err != nil {
		http.Error(w, "could not store", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// mergeDomainObservation applies the conflict rules for one observation.
func mergeDomainObservation(entry feedEntry, state, evidence string, final bool, now string) feedEntry {
	if entry.State == "" {
		entry.State = state
	}
	// Any observation is a verification: restart the weekly refresh timer.
	entry.RefreshDue = addDuration(now, splitRefreshEvery)
	entry.RefreshClaim = ""
	entry.ClaimUntil = ""
	switch state {
	case "blocked":
		entry.State = "blocked"
		entry.Evidence = evidence
		entry.Count++
		entry.LastSeen = now
		if entry.Contested {
			// Ask the blocked side to confirm once the allowing side has
			// re-checked; either answer is evidence, but only a block wins.
			if entry.RecheckAsked || entry.VerifyAsked {
				entry.VerifyAsked = true
			}
		}
		if final {
			entry.Finals = append(entry.Finals, "blocked")
			entry.State = "blocked"
			entry.Contested = false
			entry.RecheckAsked = false
			entry.VerifyAsked = false
		}
	case "allowed":
		entry.AllowedEvidence = evidence
		entry.AllowedSeen = now
		if entry.Count == 0 {
			entry.State = "allowed"
			entry.LastSeen = now
			break
		}
		if !entry.Contested {
			entry.Contested = true
			entry.ContestSince = now
		}
		// The device that says allowed re-checks first.
		entry.RecheckAsked = true
		if final {
			entry.Finals = append(entry.Finals, "allowed")
			entry.RecheckAsked = false
			if !containsState(entry.Finals, "blocked") {
				entry.State = "allowed"
				entry.Contested = false
				entry.VerifyAsked = false
			}
		}
	}
	return entry
}

// hubRelayKey reads the DERP identity the hub bridge published. It is public
// routing information, not a secret. An absent file means no DERP fallback is
// configured yet, and the client keeps its cached value.
func hubRelayKey() string {
	if key := strings.TrimSpace(os.Getenv("EGRESS_HUB_RELAY_KEY")); key != "" {
		return key
	}
	data, err := os.ReadFile("/var/lib/bypass/hub-relay-key")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// feedAllowed gates the split feed. It names the exits and the sites people
// reach through them, so it is for enrolled devices only. Clients before
// 0.5.21 do not identify themselves; BYPASS_FEED_AUTH_FROM (YYYY-MM-DD) is the
// day they stop being served. Without it anonymous callers are refused.
func (s *server) feedAllowed(w http.ResponseWriter, r *http.Request) bool {
	if _, _, ok := s.callerIdentity(r); ok {
		return true
	}
	if from, err := time.Parse("2006-01-02", os.Getenv("BYPASS_FEED_AUTH_FROM")); err == nil && time.Now().Before(from) {
		return true
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="egress"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return false
}

// apiSeed returns the merged table for one network, including the protocol
// picture and the domains this device should re-check or verify.
func (s *server) apiSeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.feedAllowed(w, r) {
		return
	}
	raw := strings.TrimSpace(r.URL.Query().Get("n"))
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("network"))
	}
	if !validSplitNetwork(raw) {
		http.Error(w, "bad network", http.StatusBadRequest)
		return
	}
	id := networkID(raw)
	s.feedMu.Lock()
	feed := s.loadFeed(id)
	if s.mergeAliases(&feed, strings.Split(r.URL.Query().Get("alias"), ",")) {
		_ = s.saveFeed(feed)
	}
	claimed := claimRefresh(&feed, time.Now())
	if len(claimed) > 0 {
		_ = s.saveFeed(feed)
	}
	s.feedMu.Unlock()

	type seedDomain struct {
		Domain    string `json:"domain"`
		Evidence  string `json:"evidence"`
		Count     int    `json:"count"`
		Contested bool   `json:"contested,omitempty"`
		Recheck   bool   `json:"recheck,omitempty"`
		Verify    bool   `json:"verify,omitempty"`
		// ServedBy names the exit carrying this domain, and Unserved means
		// every exit the router tried refused it. The local page shows both.
		ServedBy string `json:"served_by,omitempty"`
		Unserved bool   `json:"unserved,omitempty"`
	}
	type seedProtocol struct {
		Protocol string `json:"protocol"`
		State    string `json:"state"`
		Count    int    `json:"count"`
	}
	// Direct exits travel with the feed: the client needs an endpoint and a
	// public key to dial one itself, and the hub router never sees them.
	type seedExit struct {
		ID        string `json:"id"`
		Label     string `json:"label,omitempty"`
		Endpoint  string `json:"endpoint,omitempty"`
		Path      string `json:"path,omitempty"`
		PubKey    string `json:"pubkey"`
		Transport string `json:"transport,omitempty"`
		RelayKey  string `json:"relay_key,omitempty"`
		Device    string `json:"device,omitempty"`
		Priority  int    `json:"priority,omitempty"`
	}
	out := struct {
		Version     int               `json:"version"`
		NetworkID   string            `json:"network_id"`
		Domains     []seedDomain      `json:"domains"`
		Protocols   []seedProtocol    `json:"protocols,omitempty"`
		Exits       []seedExit        `json:"exits,omitempty"`
		Assignments map[string]string `json:"assignments,omitempty"`
		Served      map[string]string `json:"served,omitempty"`
		// HubRelayKey is the hub's DERP identity. A client that cannot reach
		// the hub's public address can still carry WireGuard to it through
		// the relay both ends already use.
		HubRelayKey string       `json:"hub_relay_key,omitempty"`
		Refresh     []seedDomain `json:"refresh,omitempty"`
	}{Version: splitFeedVersion, NetworkID: id}
	if key := hubRelayKey(); key != "" {
		out.HubRelayKey = key
	}

	if reg, rerr := loadExitRegistry(exitRegistryPath()); rerr == nil {
		for _, e := range reg.Exits {
			if !e.Enabled {
				continue
			}
			transport := strings.ToLower(strings.TrimSpace(e.Transport))
			if transport == "" {
				transport = "tls"
			}
			pubkey := e.PubKey
			if transport == "derp" {
				// A DERP exit has no public endpoint. The client reaches it
				// through the shared relay by its relay key and uses the exit
				// interface's WireGuard key as the peer.
				if e.RelayKey == "" || e.DerpPubKey == "" {
					continue
				}
				pubkey = e.DerpPubKey
			} else if !e.Direct || e.Endpoint == "" || e.PubKey == "" {
				continue
			}
			out.Exits = append(out.Exits, seedExit{
				ID: e.ID, Label: e.Label, Endpoint: e.Endpoint,
				Path: e.Path, PubKey: pubkey, Transport: transport,
				RelayKey: e.RelayKey, Device: e.Device, Priority: e.Priority,
			})
		}
		sort.Slice(out.Exits, func(i, j int) bool {
			if out.Exits[i].Priority != out.Exits[j].Priority {
				return out.Exits[i].Priority < out.Exits[j].Priority
			}
			return out.Exits[i].ID < out.Exits[j].ID
		})
	}

	names := make([]string, 0, len(feed.Domains))
	for domain := range feed.Domains {
		names = append(names, domain)
	}
	sort.Strings(names)
	exits := s.exitDomainState()
	// The router's prefix assignments are the authority for what needs the
	// residential exit. Publishing them lets a client route a freshly learned
	// block to the right exit without waiting for a per-domain verdict.
	if status, serr := loadExitStatus(exitStatusPath()); serr == nil {
		out.Assignments = status.Assignments
		served := map[string]string{}
		for domain, site := range status.Sites {
			if site.Exit != "" {
				served[domain] = site.Exit
			}
		}
		out.Served = served
	}
	for _, domain := range names {
		entry := feed.Domains[domain]
		if entry.State != "blocked" {
			continue
		}
		seed := seedDomain{
			Domain: domain, Evidence: entry.Evidence, Count: entry.Count,
			Contested: entry.Contested, Recheck: entry.RecheckAsked, Verify: entry.VerifyAsked,
		}
		if site, ok := exits[domain]; ok {
			seed.ServedBy = site.Exit
			seed.Unserved = site.State == "unserved"
		}
		out.Domains = append(out.Domains, seed)
	}
	for _, domain := range claimed {
		entry := feed.Domains[domain]
		out.Refresh = append(out.Refresh, seedDomain{Domain: domain, Evidence: entry.Evidence, Count: entry.Count})
	}
	protos := make([]string, 0, len(feed.Protocols))
	for proto := range feed.Protocols {
		protos = append(protos, proto)
	}
	sort.Strings(protos)
	for _, proto := range protos {
		entry := feed.Protocols[proto]
		out.Protocols = append(out.Protocols, seedProtocol{Protocol: proto, State: entry.State, Count: entry.Count})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

// adminSplit is a read-only view of the merged feeds: blocked domains,
// conflicts and the protocol picture per network.
func (s *server) adminSplit(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	entries, _ := os.ReadDir(s.splitDir())
	var b strings.Builder
	b.WriteString(`<div class="admin-head"><h1>Split feed</h1></div>`)
	b.WriteString(adminSubnav("split"))
	b.WriteString(`<p>Per-network block tables. Networks are hashed, never stored by name.</p>`)
	if len(entries) == 0 {
		b.WriteString(`<p class="muted">No reports yet.</p>`)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.splitDir(), entry.Name()))
		if err != nil {
			continue
		}
		var feed networkFeed
		if err := json.Unmarshal(data, &feed); err != nil {
			continue
		}
		names := make([]string, 0, len(feed.Domains))
		for domain := range feed.Domains {
			names = append(names, domain)
		}
		sort.Strings(names)
		contested := 0
		for _, domain := range names {
			if feed.Domains[domain].Contested {
				contested++
			}
		}
		fmt.Fprintf(&b, `<h2>%s <span class="muted">(%d domains, %d contested, updated %s)</span></h2>`,
			template.HTMLEscapeString(feed.NetworkID), len(names), contested, template.HTMLEscapeString(feed.Updated))
		if len(feed.Protocols) > 0 {
			protos := make([]string, 0, len(feed.Protocols))
			for proto := range feed.Protocols {
				protos = append(protos, proto)
			}
			sort.Strings(protos)
			b.WriteString(`<p class="muted">Protocols: `)
			for i, proto := range protos {
				if i > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, `%s %s`, template.HTMLEscapeString(proto), template.HTMLEscapeString(feed.Protocols[proto].State))
			}
			b.WriteString(`</p>`)
		}
		b.WriteString(`<table><thead><tr><th>Domain</th><th>State</th><th>Evidence</th><th>Reports</th><th>Contested</th><th>Last seen</th></tr></thead><tbody>`)
		for i, domain := range names {
			if i >= 200 {
				fmt.Fprintf(&b, `<tr><td colspan="6" class="muted">and %d more</td></tr>`, len(names)-i)
				break
			}
			entry := feed.Domains[domain]
			contested := ""
			if entry.Contested {
				contested = "yes"
			}
			fmt.Fprintf(&b, `<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td></tr>`,
				template.HTMLEscapeString(domain), template.HTMLEscapeString(entry.State),
				template.HTMLEscapeString(entry.Evidence), entry.Count, contested,
				template.HTMLEscapeString(entry.LastSeen))
		}
		b.WriteString(`</tbody></table>`)
	}
	s.renderNav(w, true, "admin", "Split feed", b.String())
}

// randomClaim makes an unguessable lease id so only the client that received
// the job can be assumed to be working on it.
func randomClaim() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "claim"
	}
	return hex.EncodeToString(b[:])
}

func addDuration(stamp string, d time.Duration) string {
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return time.Now().UTC().Add(d).Format(time.RFC3339)
	}
	return t.Add(d).Format(time.RFC3339)
}

// claimRefresh hands out due refresh jobs. Any client may take one; the lease
// stops two clients verifying the same site at once, and an unanswered lease
// expires so the work does not stall.
func claimRefresh(feed *networkFeed, now time.Time) []string {
	if len(feed.Domains) == 0 {
		return nil
	}
	names := make([]string, 0, len(feed.Domains))
	for domain := range feed.Domains {
		names = append(names, domain)
	}
	sort.Strings(names)
	nowStamp := now.UTC().Format(time.RFC3339)
	var claimed []string
	for _, domain := range names {
		if len(claimed) >= splitRefreshBatch {
			break
		}
		entry := feed.Domains[domain]
		if entry.State != "blocked" {
			continue
		}
		if entry.RefreshDue != "" && entry.RefreshDue > nowStamp {
			continue
		}
		if entry.ClaimUntil != "" && entry.ClaimUntil > nowStamp {
			continue
		}
		entry.RefreshClaim = randomClaim()
		entry.ClaimUntil = now.Add(splitClaimLease).UTC().Format(time.RFC3339)
		feed.Domains[domain] = entry
		claimed = append(claimed, domain)
	}
	return claimed
}
