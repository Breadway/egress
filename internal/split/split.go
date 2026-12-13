package split

import (
	"context"
	"egress/internal/core"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	probeCooldown = 10 * time.Minute
	sweepEvery    = 30 * time.Minute
	sweepMinAge   = 6 * time.Hour
	probeParallel = 6
)

// Controller ties the learned profile to DNS answers and host routes. It
// only acts on names the resolver actually saw, so the profile stays small and
// relevant to what this machine browses.
type Controller struct {
	overrides Overrides
	mu        sync.Mutex
	dir       string
	profile   *Profile
	path      string
	network   string
	aliases   []string
	iface     string
	log       *log.Logger
	routes    *RouteManager
	tunnelDev string
	probing   map[string]bool
	sem       chan struct{}
	reporter  *splitReporter
	// blockedIPs remembers which addresses were routed for each domain, so an
	// allowed verdict can remove exactly those routes.
	blockedIPs map[string][]string
	// exits are the direct exits published with the feed.
	exits []DirectExit
	// assignments is Charon's prefix-to-exit map from the feed. It decides
	// which learned blocks need the residential exit.
	assignments map[string]string
	// served maps a blocked domain to the exit Charon assigned it. It is the
	// primary signal because anycast addresses can differ from Charon's.
	served map[string]string
	// hubRelayKey is the hub's DERP identity, cached from the feed so the
	// fallback survives a control-plane outage.
	hubRelayKey string
	// resolve turns a host into the addresses to route. Tests inject it;
	// production uses the client resolver.
	resolve func(context.Context, string) ([]net.IP, error)
	// probeFn runs active probes. Tests inject it; nil uses ProbeConfirmed.
	probeFn func(context.Context, string, ProbeOptions) ProbeResult
	// protocolsFn runs outbound protocol probes. Tests inject it; nil uses ProbeProtocols.
	protocolsFn func(context.Context) []splitProtocolReport
	probeWG     sync.WaitGroup
	// shareReports controls outbound learning only. The feed is still read, so
	// a device that stops sharing keeps receiving the circle's blocks.
	shareReports atomic.Bool
	// generation changes with the network, so a probe that finishes after the
	// switch does not write the old network's verdict into the new profile.
	generation atomic.Uint64
	// gateway is the network's own resolver, compared with the egress answer
	// so a DNS sinkhole can be named as evidence.
	gateway string
	// retries counts user-driven retries, the denominator for the
	// false-positive rate.
	retries atomic.Int64
}

// SetResolveForTest overrides host resolution in tests.
func (c *Controller) SetResolveForTest(fn func(context.Context, string) ([]net.IP, error)) {
	c.mu.Lock()
	c.resolve = fn
	c.mu.Unlock()
}

// WaitProbesForTest waits for background probe goroutines to finish.
func (c *Controller) WaitProbesForTest() { c.probeWG.Wait() }

// SetGateway records the network's resolver for the sinkhole comparison.
func (c *Controller) SetGateway(gateway string) { c.gateway = gateway }

// Retries is the number of user retries since this process started.
func (c *Controller) Retries() int64 { return c.retries.Load() }

func NewController(network, iface string, routes *RouteManager, logger *log.Logger) *Controller {
	return NewControllerIn(ProfileDir(), network, iface, routes, logger)
}

// NewControllerIn creates a Controller storing profiles and reporter state in dir.
func NewControllerIn(dir, network, iface string, routes *RouteManager, logger *log.Logger) *Controller {
	return newControllerWithHooks(dir, network, iface, routes, logger, nil)
}

// NewTestController creates a Controller isolated in dir with network probing
// stubbed out for deterministic tests.
func NewTestController(dir, network, iface string, routes *RouteManager, logger *log.Logger) *Controller {
	c := newControllerWithHooks(dir, network, iface, routes, logger, func(context.Context) []splitProtocolReport {
		return nil
	})
	c.probeFn = func(ctx context.Context, domain string, opts ProbeOptions) ProbeResult {
		return ProbeResult{Domain: domain, State: StateAllowed}
	}
	return c
}

func newControllerWithHooks(dir, network, iface string, routes *RouteManager, logger *log.Logger, protocolsFn func(context.Context) []splitProtocolReport) *Controller {
	if dir == "" {
		dir = ProfileDir()
	}
	c := &Controller{
		dir:         dir,
		iface:       iface,
		log:         logger,
		routes:      routes,
		probing:     map[string]bool{},
		sem:         make(chan struct{}, probeParallel),
		blockedIPs:  map[string][]string{},
		protocolsFn: protocolsFn,
	}
	c.overrides = LoadOverrides(dir)
	c.shareReports.Store(true)
	c.load(network)
	// Start from the control plane's last answer so routing survives an
	// outage until the feed refreshes it.
	c.mu.Lock()
	if c.profile != nil {
		c.assignments = c.profile.Assignments
		c.served = c.profile.Served
		c.exits = append([]DirectExit(nil), c.profile.Exits...)
	}
	c.mu.Unlock()
	// Clear routes left by a previous process. The supervisor calls SetNetwork
	// right after this with the same network, which returns early, so startup
	// is the only chance to remove kernel routes nobody tracks yet.
	c.routes.Reset()
	c.reporter = newSplitReporter(network, dir, logger)
	c.reporter.setMergeGenFunc(c.mergeFeedGen)
	c.reporter.setRefreshGenFunc(c.refreshSitesGen)
	c.reporter.setAssignGenFunc(c.setAssignmentsGen)
	c.reporter.setServedGenFunc(c.setServedGen)
	c.reporter.setHubKeyGenFunc(c.setHubRelayKeyGen)
	if data, err := os.ReadFile(hubRelayKeyPath()); err == nil {
		c.hubRelayKey = strings.TrimSpace(string(data))
	}
	c.probeWG.Add(1)
	go func(gen uint64) {
		defer c.probeWG.Done()
		c.refreshProtocolsGen(gen)
	}(c.generation.Load())
	return c
}

// SetNetworkAliases records old network keys or IDs that should still map to
// this network's shared feed. The server merges their domains once.
func (c *Controller) SetNetworkAliases(aliases []string) {
	c.mu.Lock()
	c.aliases = append([]string(nil), aliases...)
	reporter := c.reporter
	c.mu.Unlock()
	if reporter != nil {
		reporter.SetAliases(aliases)
	}
}

// SetShareReports enables or disables outbound learning. Incoming feed data
// and local probing continue either way.
func (c *Controller) SetShareReports(on bool) {
	c.shareReports.Store(on)
	if c.reporter != nil {
		c.reporter.SetSharing(on)
	}
}

// SetExitsHandler receives the direct exits published with the feed, and gets
// the current list immediately so a handler installed after the first fetch
// still sees it.
func (c *Controller) SetExitsHandler(fn func([]DirectExit)) {
	c.reporter.setExitsGenFunc(func(gen uint64, list []DirectExit) {
		c.mu.Lock()
		if c.generation.Load() != gen {
			c.mu.Unlock()
			return
		}
		c.exits = append([]DirectExit(nil), list...)
		if c.profile != nil && !slices.Equal(c.profile.Exits, list) {
			c.profile.Exits = append([]DirectExit(nil), list...)
			c.saveLocked()
		}
		c.mu.Unlock()
		if fn != nil {
			fn(list)
		}
	})
	c.mu.Lock()
	current := append([]DirectExit(nil), c.exits...)
	c.mu.Unlock()
	if fn != nil && len(current) > 0 {
		fn(current)
	}
}

// Exits returns the direct exits the feed last published.
func (c *Controller) Exits() []DirectExit {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]DirectExit(nil), c.exits...)
}

// SetTunnelDevice names the interface a 403 or 451 comparison is sent over.
// Without it a filtered response stays transient and never routes.
func (c *Controller) SetTunnelDevice(dev string) { c.tunnelDev = dev }

func (c *Controller) load(network string) {
	dir := c.dir
	if dir == "" {
		dir = ProfileDir()
	}
	path := ProfilePathIn(dir, network)
	profile, err := LoadProfile(path, network)
	if err != nil {
		c.log.Printf("split: could not read %s (%v); starting empty", path, err)
		profile = NewProfile(network)
	}
	c.profile = profile
	c.path = path
	c.network = network
}

// Network returns the active network key for this controller.
func (c *Controller) Network() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.network
}

// SetNetwork switches to another network's profile and drops the old routes.
func (c *Controller) SetNetwork(network, iface string) {
	c.switchNetwork(network, iface, nil, false)
}

// SwitchNetwork atomically updates the network, interface, and aliases,
// advancing the generation and fencing stale routes and reports.
func (c *Controller) SwitchNetwork(network, iface string, aliases []string) {
	c.switchNetwork(network, iface, aliases, true)
}

func (c *Controller) switchNetwork(network, iface string, aliases []string, hasAliases bool) {
	c.mu.Lock()
	if network == c.network && iface == c.iface {
		if hasAliases && !slices.Equal(c.aliases, aliases) {
			c.aliases = append([]string(nil), aliases...)
			reporter := c.reporter
			c.mu.Unlock()
			if reporter != nil {
				reporter.SetAliases(aliases)
			}
			return
		}
		c.mu.Unlock()
		return
	}
	if hasAliases {
		c.aliases = append([]string(nil), aliases...)
	}
	c.iface = iface
	c.load(network)
	if c.profile != nil {
		c.assignments = c.profile.Assignments
		c.served = c.profile.Served
		c.exits = append([]DirectExit(nil), c.profile.Exits...)
	}
	c.probing = map[string]bool{}
	c.blockedIPs = map[string][]string{}
	newGen := c.generation.Add(1)
	if c.routes != nil {
		c.routes.Fence(newGen)
	}
	if c.reporter != nil {
		c.reporter.SetNetworkContext(network, c.aliases, newGen)
	}
	c.mu.Unlock()
	if c.routes != nil {
		c.routes.ResetFor(newGen)
	}
	c.log.Printf("split: profile %s (stale tunnel routes cleared)", network)
	c.Sweep()
}

// HandleAnswer is called for every DNS answer the listener forwards. Blocked
// names get host routes immediately; unknown names are probed in the
// background so the next visit can be routed.
func (c *Controller) HandleAnswer(domain string, ips []net.IP, ttl time.Duration) {
	if len(ips) == 0 {
		return
	}
	domain = core.NormalizeDomain(domain)
	if domain == "" || probeIgnoredName(domain) {
		return
	}
	// A local override beats the profile and the probe. split-block.txt is
	// what makes "force this through the tunnel" possible without a release,
	// and it has to work for the controller, not only for the proxy.
	if state, ok := c.overrides.Forced(domain); ok {
		if state == StateBlocked {
			now := time.Now()
			c.mu.Lock()
			gen := c.generation.Load()
			c.trackIPsLocked(domain, ips)
			c.mu.Unlock()
			c.routes.AddGen(gen, ips, ttl, now)
		}
		return
	}
	now := time.Now()
	c.mu.Lock()
	gen := c.generation.Load()
	state := c.profile.State(domain, now)
	if state == StateBlocked {
		c.trackIPsLocked(domain, ips)
		c.mu.Unlock()
		c.routes.AddGen(gen, ips, ttl, now)
		return
	}
	c.mu.Unlock()

	if state == StateAllowed {
		return
	}
	c.startProbe(domain, probeCooldown)
}

// SetAssignments records Charon's prefix-to-exit map. The client keeps learning
// blocks as usual; the map only decides where each learned block leaves. It is
// cached in the profile so an outage keeps the last routing.
func (c *Controller) SetAssignments(assignments map[string]string) {
	c.mu.Lock()
	c.assignments = assignments
	if c.profile != nil {
		c.profile.Assignments = assignments
		c.saveLocked()
	}
	c.mu.Unlock()
}

func (c *Controller) setAssignmentsGen(gen uint64, assignments map[string]string) {
	c.mu.Lock()
	if c.generation.Load() != gen {
		c.mu.Unlock()
		return
	}
	c.assignments = assignments
	if c.profile != nil {
		c.profile.Assignments = assignments
		c.saveLocked()
	}
	c.mu.Unlock()
}

// SetServed records Charon's domain-to-exit map. It is the primary signal
// because the client resolves its own anycast addresses. It is cached in the
// profile for the same reason as the assignments.
func (c *Controller) SetServed(served map[string]string) {
	c.mu.Lock()
	c.served = served
	if c.profile != nil {
		c.profile.Served = served
		c.saveLocked()
	}
	c.mu.Unlock()
}

func (c *Controller) setServedGen(gen uint64, served map[string]string) {
	c.mu.Lock()
	if c.generation.Load() != gen {
		c.mu.Unlock()
		return
	}
	c.served = served
	if c.profile != nil {
		c.profile.Served = served
		c.saveLocked()
	}
	c.mu.Unlock()
}

func (c *Controller) setHubRelayKeyGen(gen uint64, key string) {
	if c.generation.Load() != gen {
		return
	}
	c.SetHubRelayKey(key)
}

// hubRelayKeyPath is a variable so tests can point it at a temporary directory.
var hubRelayKeyPath = func() string { return filepath.Join(ProfileDir(), "hub-relay-key") }

// SetHubRelayKey records the hub's DERP identity and caches it. The fallback
// has to work exactly when the control plane cannot be reached, so the value
// must outlive the feed.
func (c *Controller) SetHubRelayKey(key string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	c.mu.Lock()
	changed := c.hubRelayKey != key
	c.hubRelayKey = key
	c.mu.Unlock()
	if !changed {
		return
	}
	path := hubRelayKeyPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(key+"\n"), 0600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

// HubRelayKey is the hub's DERP identity, or empty when never learned.
func (c *Controller) HubRelayKey() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hubRelayKey
}

// PrefixExits groups routed prefixes by the exit Charon assigned. A learned
// block whose domain Charon says needs the residential exit goes there even
// when its anycast address differs from Charon's prefix. Without a domain
// verdict the most specific matching prefix wins, and a block with neither
// stays on the cloud exit (the empty key). This is adaptive: a freshly learned
// block defaults to Charon and moves to the residential exit on the next feed
// once Charon has probed it.
func (c *Controller) PrefixExits(prefixes []string) map[string][]string {
	c.mu.Lock()
	assignments := make(map[string]string, len(c.assignments))
	for prefix, exit := range c.assignments {
		assignments[prefix] = exit
	}
	served := make(map[string]string, len(c.served))
	for domain, exit := range c.served {
		served[domain] = exit
	}
	ipExit := map[string]string{}
	for domain, ips := range c.blockedIPs {
		exit := served[domain]
		if exit == "" {
			continue
		}
		for _, ip := range ips {
			ipExit[ip] = exit
		}
	}
	c.mu.Unlock()

	type assignedNet struct {
		net  *net.IPNet
		exit string
		ones int
	}
	nets := make([]assignedNet, 0, len(assignments))
	for prefix, exit := range assignments {
		_, block, err := net.ParseCIDR(prefix)
		if err != nil {
			continue
		}
		ones, _ := block.Mask.Size()
		nets = append(nets, assignedNet{net: block, exit: exit, ones: ones})
	}

	out := map[string][]string{}
	for _, p := range prefixes {
		exit := ipExit[p]
		if exit == "" {
			if ip := net.ParseIP(p); ip != nil {
				best := -1
				for _, candidate := range nets {
					if !candidate.net.Contains(ip) {
						continue
					}
					if candidate.ones > best {
						best = candidate.ones
						exit = candidate.exit
					}
				}
			}
		}
		out[exit] = append(out[exit], p)
	}
	return out
}

// MarkBlocked records a host seen behind a filter's block page and routes its
// addresses through the tunnel so the interception proxy's retry leaves the
// network. The evidence string names the filter whose page was detected.
func (c *Controller) MarkBlocked(host, evidence string) {
	host = core.NormalizeDomain(host)
	if host == "" {
		return
	}
	if evidence == "" {
		evidence = string(EvidenceInterceptPage)
	}
	c.mu.Lock()
	gen := c.generation.Load()
	resolve := c.resolve
	c.mu.Unlock()
	if resolve == nil {
		resolve = core.LookupHost
	}
	// Resolve before committing: a route to an address the network will not
	// carry is worse than no route, and a network switch in between must not
	// leave the old network's block behind.
	ips, err := resolve(context.Background(), host)
	if err != nil || len(ips) == 0 {
		return
	}
	now := time.Now()
	c.mu.Lock()
	if c.generation.Load() != gen {
		c.mu.Unlock()
		return
	}
	c.profile.AddBlocked(host, Evidence(evidence), now)
	c.saveLocked()
	c.trackIPsLocked(host, ips)
	c.mu.Unlock()
	if c.routes != nil {
		c.routes.AddGen(gen, ips, 0, time.Now())
	}
}

func (c *Controller) probeConfirmed(ctx context.Context, domain string, opts ProbeOptions) ProbeResult {
	if c.probeFn != nil {
		return c.probeFn(ctx, domain, opts)
	}
	return ProbeConfirmed(ctx, domain, opts)
}

// tunnelStatus fetches the same URL over the tunnel interface. Split mode
// leaves the default route alone, so binding to the tunnel device is how a
// comparison reaches the destination without a full tunnel.
func tunnelStatus(ctx context.Context, domain, dev string) (int, error) {
	res := ProbeConfirmed(ctx, domain, ProbeOptions{Interface: dev, Timeout: ProbeTimeout})
	if res.Status != 0 {
		return res.Status, nil
	}
	if res.Err != nil {
		return 0, res.Err
	}
	return 0, fmt.Errorf("tunnel probe returned no status (%s)", res.State)
}

func (c *Controller) startProbe(domain string, minAge time.Duration) {
	if probeIgnoredName(domain) {
		return
	}
	now := time.Now()
	c.mu.Lock()
	if c.probing[domain] {
		c.mu.Unlock()
		return
	}
	entry := c.profile.Entries[domain]
	if !entry.LastProbe.IsZero() && now.Sub(entry.LastProbe) < minAge {
		c.mu.Unlock()
		return
	}
	c.probing[domain] = true
	gen := c.generation.Load()
	iface := c.iface
	tunnelDev := c.tunnelDev
	gateway := c.gateway
	c.mu.Unlock()
	c.probeWG.Add(1)
	go func() {
		defer c.probeWG.Done()
		c.probeGen(domain, gen, iface, tunnelDev, gateway)
	}()
}

// Retry queues one verification attempt for a known domain. The GUI's retry
// button uses it when a site could not be served.
func (c *Controller) Retry(domain string) bool {
	c.mu.Lock()
	_, known := c.profile.Entries[domain]
	c.mu.Unlock()
	if !known {
		return false
	}
	c.retries.Add(1)
	c.startProbe(domain, 0)
	return true
}

// Observe queues a first probe for a site the user reported. The result is
// recorded like any other observation, so a blocked report joins the profile
// and an allowed one does not.
func (c *Controller) Observe(domain string) {
	c.startProbe(domain, 0)
}

func (c *Controller) probeGen(domain string, gen uint64, iface, tunnelDev, gateway string) {
	// Snapshot the network before the probe starts: a switch during the probe
	// must discard the answer, and the answer must not be attributed to the
	// network that replaced it.
	if c.generation.Load() != gen {
		return
	}
	c.sem <- struct{}{}
	resolve := c.resolve
	if resolve == nil {
		resolve = core.LookupHost
	}
	opts := ProbeOptions{
		Interface: iface,
		Timeout:   ProbeTimeout,
		Resolve:   resolve,
	}
	if tunnelDev != "" {
		dev := tunnelDev
		opts.TunnelStatus = func(ctx context.Context, domain string) (int, error) {
			return tunnelStatus(ctx, domain, dev)
		}
	}
	res := c.probeConfirmed(context.Background(), domain, opts)
	<-c.sem
	if c.generation.Load() != gen {
		// The network changed while the probe ran. Its answer belongs to the
		// old profile. SetNetwork already cleared the probing map, so there is
		// nothing to delete here, and deleting would clear the new network's
		// marker for the same domain.
		return
	}
	if res.State == StateBlocked {
		if reason := sinkholeHintFor(context.Background(), gateway, domain, parseProbeIPs(res.IPs)); reason != "" {
			// Only an already strong verdict is promoted. A private answer from
			// the startup gateway is not proof on its own: it can be a captive
			// portal, a split-horizon resolver, or a stale gateway after a roam.
			if strongBlockEvidence(res.Evidence) {
				res.Evidence = EvidenceDNSSinkhole
			}
			log.Printf("split: %s looks DNS-sinkholed: %s", domain, reason)
		}
	}

	now := time.Now()
	c.mu.Lock()
	if c.generation.Load() != gen {
		// A roam during the DNS comparison above must not write this result
		// into the new network's profile.
		c.mu.Unlock()
		return
	}
	before := c.profile.State(domain, now)
	if recordProbeOutcome(c.profile, domain, res, now) {
		c.saveLocked()
	}
	blockedNow := c.profile.State(domain, now) == StateBlocked
	allowedNow := c.profile.State(domain, now) == StateAllowed
	var remove []string
	if blockedNow {
		c.trackIPsLocked(domain, parseProbeIPs(res.IPs))
	}
	if allowedNow && before == StateBlocked {
		// Release only the addresses no other blocked domain still owns.
		owned := map[string]bool{}
		for other, ips := range c.blockedIPs {
			if other == domain || !c.ownsRouteLocked(other, now) {
				continue
			}
			for _, ip := range ips {
				owned[ip] = true
			}
		}
		for _, ip := range c.blockedIPs[domain] {
			if !owned[ip] {
				remove = append(remove, ip)
			}
		}
		delete(c.blockedIPs, domain)
	}
	delete(c.probing, domain)
	reporter := c.reporter
	c.mu.Unlock()
	// Only a verdict strong enough to mean a filter is shared. A TLS stall is
	// also what a host without an HTTPS service looks like: this profile holds
	// 0.arch.pool.ntp.org and CDN hosts for that reason, and routing those into
	// the tunnel on every device would be worse than learning them locally.
	if res.State == StateBlocked && before != StateBlocked && reporter != nil &&
		c.shareReports.Load() && strongBlockEvidence(res.Evidence) {
		reporter.ReportGen(gen, domain, res.Evidence)
	}

	if res.State == StateBlocked || blockedNow {
		c.routes.AddGen(gen, parseProbeIPs(res.IPs), 0, now)
	}
	if len(remove) > 0 {
		c.routes.RemoveGen(gen, remove)
	}
	log.Printf("split: probe %s", res.String())
}

// strongBlockEvidence reports whether a block verdict is specific enough to
// share with other devices. A TCP or TLS stall is not: dead hosts and services
// without HTTPS produce the same result as a filter. A rejected status, a
// substituted certificate or an identified block page can only come from
// something acting on the path.
func strongBlockEvidence(e Evidence) bool {
	switch e {
	case EvidenceIPRejected, EvidenceCertSubstitution, EvidenceFeed, EvidenceDNSSinkhole:
		return true
	}
	return strings.HasPrefix(string(e), string(EvidenceInterceptPage))
}

type sharedBlock struct {
	domain   string
	evidence Evidence
}

// shareableBlocks selects the effective current local blocked set worth sharing,
// excluding expired leases and peer/exit hints.
func shareableBlocks(p *Profile, overrides Overrides, now time.Time) []sharedBlock {
	out := make([]sharedBlock, 0, len(p.Entries))
	for domain, entry := range p.Entries {
		if p.State(domain, now) != StateBlocked || !strongBlockEvidence(entry.Evidence) {
			continue
		}
		if entry.Scope != "" && entry.Scope != ScopeLocal {
			continue
		}
		if overrides.Allowed(domain) {
			continue
		}
		out = append(out, sharedBlock{domain: domain, evidence: entry.Evidence})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].domain < out[j].domain })
	return out
}

var shareBatchDelay = 300 * time.Millisecond

// shareKnownBlocks sends the blocked set this device already holds, in batches,
// so the shared table catches up with reality after a failed report or an
// upgrade that started sharing later.
func (c *Controller) shareKnownBlocks(ctx context.Context) {
	now := time.Now()
	c.mu.Lock()
	gen := c.generation.Load()
	blocks := shareableBlocks(c.profile, c.overrides, now)
	network := c.network
	reporter := c.reporter
	c.mu.Unlock()
	if reporter == nil || len(blocks) == 0 || !c.shareReports.Load() {
		return
	}
	shared := 0
	for start := 0; start < len(blocks); start += splitReportBatch {
		if !c.shareReports.Load() || c.generation.Load() != gen {
			return
		}
		end := start + splitReportBatch
		if end > len(blocks) {
			end = len(blocks)
		}
		for _, b := range blocks[start:end] {
			if !c.shareReports.Load() || !reporter.ReportGen(gen, b.domain, b.evidence) {
				return
			}
		}
		if !c.shareReports.Load() || c.generation.Load() != gen {
			return
		}
		if err := reporter.flush(ctx); err != nil {
			c.log.Printf("split: shared %d of %d known blocks, then stopped: %v", shared, len(blocks), err)
			return
		}
		shared += end - start
		if end >= len(blocks) {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(shareBatchDelay):
		}
	}
	c.log.Printf("split: shared %d known blocks for %s", shared, network)
}

// Sweep probes seed candidates that have not been tested recently, so common
// sites are classified before the first visit on a new network.
func (c *Controller) Sweep() {
	for _, domain := range SeedCandidates() {
		c.startProbe(core.NormalizeDomain(domain), sweepMinAge)
	}
}

// Run keeps the route table tidy and re-sweeps on a timer.
func (c *Controller) Run(ctx context.Context) {
	clean := time.NewTicker(routeCleanEvery)
	defer clean.Stop()
	sweep := time.NewTicker(sweepEvery)
	defer sweep.Stop()

	go c.reporter.Run(ctx)
	// The transition above is edge triggered. A report that failed once, or a
	// verdict from before the share existed, otherwise stays on this device
	// forever, and the shared table never converges with what the machine
	// knows. Replaying the blocked set on start is safe because the server
	// merges observations idempotently.
	go c.shareKnownBlocks(ctx)
	c.Sweep()
	for {
		select {
		case <-ctx.Done():
			return
		case <-clean.C:
			now := time.Now()
			c.routes.Cleanup(now)
			c.ReconcileRoutes(now)
		case <-sweep.C:
			c.Sweep()
		}
	}
}

// ownsRouteLocked reports whether a domain may keep its host routes: a live
// block verdict, or a forced block override, which has no probe verdict. The
// caller holds c.mu.
func (c *Controller) ownsRouteLocked(domain string, now time.Time) bool {
	if c.profile.State(domain, now) == StateBlocked {
		return true
	}
	forced, ok := c.overrides.Forced(domain)
	return ok && forced == StateBlocked
}

// ReconcileRoutes drops host routes whose verdict has expired or changed. An
// address stays while any other blocked domain still owns it, so removing one
// domain's verdict never breaks another's route.
func (c *Controller) ReconcileRoutes(now time.Time) {
	if c.routes == nil {
		return
	}
	c.mu.Lock()
	if c.profile == nil {
		c.mu.Unlock()
		return
	}
	gen := c.generation.Load()
	owners := map[string]int{}
	for domain, ips := range c.blockedIPs {
		if !c.ownsRouteLocked(domain, now) {
			delete(c.blockedIPs, domain)
			continue
		}
		for _, ip := range ips {
			owners[ip]++
		}
	}
	c.mu.Unlock()
	var remove []string
	for _, ip := range c.routes.Prefixes() {
		if owners[ip] == 0 {
			remove = append(remove, ip)
		}
	}
	if len(remove) > 0 {
		c.routes.RemoveGen(gen, remove)
	}
}

// sinkholeHintFor compares the network's own resolver with the address the
// authenticated resolver returned. Only a private or loopback answer is named:
// a CDN or split-horizon difference is normal.
func sinkholeHintFor(ctx context.Context, gateway, domain string, trusted []net.IP) string {
	if gateway == "" || len(trusted) == 0 {
		return ""
	}
	gatewayIPs, err := lookupAt(ctx, gateway, domain)
	if err != nil || len(gatewayIPs) == 0 {
		return ""
	}
	if !suspiciousDNSAnswer(gatewayIPs) {
		return ""
	}
	return "gateway " + gateway + " answered " + joinIPs(gatewayIPs) + " while egress answered " + joinIPs(trusted)
}

// lookupAt asks one specific resolver, so a comparison records which server
// answered instead of trusting whichever one the system happens to use.
func lookupAt(ctx context.Context, server, domain string) ([]net.IP, error) {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
		},
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	addrs, err := resolver.LookupIPAddr(lookupCtx, domain)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if a.IP.To4() != nil {
			out = append(out, a.IP)
		}
	}
	return out, nil
}

// suspiciousDNSAnswer names the answers that can only be a sinkhole: a private,
// loopback, link-local or unspecified address for a public name. A merely
// different public address is not enough, because CDNs and split-horizon
// resolvers differ legitimately.
func suspiciousDNSAnswer(ips []net.IP) bool {
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

func joinIPs(ips []net.IP) string {
	parts := make([]string, 0, len(ips))
	for _, ip := range ips {
		parts = append(parts, ip.String())
	}
	return strings.Join(parts, ",")
}

func (c *Controller) trackIPsLocked(domain string, ips []net.IP) {
	if c.blockedIPs == nil {
		c.blockedIPs = map[string][]string{}
	}
	seen := map[string]bool{}
	for _, key := range c.blockedIPs[domain] {
		seen[key] = true
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			key := v4.String()
			if !seen[key] {
				seen[key] = true
				c.blockedIPs[domain] = append(c.blockedIPs[domain], key)
			}
		}
	}
}

func parseProbeIPs(raw []string) []net.IP {
	out := make([]net.IP, 0, len(raw))
	for _, s := range raw {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

// mergeFeed installs domains learned by other devices as blocked entries.
// refreshProtocolsGen probes outbound UDP, TCP, DNS and ICMP once per network so
// the shared table carries a protocol picture too. A joining device then knows
// to start on the WebSocket path when UDP is blocked.
func (c *Controller) refreshProtocolsGen(gen uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	var reports []splitProtocolReport
	if c.protocolsFn != nil {
		reports = c.protocolsFn(ctx)
	} else {
		reports = ProbeProtocols(ctx)
	}
	if c.generation.Load() != gen {
		return
	}
	if c.reporter != nil && c.shareReports.Load() {
		c.reporter.SetProtocolsGen(gen, reports)
	}
	c.mu.Lock()
	if c.generation.Load() != gen || c.profile == nil {
		c.mu.Unlock()
		return
	}
	changed := 0
	if c.profile.Protocols == nil {
		c.profile.Protocols = map[string]string{}
	}
	for _, r := range reports {
		if r.State == "" || r.State == "unknown" {
			continue
		}
		if c.profile.Protocols[r.Protocol] != r.State {
			c.profile.Protocols[r.Protocol] = r.State
			changed++
		}
	}
	if changed > 0 {
		c.saveLocked()
	}
	snapshot := c.profile.ProtocolStates()
	c.mu.Unlock()
	if changed > 0 {
		c.log.Printf("split: protocol picture %v", snapshot)
	}
}

func (c *Controller) mergeFeedGen(gen uint64, domains []feedDomain, protocols []feedProtocol) {
	now := time.Now()
	// A domain pinned direct locally is never pulled in by the shared table.
	filtered := make([]feedDomain, 0, len(domains))
	for _, d := range domains {
		if !c.overrides.Allowed(d.Domain) {
			filtered = append(filtered, d)
		}
	}
	domains = filtered
	c.mu.Lock()
	if c.generation.Load() != gen || c.profile == nil {
		c.mu.Unlock()
		return
	}
	added, updated := mergeFeedDomains(c.profile, domains, now)
	protos := mergeProtocols(c.profile, protocols)
	if added > 0 || updated > 0 || protos > 0 {
		c.saveLocked()
	}
	network := c.network
	aliases := append([]string(nil), c.aliases...)
	iface := c.iface
	c.mu.Unlock()
	if added > 0 {
		c.log.Printf("split: merged %d domains from the shared feed", added)
	}
	if protos > 0 {
		c.log.Printf("split: %.0f protocol observations merged", float64(protos))
	}
	// Do not re-check a domain the operator pinned.
	if len(domains) > 0 {
		c.resolveConflictsGen(gen, network, aliases, iface, domains)
	}
}

// DomainStatus is one blocked domain as the local page shows it.
type DomainStatus struct {
	Name      string
	Evidence  Evidence
	ServedBy  string
	Unserved  bool
	LastProbe time.Time
	// Scope says whether this is a local verdict or a peer hint, and Expires
	// bounds it, so the app can show "blocked here" or "reported by peers"
	// instead of one ambiguous label.
	Scope   string
	Expires time.Time
}

// StatusSnapshot returns the blocked set for the local page.
func (c *Controller) StatusSnapshot() (network string, domains []DomainStatus) {
	c.mu.Lock()
	defer c.mu.Unlock()
	network = c.network
	now := time.Now()
	for name, entry := range c.profile.Entries {
		// Show the effective verdict, not a raw row: an expired lease or a
		// non-routing hint is not a block.
		if c.profile.State(name, now) != StateBlocked {
			continue
		}
		domains = append(domains, DomainStatus{
			Name:      name,
			Evidence:  entry.Evidence,
			ServedBy:  entry.ServedBy,
			Unserved:  entry.Unserved,
			LastProbe: entry.LastProbe,
			Scope:     entry.Scope,
			Expires:   entry.Expires,
		})
	}
	sort.Slice(domains, func(i, j int) bool { return domains[i].Name < domains[j].Name })
	return network, domains
}

// resolveConflictsGen answers the server's re-check or verification request for
// a contested domain and shares the answer. The blocked side verifies, the
// allowing side re-checks; either way the answer is a final observation.
func (c *Controller) resolveConflictsGen(gen uint64, network string, aliases []string, iface string, domains []feedDomain) {
	for _, d := range domains {
		if c.generation.Load() != gen {
			return
		}
		if !d.Recheck && !d.Verify {
			continue
		}
		c.mu.Lock()
		if c.generation.Load() != gen {
			c.mu.Unlock()
			return
		}
		state := c.profile.State(d.Domain, time.Now())
		c.mu.Unlock()
		if d.Recheck && state == StateBlocked {
			continue
		}
		if d.Verify && state != StateBlocked {
			continue
		}
		c.probeWG.Add(1)
		go func(domain string) {
			defer c.probeWG.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if c.generation.Load() != gen {
				return
			}
			res := c.probeConfirmed(ctx, domain, ProbeOptions{Interface: iface, Timeout: ProbeTimeout})
			if c.generation.Load() != gen {
				return
			}
			answer := ""
			switch {
			case res.State == StateBlocked:
				answer = "blocked"
			case res.State == StateAllowed && !res.Transient && !res.Weak:
				answer = "allowed"
			}
			if answer == "" {
				// Inconclusive: leave the domain contested rather than
				// publishing an answer the probe did not prove.
				return
			}
			evidence := string(res.Evidence)
			if evidence == "" {
				evidence = string(EvidenceFeed)
			}
			if c.shareReports.Load() && c.reporter != nil {
				c.reporter.ReportObservationFor(ctx, gen, network, aliases, domain, answer, evidence, true)
			}
		}(d.Domain)
	}
}

// refreshSitesGen re-verifies blocked sites the server has leased to this device.
// Any observation resets the weekly timer, so the work is a plain probe plus a
// report; it does not need to be the same client that added the entry.
func (c *Controller) refreshSitesGen(gen uint64, network string, aliases []string, due []feedDomain) {
	c.mu.Lock()
	if c.generation.Load() != gen {
		c.mu.Unlock()
		return
	}
	iface := c.iface
	c.mu.Unlock()
	for _, d := range due {
		if c.generation.Load() != gen {
			return
		}
		if c.overrides.Allowed(d.Domain) {
			continue
		}
		c.probeWG.Add(1)
		go func(domain string) {
			defer c.probeWG.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if c.generation.Load() != gen {
				return
			}
			res := c.probeConfirmed(ctx, domain, ProbeOptions{Interface: iface, Timeout: ProbeTimeout})
			if c.generation.Load() != gen {
				return
			}
			state := ""
			switch {
			case res.State == StateBlocked:
				state = "blocked"
			case res.State == StateAllowed && !res.Transient && !res.Weak:
				state = "allowed"
			}
			if state == "" {
				// An inconclusive refresh proves nothing; keep the entry.
				return
			}
			evidence := string(res.Evidence)
			if evidence == "" {
				evidence = string(EvidenceFeed)
			}
			if c.shareReports.Load() && c.reporter != nil {
				c.reporter.ReportObservationFor(ctx, gen, network, aliases, domain, state, evidence, false)
			}
			// A definitive refresh is real evidence: record it locally so this
			// device stops routing an allowed domain, or blocks a refused one,
			// only if the generation is still the one that requested the check.
			now := time.Now()
			c.mu.Lock()
			if c.generation.Load() != gen {
				c.mu.Unlock()
				return
			}
			if recordProbeOutcome(c.profile, domain, res, now) {
				c.saveLocked()
			}
			c.mu.Unlock()
			log.Printf("split: refreshed %s -> %s", domain, state)
		}(d.Domain)
	}
}

func (c *Controller) localState(domain string) DomainState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.profile.State(domain, time.Now())
}

func (c *Controller) saveLocked() {
	if err := c.profile.Save(c.path); err != nil {
		c.log.Printf("split: save profile: %v", err)
	}
}

// BlockedCount is used by diagnose.
func (c *Controller) BlockedCount() (domains, routed int) {
	c.mu.Lock()
	domains = len(c.profile.BlockedDomains(time.Now()))
	c.mu.Unlock()
	return domains, c.routes.Count()
}

// Enabled reports split mode. It is unconditional: routing all traffic
// through the tunnel was removed so a client can never spend the relay's
// bandwidth on ordinary browsing.
func Enabled() bool { return true }

const (
	// Route lifetimes. The DNS TTL is honoured with a floor so short TTLs do
	// not thrash the table, and a cap so a stale entry cannot live for days.
	routeMinTTL     = 10 * time.Minute
	routeMaxTTL     = 6 * time.Hour
	maxSplitRoutes  = 500
	routeCleanEvery = 60 * time.Second
)

// routeRunner runs one `ip route` invocation. Tests replace it.
type routeRunner func(args ...string) error

// RouteManager owns the /32 routes that send learned-blocked destinations into
// wg0. Routes disappear with the interface, but expiry keeps the table small
// between network changes.
type RouteManager struct {
	mu  sync.Mutex
	gen uint64
	dev string
	log *log.Logger
	run routeRunner
	// list reads the kernel's routes. Injected so tests never touch the real
	// tunnel; nil means "no listing", which is what a test fake wants.
	list   func(dev string) []string
	routes map[string]time.Time
	order  []string
	// onChange is told the routed set whenever it changes. Windows needs this:
	// WireGuard only carries destinations named in the peer's AllowedIPs, so a
	// route the driver does not know about blackholes silently.
	onChange func([]string)
}

func NewRouteManager(dev string, logger *log.Logger) *RouteManager {
	return &RouteManager{
		dev:    dev,
		log:    logger,
		routes: map[string]time.Time{},
		run:    routeCommands(dev),
		list:   kernelRoutesOn,
	}
}

// Fence advances the generation guard so older route mutations become no-ops.
func (m *RouteManager) Fence(gen uint64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if gen > m.gen {
		m.gen = gen
	}
	m.mu.Unlock()
}

// Reset removes every route on the tunnel device that this process did not
// add. After a restart or a network change the kernel still holds the previous
// network's routes, and the in-memory map cannot see them; without this they
// accumulate and keep sending traffic through the tunnel.
func (m *RouteManager) Reset() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resetLocked()
}

// ResetFor resets routes only if the route manager is still on gen.
func (m *RouteManager) ResetFor(gen uint64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen != gen {
		return
	}
	m.resetLocked()
}

func (m *RouteManager) resetLocked() {
	removed := 0
	if m.list != nil {
		for _, prefix := range m.list(m.dev) {
			if err := m.run("del", prefix); err == nil {
				removed++
			}
		}
	}
	m.routes = map[string]time.Time{}
	m.order = nil
	m.notifyLocked()
	if removed > 0 {
		log.Printf("split: cleared %d stale tunnel routes", removed)
	}
}

// kernelRoutesOn lists the destination routes the kernel holds on dev.
func kernelRoutesOn(dev string) []string {
	if dev == "" {
		return nil
	}
	switch runtime.GOOS {
	case "windows":
		out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
			"Get-NetRoute -InterfaceAlias '"+dev+"' -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.DestinationPrefix }").Output()
		if err != nil {
			return nil
		}
		return parseTunnelRoutes(string(out))
	case "linux":
		out, err := exec.Command("ip", "route", "show", "dev", dev).Output()
		if err != nil {
			return nil
		}
		return parseTunnelRoutes(string(out))
	}
	return nil
}

// parseTunnelRoutes returns the destinations of the routes on the tunnel,
// excluding the tunnel subnet itself, which the tunnel needs.
func parseTunnelRoutes(output string) []string {
	var out []string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		dst := fields[0]
		if dst == "10.88.0.0/24" || dst == "default" {
			continue
		}
		out = append(out, dst)
	}
	return out
}

// routeExec builds one command. Tests replace it to assert the argument
// list without touching the kernel.
var routeExec = exec.Command

// routeCommands returns the host-route commands for the current platform.
// Linux uses iproute2; macOS uses the BSD route(8) syntax. Both are scoped to
// the tunnel interface, so the physical link is untouched. Callers pass the
// verb first: ("replace", ip) or ("del", ip).
func routeCommands(dev string) routeRunner {
	if runtime.GOOS == "darwin" {
		return func(args ...string) error {
			switch args[0] {
			case "replace":
				return routeExec("route", "-n", "add", "-host", args[1], "-interface", dev).Run()
			case "del":
				return routeExec("route", "-n", "delete", "-host", args[1]).Run()
			}
			return fmt.Errorf("unsupported route command %q", args)
		}
	}
	if runtime.GOOS == "windows" {
		return func(args ...string) error {
			// Reset replays prefixes read back from the routing table, which
			// already carry /32; Add passes a bare address. Accept both, or
			// cleanup asks for 1.2.3.4/32/32 and silently leaves the route.
			prefix := args[1]
			if !strings.Contains(prefix, "/") {
				prefix += "/32"
			}
			switch args[0] {
			case "replace":
				return routeExec("powershell", "-NoProfile", "-NonInteractive", "-Command",
					"New-NetRoute -DestinationPrefix '"+prefix+"' -InterfaceAlias '"+dev+"' -PolicyStore ActiveStore -ErrorAction Stop | Out-Null").Run()
			case "del":
				return routeExec("powershell", "-NoProfile", "-NonInteractive", "-Command",
					"Remove-NetRoute -DestinationPrefix '"+prefix+"' -Confirm:$false -ErrorAction SilentlyContinue | Out-Null").Run()
			}
			return fmt.Errorf("unsupported route command %q", args)
		}
	}
	return func(args ...string) error {
		switch args[0] {
		case "replace":
			return routeExec("ip", "route", "replace", args[1], "dev", dev).Run()
		case "del":
			return routeExec("ip", "route", "del", args[1], "dev", dev).Run()
		}
		return fmt.Errorf("unsupported route command %q", args)
	}
}

// OnChange registers a callback for routed-set changes.
func (m *RouteManager) OnChange(fn func([]string)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onChange = fn
}

// notifyLocked hands the current routed set to the callback. The caller holds
// the lock; the callback is expected to be quick (one wg set).
func (m *RouteManager) notifyLocked() {
	if m.onChange == nil {
		return
	}
	out := make([]string, 0, len(m.order))
	for _, key := range m.order {
		if _, ok := m.routes[key]; ok {
			out = append(out, key)
		}
	}
	m.onChange(out)
}

// Prefixes reports the current routed set, for callers that need to resend it.
func (m *RouteManager) Prefixes() []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.order))
	for _, key := range m.order {
		if _, ok := m.routes[key]; ok {
			out = append(out, key)
		}
	}
	return out
}

func (m *RouteManager) Add(ips []net.IP, ttl time.Duration, now time.Time) {
	if m == nil || m.dev == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addLocked(ips, ttl, now)
}

// AddGen installs host routes only if the route manager is still on gen.
func (m *RouteManager) AddGen(gen uint64, ips []net.IP, ttl time.Duration, now time.Time) {
	if m == nil || m.dev == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen != gen {
		return
	}
	m.addLocked(ips, ttl, now)
}

func (m *RouteManager) addLocked(ips []net.IP, ttl time.Duration, now time.Time) {
	if ttl < routeMinTTL {
		ttl = routeMinTTL
	}
	if ttl > routeMaxTTL {
		ttl = routeMaxTTL
	}
	expiry := now.Add(ttl)

	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		key := v4.String()
		if _, ok := m.routes[key]; ok {
			m.routes[key] = expiry
			continue
		}
		if len(m.routes) >= maxSplitRoutes && len(m.order) > 0 {
			oldest := m.order[0]
			m.order = m.order[1:]
			delete(m.routes, oldest)
			_ = m.run("del", oldest)
		}
		if err := m.run("replace", key); err != nil {
			log.Printf("split: route add %s failed: %v", key, err)
			continue
		}
		m.routes[key] = expiry
		m.order = append(m.order, key)
		log.Printf("split: routed %s via %s until %s", key, m.dev, expiry.Format(time.RFC3339))
	}
	m.notifyLocked()
}

func (m *RouteManager) Cleanup(now time.Time) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.order[:0]
	for _, key := range m.order {
		expiry, ok := m.routes[key]
		if !ok {
			continue
		}
		if now.After(expiry) {
			_ = m.run("del", key)
			delete(m.routes, key)
			continue
		}
		kept = append(kept, key)
	}
	if len(kept) != len(m.order) {
		m.order = kept
		m.notifyLocked()
		return
	}
	m.order = kept
}

// Remove deletes specific host routes, used when a domain becomes allowed
// again.
func (m *RouteManager) Remove(keys []string) {
	if m == nil || len(keys) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeLocked(keys)
}

// RemoveGen deletes host routes only if the route manager is still on gen.
func (m *RouteManager) RemoveGen(gen uint64, keys []string) {
	if m == nil || len(keys) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen != gen {
		return
	}
	m.removeLocked(keys)
}

func (m *RouteManager) removeLocked(keys []string) {
	for _, key := range keys {
		if _, ok := m.routes[key]; !ok {
			continue
		}
		_ = m.run("del", key)
		delete(m.routes, key)
	}
	m.notifyLocked()
}

// Clear removes every route this manager added, for a network change.
func (m *RouteManager) Clear() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, key := range m.order {
		_ = m.run("del", key)
	}
	m.routes = map[string]time.Time{}
	m.order = nil
	m.notifyLocked()
}

func (m *RouteManager) Count() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.routes)
}

// seedCandidates are the domains worth testing on a new network. They are not
// assumed blocked: the sweep probes each one directly and records the result in
// the network profile. The list comes from measurements on Australian school
// networks in November 2026, plus the obvious redirect targets.
var seedCandidates = []string{
	// Social and messaging
	"discord.com",
	"x.com",
	"twitter.com",
	"instagram.com",
	"facebook.com",
	"www.facebook.com",
	"tiktok.com",
	"www.tiktok.com",
	"reddit.com",
	"www.reddit.com",
	"old.reddit.com",
	// Video and streaming
	"netflix.com",
	"www.netflix.com",
	"twitch.tv",
	"www.twitch.tv",
	"youtube.com",
	"www.youtube.com",
	// Music
	"spotify.com",
	"open.spotify.com",
	// Gaming
	"store.steampowered.com",
	"steamcommunity.com",
	"poki.com",
	"www.poki.com",
	"roblox.com",
	"www.roblox.com",
	// Commonly allowed, useful as controls
	"google.com",
	"www.google.com",
	"github.com",
	"chatgpt.com",
}

// SeedCandidates returns a copy so callers cannot mutate the seed.
func SeedCandidates() []string {
	out := make([]string, len(seedCandidates))
	copy(out, seedCandidates)
	return out
}
