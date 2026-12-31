// Package provisioner is the Proxmox-facing side of the orchestrator. It
// turns a high-level intent ("clone a VM for the warm pool", "inject a JIT
// config into VM 10042", "destroy this VM") into the corresponding Proxmox
// VE API calls.
//
// All Provisioner methods accept a context.Context and propagate it to
// every underlying call. Network errors are wrapped with %w so callers can
// errors.Is them against package-level sentinel errors where needed.
package provisioner

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/jellydator/ttlcache/v3"
	"github.com/luthermonson/go-proxmox"

	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/config"
	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/tags"
)

// ErrTemplateNotFound is returned by [New] when the configured template
// VMID cannot be located on any node in the cluster.
var ErrTemplateNotFound = errors.New("provisioner: template VMID not found on any node")

// ErrLinkedCloneCrossNode indicates a Clone with Linked=true that targets a
// node different from the template's node. Linked clones must stay on the
// template's node because they reference its disks.
var ErrLinkedCloneCrossNode = errors.New("provisioner: linked clones must target the template's node")

// ErrFirewallGroupNotFound is returned by [New] when proxmox.firewall is
// enabled but the configured security_group is absent from the
// datacenter firewall. Failing at startup prevents every clone from
// attaching an inert type=group rule that would leave the runner
// unsandboxed under a permissive PVE input policy (issue #419).
var ErrFirewallGroupNotFound = errors.New("provisioner: configured firewall security group not found in datacenter firewall")

// Operational sentinels callers can errors.Is against. These wrap the
// underlying go-proxmox / HTTP-status error so the detection live
// inside this package — callers never have to string-match Proxmox
// response text.
var (
	// ErrVMNotFound means the Proxmox API responded with "vm not
	// found" (typically HTTP 500 wrapping "Configuration file
	// 'nodes/.../qemu-server/<vmid>.conf' does not exist" or HTTP 404).
	// Destroy/Stop treat this as idempotent success.
	ErrVMNotFound = errors.New("provisioner: vm not found")

	// ErrVMAlreadyRunning is returned by Start when the VM is already
	// powered on. The caller's desired post-condition is already met.
	ErrVMAlreadyRunning = errors.New("provisioner: vm already running")

	// ErrGuestAgentNotReady is the transient class returned during the
	// brief window where the VM is up but the qemu-guest-agent socket
	// isn't responsive yet (firstboot scripts, systemd churn, etc.).
	// Callers (e.g. scaler.injectWithRetry) should retry with backoff
	// rather than burning the VM.
	ErrGuestAgentNotReady = errors.New("provisioner: qemu-guest-agent not ready")
)

// VM is the orchestrator's view of a Proxmox VM. It is intentionally tiny —
// the persistent store (ent) carries the richer state.
//
// Profile is populated by ListOwnedVMs from the VM's profile tag (or
// the empty string when no profile tag is present, which Adopt then
// treats as the default profile). Other call sites that construct VM
// without a profile context can leave it empty.
type VM struct {
	InstanceID, BootID string
	startedAt          time.Time
	AssignmentValid    func(context.Context) bool
	VMID               int
	Node               string
	Name               string
	Profile            string
}

// CloneOptions are passed to [Provisioner.Clone]. NewVMID is allocated by
// the caller (pool manager); Node is chosen by the NodeSelector.
//
// Profile names the runner profile this clone belongs to (see
// internal/config.ProfileConfig). An empty Profile is treated as
// tags.DefaultProfile so callers that pre-date the profiles abstraction
// continue to work.
//
// TemplateVMID, CPUCores, MemoryMB, DiskGB, and Storage are optional
// per-clone overrides. Zero / empty inherits from the global Proxmox
// config (TemplateVMID) or from the template VM (CPU / memory / disk).
// CPU and memory are applied post-clone via VirtualMachine.Config; disk
// is resized via the resize endpoint when the requested size exceeds
// the template's current disk.
type CloneOptions struct {
	NewVMID   int
	Node      string
	Name      string
	Linked    bool
	PoweredOn bool

	Profile      string
	TemplateVMID int
	CPUCores     int
	MemoryMB     int
	DiskGB       int
	Storage      string

	// TemplateClass is "stable" or "candidate" — stamped onto
	// the VM's Proxmox tag for canary attribution. Empty
	// defaults to "stable" via tags.Initial so callers without
	// a canary controller pay nothing.
	TemplateClass string

	// NICs, when non-empty, sets the cloned VM's network
	// interfaces post-clone (net0 is the first entry, net1 the
	// second, ...). Nil leaves the template's NICs in place. The
	// pool manager builds this from the profile's network config.
	NICs []CloneNIC

	// IPConfig, when non-empty, sets the Proxmox cloud-init
	// ipconfig0 field (e.g. "ip=10.0.0.10/24,gw=10.0.0.1"). The
	// VM boots with that address baked in by Proxmox's built-in
	// cloud-init drive. Empty leaves ipconfig0 untouched (DHCP
	// fallback or whatever the template configured).
	IPConfig string
}

// CloneNIC describes one network interface attachment on a
// cloned VM. Bridge is required; the rest are optional.
type CloneNIC struct {
	// Bridge is the Proxmox bridge name (e.g. "vmbr0"). Required.
	Bridge string

	// VLANTag tags the bridge; 0 = untagged (when VLANUntagged is
	// false, 0 means "skip the tag= attribute entirely" so the
	// bridge's VLAN-aware default applies).
	VLANTag int

	// VLANUntagged forces the NIC untagged even when VLANTag is
	// 0 — disambiguates the zero-vs-omitted case.
	VLANUntagged bool

	// MTU sets the link MTU. 0 inherits the bridge default.
	MTU int

	// Model is the virtio model string; empty defaults to
	// virtio (Proxmox's recommended high-performance driver).
	Model string
}

// Provisioner is the contract the rest of the orchestrator uses to talk to
// Proxmox. The proxmox-backed implementation (see [New]) is the only
// implementation in production.
type Provisioner interface {
	Clone(ctx context.Context, opts CloneOptions) (*VM, error)
	Start(ctx context.Context, vm *VM) error
	Stop(ctx context.Context, vm *VM) error
	Destroy(ctx context.Context, vm *VM) error
	WaitReady(ctx context.Context, vm *VM, timeout time.Duration) error
	RecheckReady(ctx context.Context, vm *VM) error
	InjectJITConfig(ctx context.Context, vm *VM, jitConfig string) error
	ReadJITConfig(ctx context.Context, vm *VM) ([]byte, error)
	ListOwnedVMs(ctx context.Context) ([]*VM, error)
	GuestInventory(ctx context.Context) (GuestInventory, error)

	// SnapshotCreate takes a named snapshot of the VM and waits for the
	// task to settle. The pool manager calls it once right after Clone
	// (while the VM is still stopped) in snapshot-rollback recycle mode
	// so SnapshotRollback can later restore the pristine post-clone
	// state. Requires snapshot-capable storage; on storage that can't
	// snapshot, Proxmox fails the task and the error is surfaced.
	SnapshotCreate(ctx context.Context, vm *VM, name string) error

	// SnapshotRollback rolls the VM back to the named snapshot and
	// waits for the task to settle. Rolling back a stopped VM returns
	// it to the (stopped) snapshot state. Fails when the snapshot does
	// not exist — callers treat that as "this VM can't be recycled"
	// and fall back to destroying it.
	SnapshotRollback(ctx context.Context, vm *VM, name string) error

	// PowerState returns the Proxmox status string for the VM —
	// typically "running", "stopped", or "paused". Returns an empty
	// string when the VM cannot be located (callers should treat that
	// as "unknown" and skip — not as "stopped"). Used by the pool
	// manager's power-state poller to detect job completion: the
	// in-VM gh-runner.service powers off after the runner exits, and
	// observing "stopped" on an Assigned/Running row is the orchestrator's
	// completion signal in lieu of an in-VM hook.
	PowerState(ctx context.Context, vm *VM) (string, error)

	// Ping does the cheapest possible Proxmox API call (GET /version) so
	// callers can drive readiness probes. Returns nil iff the API is
	// reachable + the configured credentials still work.
	Ping(ctx context.Context) error

	// TemplateNode reports the node the template VM lives on. Useful for
	// the pool manager when deciding where to place a linked clone.
	TemplateNode() string

	// Client returns the underlying Proxmox client. Exposed for code
	// that needs to issue calls outside the Provisioner's typed surface
	// (e.g. the least-loaded NodeSelector). Callers must not retain the
	// pointer past the Provisioner's lifetime.
	Client() *proxmox.Client

	// IsRecentlyDestroyed reports whether the VMID's qmdestroy task
	// completed within the given cooldown window. The pool's VMID
	// allocator consults this so a freshly freed VMID isn't reissued
	// while PVE-side lock-file cleanup is still settling — which
	// otherwise produces "VM N is running - destroy failed" errors
	// and 60s lock-file timeouts.
	IsRecentlyDestroyed(vmid int, cooldown time.Duration) bool

	// InFlightCloneCount returns the number of clones currently inside
	// Clone() between the PVE qmclone task returning and the follow-up
	// qmconfig that applies our owner tags. The pool's headroom
	// calculation adds this to stats.Provisioning so reconcile ticks
	// can't double-dispatch clones that the previous tick has in flight.
	InFlightCloneCount() int
}

// pmox is the production Provisioner backed by github.com/luthermonson/go-proxmox.
type pmox struct {
	cfg          config.ProxmoxConfig
	cli          *proxmox.Client
	scaleSetName string
	vmNamePrefix string // e.g. "gh-runner-<scaleset>-" — used to detect untagged orphans
	templateNode string
	log          *slog.Logger

	// inFlightClones tracks VMIDs currently inside Clone() between the
	// PVE qmclone task returning and the follow-up qmconfig that applies
	// our owner tags. ListOwnedVMs consults this so the brief untagged
	// window doesn't flap a "list-owned: untagged orphan detected"
	// warning under sustained load. Values are the timestamp the entry
	// was inserted (kept for diagnostics; the library handles expiry).
	//
	// The cache's TTL bounds how long an entry survives in case Clone
	// hangs and never returns to clear it. Set via the constructor from
	// pool.clone_inflight_grace; zero falls back to a 5m default.
	inFlightClones *ttlcache.Cache[int, time.Time]

	// recentlyDestroyed tracks VMIDs whose Proxmox qmdestroy task has
	// recently completed. The pool's allocateVMID consults this via
	// IsRecentlyDestroyed to avoid reissuing a VMID while PVE-side
	// lock-file cleanup is still settling — which would otherwise
	// produce "VM N is running - destroy failed" errors.
	//
	// The cache's TTL bounds entry lifetime; it is a memory ceiling, not
	// the cooldown — callers of IsRecentlyDestroyed pass their own
	// (typically shorter) cooldown. Set via the constructor from
	// pool.vmid_reuse_cooldown × 4; zero falls back to a 10m default.
	recentlyDestroyed *ttlcache.Cache[int, time.Time]
}

// Options configures Provisioner trackers separate from the static
// Proxmox connection settings. Zero values fall back to safe defaults.
type Options struct {
	// CloneInflightTTL bounds how long an in-flight clone entry may
	// live before the background sweep prunes it. Protects against
	// a Clone() that hangs and never reaches its defer-Delete.
	// Defaults to 5 minutes.
	CloneInflightTTL time.Duration

	// RecentlyDestroyedTTL bounds how long a destroyed-VMID entry
	// stays in the cooldown map. The pool's allocateVMID consults
	// IsRecentlyDestroyed with its own (shorter) cooldown, so this
	// TTL is purely a memory ceiling for the map — pick something
	// comfortably above the longest plausible vmid_reuse_cooldown.
	// Defaults to 10 minutes.
	RecentlyDestroyedTTL time.Duration
}

// New constructs a Proxmox-backed Provisioner. It performs a one-time
// scan of the cluster to locate the template VMID and caches the result.
//
// vmNamePrefix and the decimal VMID must exactly match a worker name.
//
// The provided ctx governs the ttlcache background eviction goroutines
// that prune stale in-flight clone and recently-destroyed entries.
// Cancel the context to stop the trackers at shutdown.
func New(ctx context.Context, cfg config.ProxmoxConfig, scaleSetName, vmNamePrefix string, opts Options, log *slog.Logger) (Provisioner, error) {
	if log == nil {
		log = slog.Default()
	}
	if opts.CloneInflightTTL <= 0 {
		opts.CloneInflightTTL = 5 * time.Minute
	}
	if opts.RecentlyDestroyedTTL <= 0 {
		opts.RecentlyDestroyedTTL = 10 * time.Minute
	}
	cli := newProxmoxClient(cfg)
	p := &pmox{
		cfg:               cfg,
		cli:               cli,
		scaleSetName:      scaleSetName,
		vmNamePrefix:      vmNamePrefix,
		log:               log,
		inFlightClones:    newTracker(opts.CloneInflightTTL),
		recentlyDestroyed: newTracker(opts.RecentlyDestroyedTTL),
	}
	if err := p.discoverTemplateNode(ctx); err != nil {
		return nil, err
	}
	if err := p.validateFirewallSecurityGroup(ctx); err != nil {
		return nil, err
	}
	// ttlcache.Start runs a background eviction loop; stop it when ctx
	// fires. Without WithDisableTouchOnHit a read would extend the TTL,
	// which would mask a hung Clone() exactly when the entry is supposed
	// to be pruned — and would lengthen recentlyDestroyed cooldown beyond
	// the configured ceiling.
	go p.inFlightClones.Start()
	go p.recentlyDestroyed.Start()
	go func() {
		<-ctx.Done()
		p.inFlightClones.Stop()
		p.recentlyDestroyed.Stop()
	}()
	log.Info("provisioner ready", "template_vmid", cfg.TemplateVMID, "template_node", p.templateNode)
	return p, nil
}

// newTracker constructs a VMID→insertion-timestamp cache with the given
// TTL. WithDisableTouchOnHit keeps reads from extending the TTL — the
// TTL is meant to bound how long a leaked entry survives, not to be
// reset every time the orchestrator looks at it.
func newTracker(ttl time.Duration) *ttlcache.Cache[int, time.Time] {
	return ttlcache.New[int, time.Time](
		ttlcache.WithTTL[int, time.Time](ttl),
		ttlcache.WithDisableTouchOnHit[int, time.Time](),
	)
}

// guestTransport bypasses retries and redirects during guest delivery.
// A dropped response may follow a successful write or rename. Require
// successful HTTP status even if the response body looks valid.
type guestTransport struct {
	http.RoundTripper
	once http.RoundTripper
}

func (tr guestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	path := req.URL.Path
	mutation := req.Method == http.MethodPost && (strings.HasSuffix(path, "/agent/file-write") || strings.HasSuffix(path, "/agent/exec"))
	poll := req.Method == http.MethodGet && strings.HasSuffix(path, "/agent/exec-status")
	if !mutation && !poll {
		return tr.RoundTripper.RoundTrip(req)
	}
	resp, err := tr.once.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusInternalServerError {
			return nil, errGuestUnavailable
		}
		return nil, fmt.Errorf("guest handoff returned HTTP %d", resp.StatusCode)
	}
	// go-proxmox unwraps data and discards sibling errors. Check the
	// envelope first, including for a successful null file-write reply.
	const maxAck = 64 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAck+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read guest acknowledgment: %w", err)
	}
	var envelope map[string]json.RawMessage
	if len(body) > maxAck || json.Unmarshal(body, &envelope) != nil ||
		envelope["data"] == nil || envelope["errors"] != nil || envelope["error"] != nil {
		return nil, fmt.Errorf("invalid guest acknowledgment")
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

// newProxmoxClient builds the underlying HTTP+API-token client.
//
// The HTTP transport is wrapped by hashicorp/go-retryablehttp so transient
// Proxmox API hiccups (502/503/504 during pveproxy restarts, DNS blips,
// short-lived connection errors) are retried with exponential backoff
// before surfacing to the caller. Idempotent operations (GET / inspect)
// retry up to 4 times; the underlying library only retries on its
// CheckRetry predicate, which treats 5xx + connection errors as retryable
// but NOT 4xx (e.g. 403/404 fail-fast).
func newProxmoxClient(cfg config.ProxmoxConfig) *proxmox.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// Pin TLS 1.2 floor (RFC 8996 deprecates TLS 1.0/1.1) regardless of
	// the InsecureSkipVerify opt-in — skipping cert verification doesn't
	// mean we should also accept deprecated protocol versions.
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	if cfg.InsecureSkipVerify {
		tr.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec // user-opt-in
	}

	retry := retryablehttp.NewClient()
	retry.HTTPClient = &http.Client{
		Transport: tr,
		// Per-request hard cap. Must be >= the largest task.WaitFor
		// budget (600s in Clone) — otherwise a single poll that stalls
		// past Timeout aborts a still-progressing task and the caller
		// sees a spurious failure. 15m matches the per-clone ctx
		// deadline in pool.runClone so this is just a backstop for
		// callers that forget to pass a bounded ctx; well-behaved
		// callers' ctx deadlines win long before this fires.
		Timeout: 15 * time.Minute,
	}
	retry.RetryMax = 4
	retry.RetryWaitMin = 500 * time.Millisecond
	retry.RetryWaitMax = 8 * time.Second
	// Silence the retryable-http default logger; orchestrator logs the
	// final outcome via the provisioner's slog.
	retry.Logger = nil
	retry.ErrorHandler = func(resp *http.Response, err error, _ int) (*http.Response, error) {
		// A canceled request or transport failure may have no response.
		// Preserve the cause instead of returning an invalid (nil, nil).
		if resp == nil {
			return nil, err
		}
		// Returning the last response (not an error) lets the typed
		// Proxmox client handle the HTTP status normally, including its
		// own 4xx/5xx error decoding.
		return resp, nil
	}

	hc := retry.StandardClient()
	hc.Transport = guestTransport{RoundTripper: hc.Transport, once: tr}
	return proxmox.NewClient(cfg.Endpoint,
		proxmox.WithHTTPClient(hc),
		proxmox.WithAPIToken(cfg.Auth.TokenID, cfg.Auth.TokenSecret),
	)
}

func (p *pmox) TemplateNode() string    { return p.templateNode }
func (p *pmox) Client() *proxmox.Client { return p.cli }

// IsRecentlyDestroyed returns true iff a qmdestroy for vmid completed
// within the cooldown window. The caller-supplied cooldown is checked
// against the entry's insertion timestamp; this is distinct from the
// cache TTL, which is a longer memory-ceiling. Entries are
// checked-and-evicted on access — an entry past its cooldown is
// removed the next time the same VMID is looked up — so the cache is
// lazily cleared but always returns ground truth on read.
func (p *pmox) IsRecentlyDestroyed(vmid int, cooldown time.Duration) bool {
	item := p.recentlyDestroyed.Get(vmid)
	if item == nil {
		return false
	}
	if time.Since(item.Value()) >= cooldown {
		p.recentlyDestroyed.Delete(vmid)
		return false
	}
	return true
}

// InFlightCloneCount returns the number of Clone() calls currently in
// flight. Used by the pool's headroom calculation; see the interface
// doc for the rationale.
func (p *pmox) InFlightCloneCount() int {
	return p.inFlightClones.Len()
}

// Ping issues a GET /version against the Proxmox API. This is the
// canonical cheapest call and is the basis for readiness signalling.
func (p *pmox) Ping(ctx context.Context) error {
	if _, err := p.cli.Version(ctx); err != nil {
		return fmt.Errorf("proxmox ping: %w", err)
	}
	return nil
}

// templateDiscoveryTimeoutPerNode caps how long a single per-node call
// in discoverTemplateNode may block. Without it, one unreachable
// Proxmox node would pin startup forever — the scan is sequential and
// the underlying HTTP client has no per-request deadline once a
// connection is established. Tests may override this.
var templateDiscoveryTimeoutPerNode = 30 * time.Second

// listOwnedVMsTimeoutPerNode caps how long ListOwnedVMs may spend
// querying a single node before logging a warn and moving on.
// sweepProxmoxOrphans runs every reconcile tick; a hung node would
// otherwise stall the tick for the HTTP client's full timeout (~60s).
// Tests may override this.
var listOwnedVMsTimeoutPerNode = 15 * time.Second

// preferTemplateNode uses cluster inventory only to order the normal scan.
// Querying a VM on non-owning nodes can return retryable HTTP 500s. A
// stale or unavailable hint must never replace the template checks.
func (p *pmox) preferTemplateNode(ctx context.Context, statuses proxmox.NodeStatuses, vmid int) {
	if len(statuses) < 2 || vmid <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var resources proxmox.ClusterResources
	if err := p.cli.Get(ctx, "/cluster/resources", &resources); err != nil {
		return
	}
	for _, r := range resources {
		if r == nil || r.Type != "qemu" || r.Node == "" || r.VMID != uint64(vmid) {
			continue
		}
		for i, ns := range statuses {
			if ns != nil && ns.Node == r.Node {
				statuses[0], statuses[i] = statuses[i], statuses[0]
				return
			}
		}
	}
}

// discoverTemplateNode walks the cluster to find the node hosting the
// configured template VMID. If a node has the VMID but the VM isn't a
// template, the scan continues (the VMID might appear on multiple nodes
// in some HA configurations) and the non-template hit is reported at
// end if no real template was found.
//
// Each per-node interaction is bounded by templateDiscoveryTimeoutPerNode
// so a single hung node can't pin startup.
func (p *pmox) discoverTemplateNode(ctx context.Context) error {
	statuses, err := p.cli.Nodes(ctx)
	if err != nil {
		return fmt.Errorf("provisioner: list nodes: %w", err)
	}
	p.preferTemplateNode(ctx, statuses, p.cfg.TemplateVMID)
	var nonTemplateHits []string
	for _, ns := range statuses {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if ns == nil || ns.Node == "" {
			return errors.New("incomplete node inventory during template discovery")
		}
		nodeCtx, cancel := context.WithTimeout(ctx, templateDiscoveryTimeoutPerNode)
		node, err := p.cli.Node(nodeCtx, ns.Node)
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			p.log.Warn("provisioner: get node failed; continuing scan", "node", ns.Node, "err", err)
			continue
		}
		vm, err := node.VirtualMachine(nodeCtx, p.cfg.TemplateVMID)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			continue
		}
		if !isTemplate(vm) {
			p.log.Warn("provisioner: VMID found but not a template; continuing scan",
				"vmid", p.cfg.TemplateVMID, "node", ns.Node)
			nonTemplateHits = append(nonTemplateHits, ns.Node)
			continue
		}
		p.templateNode = ns.Node
		return nil
	}
	if len(nonTemplateHits) > 0 {
		return fmt.Errorf("%w: vmid=%d found on %v but none are templates",
			ErrTemplateNotFound, p.cfg.TemplateVMID, nonTemplateHits)
	}
	return fmt.Errorf("%w: vmid=%d", ErrTemplateNotFound, p.cfg.TemplateVMID)
}

// validateFirewallSecurityGroup confirms once, at startup, that the
// datacenter security group named by proxmox.firewall.security_group
// exists. A missing group is otherwise applied as an inert type=group
// rule on every clone: fail-closed only when the PVE input policy is
// DROP, silently unfiltered otherwise — so the runner looks sandboxed
// but is not (issue #419). No-op when the per-VM firewall feature is
// disabled. Config validation already rejects an enabled firewall with
// an empty security_group; this extends that to confirm the named group
// is real.
func (p *pmox) validateFirewallSecurityGroup(ctx context.Context) error {
	if !p.cfg.Firewall.Enabled {
		return nil
	}
	// Cluster.New wires the client without the /cluster/status round-trip
	// that Client.Cluster performs — FWGroups only needs the client, and
	// the group listing is the single API call we actually require here.
	cluster := (&proxmox.Cluster{}).New(p.cli)
	groups, err := cluster.FWGroups(ctx)
	if err != nil {
		return fmt.Errorf("provisioner: list datacenter firewall security groups: %w", err)
	}
	for _, g := range groups {
		if g.Group == p.cfg.Firewall.SecurityGroup {
			return nil
		}
	}
	return fmt.Errorf("%w: %q (create it under Datacenter -> Firewall -> Security Group, or correct proxmox.firewall.security_group)",
		ErrFirewallGroupNotFound, p.cfg.Firewall.SecurityGroup)
}

func isTemplate(vm *proxmox.VirtualMachine) bool {
	// The status decoder treats even numeric 0 as true. Require the
	// independently decoded configuration flag as well.
	return vm != nil && bool(vm.Template) && vm.VirtualMachineConfig != nil && bool(vm.VirtualMachineConfig.Template)
}

// Clone clones the template VM into NewVMID on opts.Node, applies our owner
// tags, and optionally starts it.
//
// While this method is executing, NewVMID is registered in the in-flight
// clone tracker so [pmox.ListOwnedVMs] suppresses the "untagged orphan"
// warning that would otherwise fire in the narrow window between PVE's
// qmclone task returning and the follow-up qmconfig that applies our
// owner tags. The entry is removed on any return path (success or error).
func (p *pmox) Clone(ctx context.Context, opts CloneOptions) (*VM, error) {
	if opts.Linked && opts.Node != p.templateNode {
		return nil, fmt.Errorf("%w: requested node=%s template_node=%s", ErrLinkedCloneCrossNode, opts.Node, p.templateNode)
	}
	p.inFlightClones.Set(opts.NewVMID, time.Now(), ttlcache.DefaultTTL)
	defer p.inFlightClones.Delete(opts.NewVMID)

	templateVMID := resolveTemplateVMID(opts.TemplateVMID, p.cfg.TemplateVMID)
	templateNodeName, err := p.resolveTemplateNode(ctx, opts)
	if err != nil {
		return nil, err
	}

	templateNode, err := p.cli.Node(ctx, templateNodeName)
	if err != nil {
		return nil, fmt.Errorf("get template node: %w", err)
	}
	templateVM, err := templateNode.VirtualMachine(ctx, templateVMID)
	if err != nil {
		return nil, fmt.Errorf("get template vm: %w", err)
	}

	// The VMID may have been reused since startup.
	if !isTemplate(templateVM) {
		return nil, fmt.Errorf("%w: vmid=%d no longer a template", ErrTemplateNotFound, templateVMID)
	}
	newID, task, err := templateVM.Clone(ctx, buildLibCloneOptions(opts, templateNodeName, p.cfg.ResourcePool))
	if err != nil {
		return nil, fmt.Errorf("issue clone: %w", err)
	}
	if err := awaitTask(ctx, task, 600); err != nil {
		return nil, fmt.Errorf("await clone task: %w", err)
	}

	// Compute the resulting node; linked clones land on the template node.
	resultNode := opts.Node
	if opts.Linked {
		resultNode = templateNodeName
	}
	if resultNode == "" {
		resultNode = templateNodeName
	}

	newNode, err := p.cli.Node(ctx, resultNode)
	if err != nil {
		return nil, fmt.Errorf("get new node: %w", err)
	}
	newVM, err := newNode.VirtualMachine(ctx, newID)
	if err != nil {
		return nil, fmt.Errorf("fetch cloned vm: %w", err)
	}

	configOpts, err := buildCloneConfig(p.scaleSetName, opts, p.cfg.Firewall.Enabled)
	if err != nil {
		return nil, err
	}
	if p.cfg.Firewall.Enabled {
		// Profile NIC overrides carry firewall=1 via encodeNIC, but a
		// template NIC that is NOT overridden is copied verbatim by
		// the clone — and PVE only routes a NIC through the VM
		// firewall bridge when its net string carries firewall=1.
		// With enable=1 and rules in place but no NIC flag, filtering
		// silently never engages: the exact "looks sandboxed, isn't"
		// failure this feature exists to prevent. Patch every
		// inherited net<N> in the same Config call so the flag lands
		// atomically with the tags/overrides.
		configOpts = append(configOpts,
			nicFirewallPatches(newVM.VirtualMachineConfig, len(opts.NICs))...)
	}
	configTask, err := newVM.Config(ctx, configOpts...)
	if err != nil {
		return nil, fmt.Errorf("set owner tags / overrides: %w", err)
	}
	if p.cfg.RunnerGeneration != "" {
		if err := awaitTask(ctx, configTask, 120); err != nil {
			return nil, fmt.Errorf("wait for clone configuration: %w", err)
		}
	}

	// Disk resize is a distinct API endpoint (not Config). Apply after
	// the Config call so the override is visible to the resize call.
	// Proxmox treats an unprefixed value as absolute; a leading '+'
	// would mean "grow by N". We pass absolute so the value lines up
	// with the operator's stated profile.disk_gb regardless of the
	// template's current disk size.
	if opts.DiskGB > 0 {
		task, err := newVM.ResizeDisk(ctx, "scsi0", fmt.Sprintf("%dG", opts.DiskGB))
		if err != nil {
			return nil, fmt.Errorf("resize disk: %w", err)
		}
		if err := awaitTask(ctx, task, 120); err != nil {
			return nil, fmt.Errorf("await resize disk: %w", err)
		}
	}

	// Per-VM firewall MUST land before the first Start below (hot-fill
	// clones pass PoweredOn and boot inside this method): the sandbox
	// has to be active before the runner's first instruction executes,
	// not bolted on while it is already talking to the network.
	if p.cfg.Firewall.Enabled {
		if err := p.applyFirewall(ctx, newVM); err != nil {
			return nil, fmt.Errorf("apply firewall: %w", err)
		}
	}

	worker := &VM{VMID: newID, Node: resultNode, Name: opts.Name}
	if opts.PoweredOn {
		if err := p.bindSeed(ctx, worker); err != nil {
			return nil, err
		}
		if err := p.startInternal(ctx, newVM, worker.startedAt); err != nil {
			return nil, err
		}
	}

	return worker, nil
}

// applyFirewall attaches the configured datacenter security group to a
// freshly cloned VM and enables its per-VM firewall.
//
// Why this exists: Proxmox does NOT copy /etc/pve/firewall/<vmid>.fw on
// qm clone (empirically verified). The NIC's firewall=1 flag lives in
// the VM config and IS cloned, but without per-VM firewall options and
// rules the VM firewall stays disabled and traffic flows unfiltered. So
// every clone gets its rules written fresh via the PVE firewall API:
//
//  1. POST /nodes/{node}/qemu/{vmid}/firewall/rules — the security-group
//     rule ({"type":"group","action":"<group>","enable":1}).
//  2. PUT  /nodes/{node}/qemu/{vmid}/firewall/options — {"enable":1}
//     plus the dhcp toggle.
//
// Both endpoints are synchronous (no task to await). Ordering matters
// within the pair too: the group rule is inserted before the firewall
// is enabled so there is no window where an enabled firewall runs with
// an empty rule set (default input policy DROP would black-hole DHCP).
//
// Failure policy: FAIL the clone (the error propagates out of Clone and
// the pool's failed-clone path destroys the VM). A warn-and-continue
// here would let a runner that was supposed to be sandboxed run
// unsandboxed — the whole point of the feature is that this must never
// happen.
//
// Lifecycle: on destroy PVE removes the vmid.fw file together with the
// VM ("purge" semantics of qmdestroy); even if a stale file ever
// survived to a future VM reusing the VMID, it would be harmless here
// because this method rewrites fresh rules on every clone.
func (p *pmox) applyFirewall(ctx context.Context, pVM *proxmox.VirtualMachine) error {
	rule := &proxmox.FirewallRule{
		Type:   "group",
		Action: p.cfg.Firewall.SecurityGroup,
		Enable: 1,
	}
	if err := pVM.NewFirewallRule(ctx, rule); err != nil {
		return fmt.Errorf("attach security group %q to vm %d (node %s): %w",
			p.cfg.Firewall.SecurityGroup, pVM.VMID, pVM.Node, err)
	}
	fwOpts := &proxmox.FirewallVirtualMachineOption{
		Enable: true,
		Dhcp:   proxmox.IntOrBool(p.cfg.Firewall.DHCPOrDefault()),
	}
	if err := pVM.FirewallOptionSet(ctx, fwOpts); err != nil {
		return fmt.Errorf("enable firewall on vm %d (node %s): %w", pVM.VMID, pVM.Node, err)
	}
	p.log.Info("firewall applied to clone",
		"vmid", pVM.VMID, "node", pVM.Node,
		"security_group", p.cfg.Firewall.SecurityGroup, "dhcp", p.cfg.Firewall.DHCPOrDefault())
	return nil
}

// resolveTemplateVMID picks the source template VMID for a clone:
// the per-clone override (opts.TemplateVMID) wins when positive,
// otherwise we fall back to the orchestrator-global template.
// Pure function so the canary / profile-override decision is
// straightforward to test in isolation.
func resolveTemplateVMID(optOverride, defaultTemplateVMID int) int {
	if optOverride > 0 {
		return optOverride
	}
	return defaultTemplateVMID
}

// resolveTemplateNode picks the node where the source template
// lives. Linked clones must stay on the orchestrator's template
// node by construction; profile-override templates typically live
// on the same node but we re-discover when the override is
// explicitly set and differs from the global template, since the
// operator may have placed it elsewhere.
func (p *pmox) resolveTemplateNode(ctx context.Context, opts CloneOptions) (string, error) {
	if opts.TemplateVMID > 0 && opts.TemplateVMID != p.cfg.TemplateVMID {
		discovered, err := p.locateTemplate(ctx, opts.TemplateVMID)
		if err != nil {
			return "", fmt.Errorf("locate profile template %d: %w", opts.TemplateVMID, err)
		}
		return discovered, nil
	}
	return p.templateNode, nil
}

// buildLibCloneOptions translates our CloneOptions into the
// go-proxmox library shape. Linked clones set Full=0 and leave
// Target/Storage unset (the library mandates the new VM stays on
// the template node). Full clones may optionally Target a different
// node and Storage a different pool.
func buildLibCloneOptions(opts CloneOptions, templateNodeName, resourcePool string) *proxmox.VirtualMachineCloneOptions {
	cloneOpts := &proxmox.VirtualMachineCloneOptions{
		// PVE authorizes allocation against the destination pool at clone time.
		Pool:  resourcePool,
		NewID: opts.NewVMID,
		Name:  opts.Name,
	}
	if opts.Linked {
		cloneOpts.Full = proxmox.IntOrBool(false)
		return cloneOpts
	}
	cloneOpts.Full = proxmox.IntOrBool(true)
	if opts.Node != "" && opts.Node != templateNodeName {
		cloneOpts.Target = opts.Node
	}
	if opts.Storage != "" {
		cloneOpts.Storage = opts.Storage
	}
	return cloneOpts
}

// buildCloneConfig assembles the per-clone VirtualMachineOption
// slice applied to the freshly-cloned VM. It bundles owner +
// profile tags with hardware overrides (cpu/memory/NICs/ipconfig0)
// so the orchestrator can apply everything in a single Config call
// — keeping the tag-apply atomic with the resource override.
//
// firewallOn forces firewall=1 onto every rebuilt net<N> string: a
// profile network override REPLACES the template's NIC line, so
// without re-adding the flag here the override would silently strip
// the template's firewall=1 and detach the VM firewall from the
// bridge even though applyFirewall wrote rules for it.
//
// Disk resize is intentionally out of scope: it goes through a
// distinct Proxmox endpoint (ResizeDisk) and is applied separately
// after the Config call lands.
func buildCloneConfig(scaleSetName string, opts CloneOptions, firewallOn bool) ([]proxmox.VirtualMachineOption, error) {
	initial, err := tags.Initial(scaleSetName, opts.Profile, opts.TemplateClass)
	if err != nil {
		return nil, fmt.Errorf("compute initial tags: %w", err)
	}
	configOpts := []proxmox.VirtualMachineOption{
		{Name: "tags", Value: tags.Encode(initial)},
	}
	if opts.CPUCores > 0 {
		configOpts = append(configOpts, proxmox.VirtualMachineOption{Name: "cores", Value: opts.CPUCores})
	}
	if opts.MemoryMB > 0 {
		configOpts = append(configOpts, proxmox.VirtualMachineOption{Name: "memory", Value: opts.MemoryMB})
	}
	for i, nic := range opts.NICs {
		configOpts = append(configOpts, proxmox.VirtualMachineOption{
			Name:  fmt.Sprintf("net%d", i),
			Value: encodeNIC(nic, firewallOn),
		})
	}
	if opts.IPConfig != "" {
		configOpts = append(configOpts, proxmox.VirtualMachineOption{Name: "ipconfig0", Value: opts.IPConfig})
	}
	return configOpts, nil
}

// locateTemplate finds the node hosting an alternative template VMID
// (e.g. a profile-specific template that differs from the orchestrator's
// default). Uses the same per-node timeout strategy as
// discoverTemplateNode so a hung node can't pin the clone.
func (p *pmox) locateTemplate(ctx context.Context, templateVMID int) (string, error) {
	statuses, err := p.cli.Nodes(ctx)
	if err != nil {
		return "", fmt.Errorf("list nodes: %w", err)
	}
	for _, ns := range statuses {
		nodeCtx, cancel := context.WithTimeout(ctx, templateDiscoveryTimeoutPerNode)
		node, err := p.cli.Node(nodeCtx, ns.Node)
		if err != nil {
			cancel()
			continue
		}
		vm, err := node.VirtualMachine(nodeCtx, templateVMID)
		cancel()
		if err != nil {
			continue
		}
		if !isTemplate(vm) {
			continue
		}
		return ns.Node, nil
	}
	return "", fmt.Errorf("%w: vmid=%d", ErrTemplateNotFound, templateVMID)
}

// Start powers on an existing VM and waits up to 5 minutes for the task to
// settle. The VM may not yet have a working guest agent on return; call
// WaitReady to confirm.
//
// When proxmox.firewall is enabled, Start re-verifies the sandbox
// before powering on and fails rather than boot an unsandboxed VM.
// Clone covers freshly created VMs, but VMs can reach Start without
// ever having passed through this process's applyFirewall:
//
//   - crash-recovery adoption of a VM whose clone died between the
//     qmclone task completing and applyFirewall (the pool adopts a
//     stopped, verified worker as Warm
//     and later boots it via this method), and
//   - a pre-feature fleet adopted after the operator turns
//     proxmox.firewall on.
//
// ensureFirewall is idempotent: for a VM Clone already sandboxed it
// lists the rules (and skips re-adding the group rule) and re-patches
// no NIC, re-applying only the firewall options — an idempotent PUT —
// so a duplicate group rule never accumulates across starts.
func (p *pmox) Start(ctx context.Context, vm *VM) error {
	pVM, err := p.getOwnedVM(ctx, vm)
	if err != nil {
		return err
	}
	if p.cfg.Firewall.Enabled {
		if err := p.ensureFirewall(ctx, pVM); err != nil {
			return fmt.Errorf("ensure firewall before start: %w", err)
		}
	}
	if err := p.bindSeed(ctx, vm); err != nil {
		return err
	}
	return p.startInternal(ctx, pVM, vm.startedAt)
}

// ensureFirewall verifies that a VM carries the configured sandbox —
// security-group rule attached, per-VM firewall options enabled, and
// firewall=1 on every NIC — and applies whatever is missing. Same
// ordering contract as applyFirewall: the group rule is inserted
// before the firewall is enabled so an enabled-with-empty-rules window
// never exists.
func (p *pmox) ensureFirewall(ctx context.Context, pVM *proxmox.VirtualMachine) error {
	rules, err := pVM.FirewallRules(ctx)
	if err != nil {
		return fmt.Errorf("list firewall rules on vm %d (node %s): %w", pVM.VMID, pVM.Node, err)
	}
	hasGroup := false
	for _, r := range rules {
		if r.Type == "group" && r.Action == p.cfg.Firewall.SecurityGroup && r.Enable == 1 {
			hasGroup = true
			break
		}
	}
	if !hasGroup {
		rule := &proxmox.FirewallRule{
			Type:   "group",
			Action: p.cfg.Firewall.SecurityGroup,
			Enable: 1,
		}
		if err := pVM.NewFirewallRule(ctx, rule); err != nil {
			return fmt.Errorf("attach security group %q to vm %d (node %s): %w",
				p.cfg.Firewall.SecurityGroup, pVM.VMID, pVM.Node, err)
		}
	}
	// Firewall options are re-applied unconditionally rather than gated
	// on a read-back: go-proxmox's FirewallOptionGet does not populate a
	// result (it passes a nil pointer to the client, so the decode is
	// discarded), leaving no reliable way to tell an already-enabled
	// firewall from a fresh one. FirewallOptionSet is an idempotent PUT,
	// so re-writing enable + dhcp on every Start is harmless — and it
	// still runs AFTER the group rule above, preserving the ordering
	// contract that the firewall is never enabled over an empty rule set.
	opts := &proxmox.FirewallVirtualMachineOption{
		Enable: true,
		Dhcp:   proxmox.IntOrBool(p.cfg.Firewall.DHCPOrDefault()),
	}
	if err := pVM.FirewallOptionSet(ctx, opts); err != nil {
		return fmt.Errorf("enable firewall on vm %d (node %s): %w", pVM.VMID, pVM.Node, err)
	}
	// NIC attachment: rules and options do nothing for a NIC whose net
	// string lacks firewall=1 (it bypasses the firewall bridge). The
	// config was fetched by getVM just above, so it reflects current
	// state; overridden=0 because no profile override is in play here.
	nicsPatched := 0
	if patches := nicFirewallPatches(pVM.VirtualMachineConfig, 0); len(patches) > 0 {
		if _, err := pVM.Config(ctx, patches...); err != nil {
			return fmt.Errorf("force firewall=1 on NICs of vm %d (node %s): %w", pVM.VMID, pVM.Node, err)
		}
		nicsPatched = len(patches)
	}
	// A repair here means the VM reached Start without a full sandbox —
	// an adopted crash-recovery clone or a pre-feature VM — so log it at
	// Info; the already-sandboxed common case stays at Debug.
	if !hasGroup || nicsPatched > 0 {
		p.log.Info("firewall repaired before start",
			"vmid", pVM.VMID, "node", pVM.Node, "security_group", p.cfg.Firewall.SecurityGroup,
			"group_added", !hasGroup, "nics_patched", nicsPatched)
	} else {
		p.log.Debug("firewall already sandboxed before start", "vmid", pVM.VMID, "node", pVM.Node)
	}
	return nil
}

func (p *pmox) startInternal(ctx context.Context, pVM *proxmox.VirtualMachine, startedAt time.Time) error {
	if p.cfg.RunnerGeneration != "" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, startedAt.Add(DefaultStartupBudget))
		defer cancel()
	}
	task, err := pVM.Start(ctx)
	if err != nil {
		// If the VM is already running, Proxmox returns an error. Treat as
		// success since the desired post-condition is met.
		if p.cfg.RunnerGeneration == "" && isAlreadyRunning(err) {
			return nil
		}
		return fmt.Errorf("start vm: %w", err)
	}
	if err := awaitTask(ctx, task, 300); err != nil {
		return fmt.Errorf("await start: %w", err)
	}
	return nil
}

// Stop attempts a graceful Shutdown first; if that doesn't settle within
// 60s it falls back to a hard Stop.
func (p *pmox) Stop(ctx context.Context, vm *VM) error {
	pVM, err := p.getOwnedVM(ctx, vm)
	if err != nil {
		if isNotFound(err) {
			return nil
		}
		return err
	}
	return p.stopInternal(ctx, vm, pVM)
}

// stopInternal does the graceful-then-hard stop with an already-resolved
// *proxmox.VirtualMachine. Lets callers (notably Destroy) reuse a handle
// they already fetched instead of paying the GET-node + GET-vm round
// trips a second time.
func (p *pmox) stopInternal(ctx context.Context, vm *VM, pVM *proxmox.VirtualMachine) error {
	// Best-effort graceful shutdown.
	task, err := pVM.Shutdown(ctx)
	if err == nil {
		werr := awaitTask(ctx, task, 60)
		if werr == nil {
			return nil
		}
		// On drain/SIGTERM the graceful WaitFor returns context.Canceled.
		// Don't mask that as a "graceful shutdown timed out → hard stop"
		// fallback: the hard Stop below would run against the same
		// already-cancelled ctx and surface a misleading error. Surface
		// the cancellation to the caller instead.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		p.log.Warn("graceful shutdown timed out; falling back to hard stop", "vmid", pVM.VMID, "node", pVM.Node)
	}
	current, checkErr := p.getOwnedVM(ctx, vm)
	if checkErr != nil {
		return checkErr
	}
	task, err = current.Stop(ctx)
	if err != nil {
		return fmt.Errorf("hard stop: %w", classifyProxmoxError(err))
	}
	if err := awaitTask(ctx, task, 60); err != nil {
		return fmt.Errorf("await hard stop: %w", classifyProxmoxError(err))
	}
	return nil
}

// Destroy stops (if needed) and deletes a VM. Idempotent: a missing VM is
// treated as success.
func (p *pmox) Destroy(ctx context.Context, vm *VM) error {
	pVM, err := p.getOwnedVM(ctx, vm)
	if err != nil {
		if isNotFound(err) {
			return nil
		}
		return err
	}
	if err := p.stopInternal(ctx, vm, pVM); err != nil {
		p.log.Warn("stop before destroy failed; proceeding to delete anyway", "vmid", vm.VMID, "err", err)
	}
	// Stop can block long enough for the VMID to change hands.
	pVM, err = p.getOwnedVM(ctx, vm)
	if err != nil {
		if isNotFound(err) {
			return nil
		}
		return err
	}
	// nil options = all delete defaults (go-proxmox v0.8.1 added the
	// second arg; nil preserves the prior no-purge behavior).
	task, err := pVM.Delete(ctx, nil)
	if err != nil {
		if isNotFound(err) {
			return nil
		}
		return fmt.Errorf("delete vm: %w", classifyProxmoxError(err))
	}
	if task == nil {
		return errors.New("await delete: missing task ID")
	}
	if err := awaitTask(ctx, task, 120); err != nil {
		// A missing task record says nothing about the guest. Retain the
		// worker slot until retry checks the VM itself or deletion succeeds.
		return fmt.Errorf("await delete: %w", err)
	}
	// The client can return nil for an empty task response. Only an
	// explicit successful result confirms that qmdestroy completed.
	if !task.IsSuccessful {
		return fmt.Errorf("await delete: no successful result for task %s", task.UPID)
	}
	// PVE has finished the qmdestroy task. Record the timestamp so the
	// pool's allocateVMID skips this VMID until the configured cooldown
	// elapses — without this, a fresh clone targeting the same VMID
	// would race PVE-side lock-file cleanup and produce
	// "VM N is running - destroy failed" errors.
	p.recentlyDestroyed.Set(vm.VMID, time.Now(), ttlcache.DefaultTTL)
	return nil
}

// SnapshotCreate takes a named snapshot of the VM and awaits the task.
// The 300s task budget mirrors Start's: snapshotting a stopped VM is
// normally seconds, but slow storage under load deserves headroom.
func (p *pmox) SnapshotCreate(ctx context.Context, vm *VM, name string) error {
	pVM, err := p.getOwnedVM(ctx, vm)
	if err != nil {
		return classifyProxmoxError(err)
	}
	task, err := pVM.NewSnapshot(ctx, name)
	if err != nil {
		return fmt.Errorf("create snapshot %q on vm %d (node %s): %w", name, vm.VMID, vm.Node, classifyProxmoxError(err))
	}
	if err := awaitTask(ctx, task, 300); err != nil {
		return fmt.Errorf("await snapshot %q on vm %d (node %s): %w", name, vm.VMID, vm.Node, classifyProxmoxError(err))
	}
	return nil
}

// SnapshotRollback rolls the VM back to the named snapshot and awaits
// the task. 600s budget matches Clone's — a rollback rewrites the same
// order of disk state a clone does on copy-on-write storage. A missing
// snapshot surfaces as an error (wrapped ErrVMNotFound via the "does
// not exist" classifier) so the caller's destroy fallback fires.
func (p *pmox) SnapshotRollback(ctx context.Context, vm *VM, name string) error {
	pVM, err := p.getOwnedVM(ctx, vm)
	if err != nil {
		return classifyProxmoxError(err)
	}
	task, err := pVM.Snapshot(name).Rollback(ctx)
	if err != nil {
		return fmt.Errorf("rollback to snapshot %q on vm %d (node %s): %w", name, vm.VMID, vm.Node, classifyProxmoxError(err))
	}
	if err := awaitTask(ctx, task, 600); err != nil {
		return fmt.Errorf("await rollback to snapshot %q on vm %d (node %s): %w", name, vm.VMID, vm.Node, classifyProxmoxError(err))
	}
	return nil
}

// PowerState returns the Proxmox status string ("running"/"stopped"/...)
// for the VM. A missing VM returns ("", nil) — callers treat that as
// "unknown" and skip the row rather than confuse it with "stopped".
func (p *pmox) PowerState(ctx context.Context, vm *VM) (string, error) {
	if vm == nil {
		return "", fmt.Errorf("power state: nil vm")
	}
	pVM, err := p.getVM(ctx, vm)
	if err != nil {
		if isNotFound(err) {
			return "", nil
		}
		return "", err
	}
	return pVM.Status, nil
}

// WaitReady blocks until the qemu-guest-agent inside the VM is responsive
// or the timeout elapses. Errors are routed through classifyProxmoxError
// so callers can errors.Is against ErrVMNotFound / ErrGuestAgentNotReady
// regardless of which library internal raised the underlying failure.
func (p *pmox) WaitReady(ctx context.Context, vm *VM, timeout time.Duration) error {
	if p.cfg.RunnerGeneration != "" {
		return p.awaitAdmission(ctx, vm, timeout)
	}
	pVM, err := p.getVM(ctx, vm)
	if err != nil {
		return classifyProxmoxError(err)
	}
	seconds := int(timeout.Seconds())
	if seconds < 1 {
		seconds = 60
	}
	if err := pVM.WaitForAgent(ctx, seconds); err != nil {
		return fmt.Errorf("await guest agent: %w", classifyProxmoxError(err))
	}
	return nil
}

// GuestInventory includes foreign guests and templates independently of
// ownership. Never allocate their IDs or reap their GitHub registrations.
type GuestInventory struct {
	Occupied map[int]bool
	CanReap  func(string) bool
}

func (p *pmox) GuestInventory(ctx context.Context) (GuestInventory, error) {
	var resources proxmox.ClusterResources
	if err := p.cli.Get(ctx, "/cluster/resources", &resources); err != nil {
		return GuestInventory{}, err
	}
	// A null response is not evidence that every worker ID is available.
	if resources == nil {
		return GuestInventory{}, errors.New("missing cluster resource inventory")
	}
	occupied := make(map[int]bool)
	names := make(map[string]bool)
	for _, r := range resources {
		if r == nil {
			return GuestInventory{}, errors.New("null cluster resource in inventory")
		}
		if r.Type == "qemu" || r.Type == "lxc" {
			occupied[int(r.VMID)] = true //nolint:gosec // bounded Proxmox VMID
			names[r.Name] = true
		}
	}
	return GuestInventory{Occupied: occupied, CanReap: func(name string) bool {
		id, err := strconv.Atoi(strings.TrimPrefix(name, p.vmNamePrefix))
		return err == nil && p.workerNameMatches(id, name) && !occupied[id] && !names[name]
	}}, nil
}

// ListOwnedVMs returns only fully identified workers. An interrupted clone
// without ownership tags requires operator reconciliation.
func (p *pmox) ListOwnedVMs(ctx context.Context) ([]*VM, error) {
	statuses, err := p.cli.Nodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	strict := p.cfg.RunnerGeneration != ""
	if strict && len(statuses) == 0 {
		return nil, errors.New("empty node inventory")
	}
	var out []*VM
	for _, ns := range statuses {
		if ns == nil || ns.Node == "" {
			return nil, errors.New("incomplete node inventory")
		}
		// Per-node timeout so one hung Proxmox node cannot pin the
		// reconciler's orphan-sweep tick for the full HTTP client
		// timeout. On timeout we log + skip the node; partial results
		// are still returned to the caller.
		nodeCtx, cancel := context.WithTimeout(ctx, listOwnedVMsTimeoutPerNode)
		node, err := p.cli.Node(nodeCtx, ns.Node)
		if err != nil {
			cancel()
			if strict {
				return nil, fmt.Errorf("cannot inspect node %s: %w", ns.Node, err)
			}
			p.log.Warn("list-owned: get node failed; skipping", "node", ns.Node, "err", err)
			continue
		}
		vms, err := node.VirtualMachines(nodeCtx)
		cancel()
		if err != nil {
			if strict {
				return nil, fmt.Errorf("cannot enumerate guests on %s: %w", ns.Node, err)
			}
			p.log.Warn("list-owned: list vms failed; skipping", "node", ns.Node, "err", err)
			continue
		}
		if strict && vms == nil {
			return nil, errors.New("missing guest inventory")
		}
		for _, v := range vms {
			if v == nil {
				return nil, errors.New("incomplete guest inventory")
			}
			if vm, keep := p.classifyVM(v, ns.Node); keep {
				out = append(out, vm)
			}
		}
	}
	return out, nil
}

func (p *pmox) workerNameMatches(id int, name string) bool {
	r := p.cfg.VMIDRange
	return r.Min > 0 && id >= r.Min && id <= r.Max && id != p.cfg.TemplateVMID &&
		p.vmNamePrefix != "" && name == p.vmNamePrefix+strconv.Itoa(id)
}

func (p *pmox) classifyVM(v *proxmox.VirtualMachine, node string) (*VM, bool) {
	vmid := int(v.VMID) // #nosec G115 -- bounded Proxmox VMID
	if bool(v.Template) || !p.workerNameMatches(vmid, v.Name) {
		return nil, false
	}
	if !tags.IsSoleOwner(v.Tags, p.scaleSetName) {
		if !p.inFlightClones.Has(vmid) {
			p.log.Warn("list-owned: possible untagged orphan detected or conflicting ownership; skipping", "vmid", vmid, "node", node)
		}
		return nil, false
	}
	return &VM{VMID: vmid, Node: node, Name: v.Name, Profile: tags.ProfileOf(v.Tags)}, true
}

// An inventory scan or a failed clone is not proof of current ownership.
func (p *pmox) getOwnedVM(ctx context.Context, vm *VM) (*proxmox.VirtualMachine, error) {
	current, err := p.getVM(ctx, vm)
	if err != nil {
		return nil, err
	}
	cfg := current.VirtualMachineConfig
	if cfg == nil || bool(current.Template) || bool(cfg.Template) || !p.workerNameMatches(vm.VMID, cfg.Name) || !tags.IsSoleOwner(cfg.Tags, p.scaleSetName) {
		return nil, fmt.Errorf("refusing operation on VM %d without verified ownership", vm.VMID)
	}
	return current, nil
}

// getVM resolves *VM into the library's *proxmox.VirtualMachine.
func (p *pmox) getVM(ctx context.Context, vm *VM) (*proxmox.VirtualMachine, error) {
	node, err := p.cli.Node(ctx, vm.Node)
	if err != nil {
		return nil, fmt.Errorf("get node %s: %w", vm.Node, err)
	}
	pVM, err := node.VirtualMachine(ctx, vm.VMID)
	if err != nil {
		return nil, fmt.Errorf("get vm %d on %s: %w", vm.VMID, vm.Node, err)
	}
	return pVM, nil
}

// errorClassifier inspects err and returns a wrapped form with our
// typed sentinel when it recognises the underlying go-proxmox / HTTP
// pattern. The bool reports recognition; on false the dispatcher moves
// on to the next classifier. Splitting the detection layers (typed
// errors → HTTP status → body text) into independent classifiers
// makes each one testable in isolation and keeps the priority order
// explicit at the table site below.
type errorClassifier func(err error) (ok bool, wrapped error)

// classifyTypedError catches the library-supplied sentinels (the most
// stable detection layer).
func classifyTypedError(err error) (bool, error) {
	if errors.Is(err, proxmox.ErrNotFound) {
		return true, fmt.Errorf("%w: %w", ErrVMNotFound, err)
	}
	return false, nil
}

// classifyByHTTPStatus matches the HTTP status code embedded in the
// canonical "NNN Status Text" error format the library uses for
// unhandled 5xx responses (proxmox.go handleResponse).
func classifyByHTTPStatus(err error) (bool, error) {
	if httpStatusFromError(err) == http.StatusNotFound {
		return true, fmt.Errorf("%w: %w", ErrVMNotFound, err)
	}
	return false, nil
}

// classifyByMessage falls back to substring matches on the error body.
// Least preferred — kept because Proxmox returns 500s with the real
// failure encoded in the body and go-proxmox passes the body through.
func classifyByMessage(err error) (bool, error) {
	s := err.Error()
	switch {
	case strings.Contains(s, "does not exist"):
		return true, fmt.Errorf("%w: %w", ErrVMNotFound, err)
	case strings.Contains(s, "already running"):
		return true, fmt.Errorf("%w: %w", ErrVMAlreadyRunning, err)
	}
	return false, nil
}

// proxmoxErrorClassifiers is the ordered list of detection strategies.
// classifyProxmoxError walks the list and returns the first hit; the
// order encodes the priority documented on each classifier. Add a new
// detection layer by inserting a new entry — no rewrite of the
// dispatcher required.
var proxmoxErrorClassifiers = []errorClassifier{
	classifyTypedError,
	classifyByHTTPStatus,
	classifyByMessage,
}

// awaitTask waits for a Proxmox task to leave the running state and then
// inspects its terminal result. go-proxmox v0.7.0's Task.Wait/WaitFor
// returns nil the moment the task stops running — it never looks at
// IsFailed/ExitStatus — so a task that *completed with a failure*
// (storage-full clone, locked-VM destroy, failed start) would otherwise
// be reported as success. Ping (called inside Wait) populates IsFailed
// and ExitStatus, so we can check them once WaitFor returns. Use this in
// place of a bare task.WaitFor for every state-changing task.
func awaitTask(ctx context.Context, t *proxmox.Task, seconds int) error {
	if err := t.WaitFor(ctx, seconds); err != nil {
		return err
	}
	if t.IsFailed || (t.ExitStatus != "" && t.ExitStatus != "OK") {
		status := t.ExitStatus
		if status == "" {
			status = "unknown failure"
		}
		return fmt.Errorf("proxmox task %s failed: %s", t.UPID, status)
	}
	return nil
}

// classifyProxmoxError wraps err with our typed sentinels when the
// underlying go-proxmox / HTTP error matches a known operational
// condition. Returns the original error unchanged when no classifier
// recognises it — callers still see the original.
func classifyProxmoxError(err error) error {
	if err == nil {
		return nil
	}
	for _, c := range proxmoxErrorClassifiers {
		if ok, wrapped := c(err); ok {
			return wrapped
		}
	}
	return err
}

// httpStatusFromError extracts an HTTP status code from a go-proxmox
// error formatted as "%d Status Text" (e.g. "500 Internal Server
// Error", "404 Not Found"). Returns 0 if no recognisable status prefix
// is present.
func httpStatusFromError(err error) int {
	if err == nil {
		return 0
	}
	s := err.Error()
	// Pull the leading number out of the canonical "NNN Status..." format.
	// We avoid a full regex to keep this hot path cheap.
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	// HTTP status codes are exactly 3 digits and (when followed by more
	// text) must be followed by a space.
	if end != 3 || (end < len(s) && s[end] != ' ') {
		return 0
	}
	n, perr := strconv.Atoi(s[:end])
	if perr != nil {
		return 0
	}
	if n < 100 || n > 599 {
		return 0
	}
	return n
}

// isNotFound is kept as a thin adapter so internal call sites (Stop,
// Destroy, getVM) read naturally. Use the typed ErrVMNotFound externally.
func isNotFound(err error) bool {
	return errors.Is(classifyProxmoxError(err), ErrVMNotFound)
}

// isAlreadyRunning is the equivalent thin adapter for the "start an
// already-running VM" case.
func isAlreadyRunning(err error) bool {
	return errors.Is(classifyProxmoxError(err), ErrVMAlreadyRunning)
}

// encodeNIC renders a CloneNIC into Proxmox's net<idx> string
// syntax (e.g. "virtio,bridge=vmbr0,tag=42,mtu=9000"). Empty
// optional fields are omitted so Proxmox's defaults apply.
//
// firewallOn appends firewall=1 so the NIC is attached to the VM
// firewall bridge port. Required whenever proxmox.firewall is
// enabled: setting net<N> replaces the template's whole NIC string,
// so omitting the flag here would drop the template's firewall=1 and
// leave the security-group rules applied by applyFirewall inert.
//
// Tag semantics:
//   - VLANUntagged == true     → no tag= attribute (untagged)
//   - VLANTag > 0              → tag=<N>
//   - VLANTag == 0 && !Untagged → no tag= attribute (use bridge default)
func encodeNIC(nic CloneNIC, firewallOn bool) string {
	model := nic.Model
	if model == "" {
		model = "virtio"
	}
	parts := []string{model, "bridge=" + nic.Bridge}
	if !nic.VLANUntagged && nic.VLANTag > 0 {
		parts = append(parts, fmt.Sprintf("tag=%d", nic.VLANTag))
	}
	if nic.MTU > 0 {
		parts = append(parts, fmt.Sprintf("mtu=%d", nic.MTU))
	}
	if firewallOn {
		parts = append(parts, "firewall=1")
	}
	return strings.Join(parts, ",")
}

// nicFirewallPatches returns Config options that force firewall=1 onto
// every net<N> string in cfg that a profile override did not rebuild
// (overridden indexes 0..overridden-1 come from encodeNIC, which
// already appends the flag). Each NIC string is preserved verbatim —
// model, MAC, bridge, tag, mtu — only the firewall attribute is added
// or corrected, so a cloned NIC keeps its generated MAC address.
//
// Why this exists: PVE only routes a NIC through the VM firewall
// bridge (fwbr<N>) when the NIC's net string carries firewall=1.
// Enabling the VM firewall and attaching rules does nothing for a NIC
// without the flag — traffic flows unfiltered with zero errors
// anywhere. Clone uses this for template-inherited NICs;
// ensureFirewall uses it (overridden=0) to re-verify before Start.
func nicFirewallPatches(cfg *proxmox.VirtualMachineConfig, overridden int) []proxmox.VirtualMachineOption {
	if cfg == nil || len(cfg.Nets) == 0 {
		return nil
	}
	keys := make([]string, 0, len(cfg.Nets))
	for k := range cfg.Nets {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic option order for tests and logs
	var out []proxmox.VirtualMachineOption
	for _, k := range keys {
		var idx int
		if _, err := fmt.Sscanf(k, "net%d", &idx); err == nil && idx < overridden {
			continue // rebuilt by encodeNIC; flag already present
		}
		val := cfg.Nets[k]
		if val == "" {
			continue
		}
		if patched, changed := forceNICFirewallFlag(val); changed {
			out = append(out, proxmox.VirtualMachineOption{Name: k, Value: patched})
		}
	}
	return out
}

// forceNICFirewallFlag rewrites one Proxmox net<N> value so it carries
// firewall=1: an existing firewall=... attribute is corrected in
// place, otherwise the flag is appended. The second return reports
// whether the string changed (false means the flag was already set).
func forceNICFirewallFlag(nic string) (string, bool) {
	parts := strings.Split(nic, ",")
	for i, part := range parts {
		key, val, ok := strings.Cut(part, "=")
		if ok && strings.TrimSpace(key) == "firewall" {
			if strings.TrimSpace(val) == "1" {
				return nic, false
			}
			parts[i] = "firewall=1"
			return strings.Join(parts, ","), true
		}
	}
	return nic + ",firewall=1", true
}
