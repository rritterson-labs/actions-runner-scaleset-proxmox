package isolated

import (
	"context"
	"errors"
	"regexp"
	"time"
)

// Port is normalized from Proxmox configuration readback.
type Port struct {
	Network                                                                 VNetState
	Node, Pool, VNet, Group, Policy, MAC, Device, Model, Input, Output, Set string
	NICs, Tag                                                               int
	Firewall, NICFirewall, MACFilter, IPFilter, NDP                         bool
	DHCP, RA, Trunk, HA, OnBoot, Connected                                  bool
	Sources                                                                 [3]string
}

// Port describes the expected disconnected guest configuration.
func (b Binding) Port(p Profile) Port {
	return Port{Network: p.network(), Node: p.Node, Pool: p.Pool, VNet: p.VNet, Group: p.Group, Policy: p.Policy,
		MAC: b.MAC, Device: "net0", Model: "virtio", Input: "DROP", Output: "DROP", Set: "ipfilter-net0",
		NICs: 1, Firewall: true, NICFirewall: true, MACFilter: true, IPFilter: true, NDP: *p.NDP, Sources: b.Sources()}
}

// The adapter accepts only controller-created bindings. No arbitrary URLs,
// methods, file paths, shell commands or free-form Proxmox options.
type workerClient interface {
	inventory(context.Context) (Inventory, error)
	prefix(context.Context) (Prefix, error)
	vacant(context.Context, Binding) (bool, error)
	template(context.Context, Placement) (TemplateState, error)
	cloneStopped(context.Context, Record, fixedPlan) (string, error)
	configureDisconnected(context.Context, Record, Profile) (string, error)
	applyFirewall(context.Context, Record, Profile) (string, error)
	inspect(context.Context, Binding) (Guest, error)
	startDisconnected(context.Context, Binding) (string, error)
	connect(context.Context, Binding) (string, error)
	readiness(context.Context, Binding) (Readiness, error)
	stopOwned(context.Context, Binding) (string, error)
	removeOwned(context.Context, Binding) (string, error)
	await(context.Context, Binding, string) error
	quiescent(context.Context, Binding) (bool, error)
	absent(context.Context, Record) (bool, error)
}

// A test seam only. No constructor enables registration. Minted bytes stay
// in memory and can only be delivered to this generation's protected inbox.
type jobClient interface {
	eligibility(context.Context, Platform) (Eligibility, error)
	mint(context.Context, Binding, WorkflowClass) (int64, time.Time, []byte, error)
	deliverOnce(context.Context, Binding, []byte) error
	assignments(context.Context, int64) ([]Assignment, error)
	revoke(context.Context, Binding, int64) error
}

var revision = regexp.MustCompile("^[a-f0-9]{40}$")

// TemplateState comes from the node, config and approved image manifest.
type TemplateState struct {
	Network                                      VNetState
	ID                                           int
	Node, Image, Model, Bridge                   string
	NICs, Tag                                    int
	Template, Stopped, Disconnected, NICFirewall bool
	HA, OnBoot, Trunk, InheritedSeed             bool
	ShapeMatches, NoCloud, Agent                 bool
}

func (n Placement) accepts(t TemplateState) bool {
	p := n.Profile
	return n.Qualified && t.ID == n.Template && t.Template && t.Stopped && t.Node == p.Node &&
		t.Image == p.Image && t.ShapeMatches && t.NoCloud && t.Agent && !t.InheritedSeed &&
		t.NICs == 1 && t.Model == "virtio" && t.Bridge == p.VNet && t.Tag == 0 && t.Network.matches(p) &&
		t.NICFirewall && t.Disconnected && !t.HA && !t.OnBoot && !t.Trunk
}

// Guest contains ownership evidence from trusted provisioning inventory.
type Guest struct {
	ID, Template                                       int
	Node, Pool, Generation, Image, SeedRef             string
	PrivateVolumes, Stopped, EmptyFirewall, SeedsMatch bool
	Port                                               Port
}

func (w *worker) owns(g Guest) bool {
	b := w.r.Binding
	return g.ID == b.ID && g.Node == b.Node && g.Pool == w.placement.Profile.Pool &&
		g.Generation != "" && g.Generation == b.Generation && g.Template == w.r.Template && g.Image == b.Image && g.PrivateVolumes
}

func (c *Controller) check(ctx context.Context, w *worker, stopped, connected bool) error {
	if w.ctx.Err() != nil {
		return ErrBlocked
	}
	b := w.r.Binding
	p := w.placement.Profile
	if !w.placement.Qualified || p.hash() != b.ProfileHash {
		return ErrBlocked
	}
	g, err := c.client.inspect(ctx, b)
	want := b.Port(p)
	want.Connected = connected
	if err != nil || !w.owns(g) || g.Stopped != stopped || g.Port != want || !g.SeedsMatch || g.SeedRef != w.r.SeedRef {
		return errors.New("worker configuration mismatch")
	}
	return c.valid(ctx, w)
}

func (c *Controller) valid(ctx context.Context, w *worker) error {
	p, ok := c.observation(w)
	if !ok {
		return errRoutes
	}
	if ctx.Err() != nil || w.ctx.Err() != nil || !c.now().Before(w.r.Expires) {
		return ErrBlocked
	}
	if w.r.Live {
		if !c.eligible(ctx, w.r.Class) {
			return errors.New("workflow class not authorized")
		}
		if w.r.Stage == "running" {
			actual, err := c.jobs.assignments(ctx, w.r.Registration)
			if err != nil || len(actual) != 1 || actual[0] != w.r.Assignment {
				return errors.New("assignment audit changed")
			}
		}
	}
	now := c.now()
	if ctx.Err() != nil || w.ctx.Err() != nil || !now.Before(w.r.Expires) || !c.allowed(w, p) {
		return ErrBlocked
	}
	w.r.Prefix = p
	return nil
}

func (c *Controller) task(ctx context.Context, w *worker, call func() (string, error)) error {
	task, err := call()
	if task != "" {
		w.r.Tasks = append(w.r.Tasks, task)
	}
	if err != nil {
		return errors.New("operation outcome uncertain")
	}
	if task != "" {
		return c.client.await(ctx, w.r.Binding, task)
	}
	return nil
}

func (c *Controller) runPermit(w *worker) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	running := 0
	for _, other := range c.slots {
		if other.running {
			running++
		}
	}
	if !c.enabled || running >= c.limits.Running {
		return false
	}
	w.running = true
	return true
}

// The gate covers submission only. Awaiting a remote task never blocks a
// drain from canceling a pending boot.
func (c *Controller) submit(ctx context.Context, w *worker, fn func() (string, error)) (string, error) {
	c.gate.RLock()
	defer c.gate.RUnlock()
	if w.ctx.Err() != nil || ctx.Err() != nil {
		return "", ErrBlocked
	}
	return fn()
}

func (c *Controller) admit(ctx context.Context, b Binding) error {
	w := c.lookup(b)
	if w == nil {
		return ErrBlocked
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.r.Stage != "reserved" {
		return ErrBlocked
	}
	run, cancel := context.WithTimeout(ctx, w.r.Expires.Sub(c.now()))
	defer cancel()
	stop := w.onCancel(cancel)
	defer stop()
	if err := c.provision(run, w); err != nil {
		return errors.Join(err, c.cleanupLocked(ctx, w))
	}
	return nil
}

func (c *Controller) provision(ctx context.Context, w *worker) error {
	r := &w.r
	b, p := r.Binding, w.placement.Profile
	if err := c.valid(ctx, w); err != nil {
		return err
	}
	if !c.runPermit(w) {
		return ErrCapacity
	}
	template, err := c.client.template(ctx, w.placement)
	if err != nil || !w.placement.accepts(template) {
		return errors.New("unapproved template")
	}
	free, err := c.client.vacant(ctx, b)
	if err != nil || !free {
		return ErrBlocked
	}
	plan, err := planWorker(*r, w.placement)
	if err != nil {
		return err
	}
	r.Stage = "cloning"
	if err = c.task(ctx, w, func() (string, error) {
		return c.submit(ctx, w, func() (string, error) { return c.client.cloneStopped(ctx, *r, plan) })
	}); err != nil {
		return err
	}
	g, err := c.client.inspect(ctx, b)
	if err != nil || !w.owns(g) || !g.Stopped || !g.Port.disconnected(p) || !g.EmptyFirewall {
		return ErrBlocked
	}
	r.Stage = "preparing"
	if err = c.task(ctx, w, func() (string, error) { return c.client.configureDisconnected(ctx, *r, p) }); err != nil {
		return err
	}
	g, err = c.client.inspect(ctx, b)
	if err != nil || !w.owns(g) || !g.Port.disconnected(p) || !g.Stopped || g.Port.MAC != b.MAC || !g.EmptyFirewall {
		return ErrBlocked
	}
	_, err = r.FirewallPlan(p, g.Stopped, !g.Port.Connected, g.EmptyFirewall, g.Port.Policy)
	if err != nil {
		return err
	}
	if err = c.task(ctx, w, func() (string, error) { return c.client.applyFirewall(ctx, *r, p) }); err != nil {
		return err
	}
	if err = c.check(ctx, w, true, false); err != nil {
		return err
	}
	r.Stage = "booting"
	r.Deadline = c.now().Add(90 * time.Second)
	boot, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err = c.task(boot, w, func() (string, error) {
		return c.submit(boot, w, func() (string, error) { return c.client.startDisconnected(boot, b) })
	}); err != nil {
		return err
	}
	if err = c.check(boot, w, false, false); err != nil {
		return err
	}
	if err = c.fresh(boot, w); err != nil {
		return err
	}
	if err = c.task(boot, w, func() (string, error) {
		return c.submit(boot, w, func() (string, error) { return c.client.connect(boot, b) })
	}); err != nil {
		return err
	}
	if err = c.check(boot, w, false, true); err != nil {
		return err
	}
	q, err := c.client.readiness(boot, b)
	if err != nil || !c.now().Before(r.Deadline) || boot.Err() != nil {
		return errors.New("readiness failed or expired")
	}
	r.Boot = q.Boot
	if err = q.Check(b, r.Boot); err != nil {
		return err
	}
	if err = c.check(ctx, w, false, true); err != nil {
		return err
	}
	if r.Live {
		if err = c.register(ctx, w); err != nil {
			return err
		}
	}
	r.Stage = "running"
	return nil
}

func (c *Controller) register(ctx context.Context, w *worker) error {
	c.gate.RLock()
	defer c.gate.RUnlock()
	if w.ctx.Err() != nil || ctx.Err() != nil {
		return ErrBlocked
	}
	r := &w.r
	b := r.Binding
	if err := c.fresh(ctx, w); err != nil {
		return err
	}
	r.Stage = "minting"
	id, expiry, data, err := c.jobs.mint(ctx, b, r.Class)
	defer clear(data)
	r.Registration = id
	if err != nil || id <= 0 || len(data) == 0 || !c.now().Before(expiry) {
		return ErrBlocked
	}
	q, err := c.client.readiness(ctx, b)
	if err != nil || q.Check(b, r.Boot) != nil || c.check(ctx, w, false, true) != nil || c.fresh(ctx, w) != nil || !c.now().Before(expiry) {
		return ErrBlocked
	}
	r.Stage = "delivering"
	if err = c.jobs.deliverOnce(ctx, b, data); err != nil {
		return errors.New("delivery uncertain")
	}
	actual, err := c.jobs.assignments(ctx, id)
	if err != nil || len(actual) != 1 || !actual[0].matches(r.Class, id, b.Runner) {
		return ErrBlocked
	}
	r.Assignment = actual[0]
	if c.valid(ctx, w) != nil {
		return ErrBlocked
	}
	return nil
}

// Retire cancels one generation and reconciles its owned resources.
func (c *Controller) Retire(ctx context.Context, b Binding) error {
	w := c.lookup(b)
	if w == nil {
		return ErrBlocked
	}
	w.cancel(nil)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.r.Stage == "released" {
		return nil
	}
	if w.r.Stage == "quarantined" {
		return ErrBlocked
	}
	return c.cleanupLocked(ctx, w)
}

func (c *Controller) cleanupLocked(parent context.Context, w *worker) error {
	w.cancel(nil)
	r := &w.r
	b := r.Binding
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 2*time.Minute)
	defer cancel()
	ok := r.Stage == "reserved"
	if !ok {
		r.Stage = "terminating"
		ok = c.remove(ctx, w)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !ok {
		r.Stage = "quarantined"
		w.quarantined = true
		return errors.New("manual reconciliation required")
	}
	r.Stage = "released"
	delete(c.slots, b.ID)
	return nil
}

func (c *Controller) remove(ctx context.Context, w *worker) bool {
	r := &w.r
	b := r.Binding
	g, err := c.client.inspect(ctx, b)
	if err != nil || !w.owns(g) {
		return false
	}
	if !g.Stopped {
		if c.task(ctx, w, func() (string, error) { return c.client.stopOwned(ctx, b) }) != nil {
			return false
		}
	}
	// Revoke in parallel. Local stop and deletion never wait on GitHub.
	revoked := make(chan bool, 1)
	if r.Live {
		go func(id int64) { revoked <- c.jobs.revoke(ctx, b, id) == nil }(r.Registration)
	} else {
		revoked <- true
	}
	// Do not queue containment behind another worker's deletion.
	select {
	case c.cleanup <- struct{}{}:
		defer func() { <-c.cleanup }()
	case <-ctx.Done():
		return false
	}
	for _, task := range r.Tasks {
		if c.client.await(ctx, b, task) != nil {
			return false
		}
	}
	// A lost submission response may have left a task with no known UPID.
	quiet, err := c.client.quiescent(ctx, b)
	if err != nil || !quiet {
		return false
	}
	g, err = c.client.inspect(ctx, b)
	if err != nil || !w.owns(g) || !g.Stopped {
		return false
	}
	if c.task(ctx, w, func() (string, error) { return c.client.removeOwned(ctx, b) }) != nil {
		return false
	}
	absent, err := c.client.absent(ctx, *r)
	if err != nil || !absent {
		return false
	}
	select {
	case ok := <-revoked:
		return ok
	case <-ctx.Done():
		return false
	}
}

// Run owns the generation until completion, cancellation or deadline.
func (c *Controller) Run(ctx context.Context, b Binding, done <-chan struct{}, interval time.Duration) error {
	if done == nil || interval <= 0 || interval > routeInterval {
		return ErrBlocked
	}
	defer c.monitor(ctx)()
	if err := c.admit(ctx, b); err != nil {
		return err
	}
	w := c.lookup(b)
	if w == nil {
		return ErrBlocked
	}
	timer := time.NewTimer(w.r.Expires.Sub(c.now()))
	defer timer.Stop()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-timer.C:
			return errors.Join(context.DeadlineExceeded, c.Retire(ctx, b))
		case <-ctx.Done():
			return errors.Join(ctx.Err(), c.Retire(ctx, b))
		case <-w.ctx.Done():
			if w.routeInvalidated() {
				return errors.Join(errRoutes, c.Retire(ctx, b))
			}
			return ErrBlocked
		case <-done:
			return c.Retire(ctx, b)
		case <-ticker.C:
			check, cancel := context.WithTimeout(ctx, interval)
			stop := w.onCancel(cancel)
			w.mu.Lock()
			err := c.check(check, w, false, true)
			stop()
			w.mu.Unlock()
			cancel()
			if err != nil {
				return errors.Join(err, c.Retire(ctx, b))
			}
		}
	}
}
