package isolated

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrBlocked means a required admission or ownership check failed.
var ErrBlocked = errors.New("admission blocked")

// ErrCapacity means no eligible worker slot is available.
var ErrCapacity = errors.New("worker capacity exhausted")

// Limits bounds allocation, cleanup and worker lifetime.
type Limits struct {
	Running, Total, Cleanup int
	Lifetime, OutageTimeout time.Duration
}

// Placement binds an approved template and capacity to a node profile.
type Placement struct {
	Profile            Profile
	Template, Capacity int
	Qualified          bool
}

// Inventory covers the whole dedicated worker range across all eligible nodes.
// Unknown visibility, an unavailable source or a missing drain setting is unsafe.
type Inventory struct {
	Complete, DrainKnown, Drain                                       bool
	Workers, Tasks, Occupied, Disks, Seeds, Registrations, Unresolved []string
}

func (i Inventory) clean() error {
	if !i.Complete || !i.DrainKnown || i.Drain {
		return fmt.Errorf("%w: inventory incomplete or administratively drained", ErrBlocked)
	}
	if len(i.Workers)+len(i.Tasks)+len(i.Occupied)+len(i.Disks)+len(i.Seeds)+len(i.Registrations)+len(i.Unresolved) > 0 {
		return fmt.Errorf("%w: workers=%d tasks=%d occupied=%d disks=%d seeds=%d registrations=%d unresolved=%d", ErrBlocked, len(i.Workers), len(i.Tasks), len(i.Occupied), len(i.Disks), len(i.Seeds), len(i.Registrations), len(i.Unresolved))
	}
	return nil
}

// Record tracks a generation without retaining its JIT secret.
type Record struct {
	Binding                    Binding
	Template                   int
	Prefix                     Prefix
	Created, Deadline, Expires time.Time
	Stage, SeedRef, Boot       string
	Tasks                      []string
	Class                      WorkflowClass
	Assignment                 Assignment
	Live                       bool
	Registration               int64
}

type worker struct {
	mu          sync.Mutex
	r           Record
	placement   Placement
	cancel      context.CancelCauseFunc
	ctx         context.Context
	running     bool // protected by the allocation lock, counts through cleanup
	quarantined bool
}

// A worker can be invalidated independently of the caller's deadline.
func (w *worker) onCancel(cancel context.CancelFunc) func() bool {
	return context.AfterFunc(w.ctx, cancel)
}

func (w *worker) routeInvalidated() bool {
	return errors.Is(context.Cause(w.ctx), errRoutes)
}

// Controller has one active process. A new instance always starts drained.
type Controller struct {
	allocate   sync.Mutex
	mu         sync.Mutex
	gate       sync.RWMutex
	slots      map[int]*worker
	placements []Placement
	limits     Limits
	client     workerClient
	jobs       jobClient // nil in every deployment build
	now        func() time.Time
	cleanup    chan struct{}
	enabled    bool
	prefix     Prefix
	routes     routeMonitor
}

// New constructs a drained controller with no registration adapter.
func New(l Limits, nodes []Placement, client workerClient) (*Controller, error) {
	if client == nil || len(nodes) == 0 || l.Running < 1 || l.Total < l.Running || l.Cleanup < 1 || l.Cleanup > l.Total || l.Lifetime <= 0 || l.OutageTimeout < 0 {
		return nil, ErrBlocked
	}
	if l.OutageTimeout == 0 {
		l.OutageTimeout = DefaultOutageTimeout
	}
	if l.OutageTimeout <= routeInterval {
		return nil, ErrBlocked
	}
	seen := map[string]bool{}
	for _, n := range nodes {
		p := n.Profile
		if !validVNet(p.VNet) || !p.Platform.valid() || seen[p.Node] || n.Capacity < 1 || n.Template < 100 || n.Template > 999999999 || n.Template >= p.FirstID && n.Template <= p.LastID {
			return nil, ErrBlocked
		}
		seen[p.Node] = true
		if _, err := p.Address(p.FirstID); err != nil {
			return nil, err
		}
		first := nodes[0].Profile
		if !label.MatchString(p.Interface) || first.Interface != p.Interface || first.Subnet != p.Subnet || first.Offset != p.Offset || first.FirstID != p.FirstID || first.LastID != p.LastID {
			return nil, ErrBlocked
		}
	}
	return &Controller{limits: l, placements: append([]Placement(nil), nodes...), slots: map[int]*worker{}, client: client, now: time.Now, cleanup: make(chan struct{}, l.Cleanup)}, nil
}

// Startup is strictly observational. A fresh process is always drained.
// Discrepancies are reported to the administrator, never adopted or deleted.
func (c *Controller) Startup(ctx context.Context) (Inventory, error) {
	i, err := c.client.inventory(ctx)
	if err != nil {
		return i, ErrBlocked
	}
	return i, i.clean()
}

// Release is an explicit local operator action, never called by Startup.
// Only quarantined rows may be forgotten after verified manual remediation.
func (c *Controller) Release(ctx context.Context) error {
	c.allocate.Lock()
	defer c.allocate.Unlock()
	c.gate.Lock()
	defer c.gate.Unlock()
	c.routes.read.Lock()
	defer c.routes.read.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.enabled || c.routes.users != 0 {
		return ErrBlocked
	}
	for _, w := range c.slots {
		if !w.quarantined {
			return ErrBlocked
		}
	}
	if _, err := c.Startup(ctx); err != nil {
		return err
	}
	p, err := c.readRoute(ctx)
	if err != nil || !p.Valid(c.now(), routeMaxAge) || ctx.Err() != nil {
		return ErrBlocked
	}
	clear(c.slots)
	c.prefix = p
	c.routes.failed = false
	c.enabled = true
	return nil
}

// Desired caps aggregate demand while the route and controller are healthy.
func (c *Controller) Desired(demand int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.currentLocked(c.prefix) {
		return 0
	}
	return min(max(demand, 0), c.limits.Running)
}

// Reserve serializes placement and records a fresh allocation before cloning.
func (c *Controller) Reserve(ctx context.Context, job WorkflowClass) (Record, error) {
	// Never serialize a worker's containment behind network inventory.
	// Release takes allocate too, so a drain cannot be missed during I/O.
	c.allocate.Lock()
	defer c.allocate.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enabled || ctx.Err() != nil {
		return Record{}, ErrBlocked
	}
	if len(c.slots) >= c.limits.Total {
		return Record{}, ErrCapacity
	}
	live := job != (WorkflowClass{})
	if live && (c.jobs == nil || !job.valid()) {
		return Record{}, ErrBlocked
	}
	counts := map[string]int{}
	for _, w := range c.slots {
		counts[w.placement.Profile.Node]++
	}
	c.mu.Unlock()
	prefix, err := c.refresh(ctx)
	c.mu.Lock()
	if !c.enabled || err != nil || !c.currentLocked(prefix) {
		return Record{}, ErrBlocked
	}
	for _, n := range c.placements {
		p := n.Profile
		if live && job.Platform != p.Platform || !n.Qualified || counts[p.Node] >= n.Capacity || !p.Egress.valid(live) {
			continue
		}
		for id := p.FirstID; id <= p.LastID; id++ {
			if c.slots[id] != nil {
				continue
			}
			b, err := NewBinding(p, id, prefix, c.now(), routeMaxAge)
			if err != nil {
				return Record{}, err
			}
			c.mu.Unlock()
			free, err := c.client.vacant(ctx, b)
			c.mu.Lock()
			if !c.enabled || err != nil {
				return Record{}, ErrBlocked
			}
			if !free {
				continue
			}
			now := c.now()
			if ctx.Err() != nil || !c.currentLocked(prefix) {
				return Record{}, ErrBlocked
			}
			r := Record{Binding: b, Template: n.Template, Prefix: prefix, Created: now, Expires: now.Add(c.limits.Lifetime), Stage: "reserved", Class: job, Live: live}
			r.SeedRef, _, err = r.Render(p)
			if err != nil {
				return Record{}, err
			}
			run, cancel := context.WithCancelCause(context.Background())
			c.slots[id] = &worker{r: r, placement: n, ctx: run, cancel: cancel}
			return r, nil
		}
	}
	return Record{}, ErrCapacity
}

func (c *Controller) lookup(b Binding) *worker {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.slots[b.ID]
	if w == nil || w.r.Binding != b || w.quarantined {
		return nil
	}
	return w
}

// Drain serializes against starts and link changes. A missing process or
// replacement controller cannot inherit an in-memory release.
func (c *Controller) Drain(ctx context.Context) error {
	c.gate.Lock()
	c.mu.Lock()
	c.enabled = false
	var pending []Binding
	for _, w := range c.slots {
		w.cancel(nil)
		if !w.quarantined {
			pending = append(pending, w.r.Binding)
		}
	}
	c.mu.Unlock()
	c.gate.Unlock()
	var wg sync.WaitGroup
	errs := make(chan error, len(pending))
	for _, b := range pending {
		wg.Go(func() {
			if err := c.Retire(ctx, b); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	var result error
	for err := range errs {
		result = errors.Join(result, err)
	}
	return result
}
