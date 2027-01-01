package isolated

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type fake struct {
	reads                                            int
	clock                                            func() time.Time
	mu                                               sync.Mutex
	now                                              time.Time
	route                                            Prefix
	inventoryState                                   Inventory
	guests                                           map[int]Guest
	occupied                                         map[int]bool
	fail                                             string
	change                                           func(*Guest)
	starts, links, stops, deletes, mints, deliveries int
	active, peak                                     int
	faultID                                          int
	authorized                                       WorkflowClass
	actual                                           Assignment
	audits                                           map[int64]Assignment
}

func newFake() *fake {
	now := time.Unix(1700000000, 0)
	return &fake{now: now, route: Prefix{Network: netip.MustParsePrefix("2600:abcd:42::/64"), Observed: now, Interface: "r0"}, inventoryState: Inventory{Complete: true, DrainKnown: true}, guests: map[int]Guest{}, occupied: map[int]bool{}}
}

func fixture(t *testing.T, n int, live bool) (*Controller, *fake, WorkflowClass) {
	t.Helper()
	p := profile()
	var j WorkflowClass
	if live {
		j = WorkflowClass{p.Platform, "sample/repo", "smoke.yaml", strings.Repeat("f", 40), strings.Repeat("c", 64), 1, 2}
	} else {
		p.Egress = Egress{Lookup: "lookup.example"}
	}
	f := newFake()
	f.authorized = j
	f.audits = make(map[int64]Assignment)
	f.actual = Assignment{Class: j, Run: 12, JobID: 23, Attempt: 1}
	c, err := New(Limits{n, n, min(2, n), time.Hour, DefaultOutageTimeout}, []Placement{{p, 900, n, true}}, f)
	must(t, err)
	c.now = func() time.Time { return f.now }
	if live {
		c.jobs = f
	}
	must(t, c.Release(t.Context()))
	return c, f, j
}

func (f *fake) inventory(context.Context) (Inventory, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.inventoryState
	for _, g := range f.guests {
		i.Workers = append(i.Workers, g.Generation)
	}
	return i, nil
}
func (f *fake) prefix(context.Context) (Prefix, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.fail == "route" {
		return Prefix{}, ErrBlocked
	}
	p := f.route
	if f.clock != nil {
		p.Observed = f.clock()
	} else if f.fail != "stale" {
		p.Observed = f.now
	}
	return p, nil
}
func (f *fake) vacant(_ context.Context, b Binding) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, used := f.guests[b.ID]
	return !used && !f.occupied[b.ID], nil
}
func (f *fake) cloneStopped(_ context.Context, r Record, plan fixedPlan) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := r.Binding
	if _, used := f.guests[b.ID]; used {
		return "", ErrBlocked
	}
	f.guests[b.ID] = Guest{ID: b.ID, Template: r.Template, Generation: b.Generation, Image: b.Image, Node: b.Node, Pool: "workers", Stopped: true, EmptyFirewall: true, PrivateVolumes: true, Port: Port{NICs: 1, Device: "net0", Model: "virtio", NICFirewall: true, VNet: "access", Network: profile().network()}}
	if f.fail == "clone" {
		return "", errors.New("lost clone response")
	}
	return "clone", nil
}
func (f *fake) configureDisconnected(_ context.Context, r Record, p Profile) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := r.Binding
	g := f.guests[b.ID]
	ref, _, err := r.Render(p)
	g.SeedRef, g.SeedsMatch = ref, true
	g.Port = b.Port(p)
	f.guests[b.ID] = g
	return "config", err
}
func (f *fake) applyFirewall(_ context.Context, r Record, p Profile) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := r.Binding
	g := f.guests[b.ID]
	fw, err := r.FirewallPlan(p, g.Stopped, !g.Port.Connected, g.EmptyFirewall, g.Port.Policy)
	if err != nil || len(fw) != 6 {
		return "", ErrBlocked
	}
	g.EmptyFirewall = false
	f.guests[b.ID] = g
	return "", nil
}
func (f *fake) inspect(_ context.Context, b Binding) (Guest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g, ok := f.guests[b.ID]
	if !ok {
		return Guest{}, ErrBlocked
	}
	if f.change != nil && !g.Stopped {
		f.change(&g)
	}
	return g, nil
}
func (f *fake) startDisconnected(_ context.Context, b Binding) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.guests[b.ID]
	if g.Port.Connected || g.EmptyFirewall || !g.SeedsMatch {
		return "", ErrBlocked
	}
	f.starts++
	g.Stopped = false
	f.guests[b.ID] = g
	if f.fail == "rollover" {
		f.route.Network = netip.MustParsePrefix("2600:abcd:43::/64")
	}
	return "start", nil
}
func (f *fake) connect(_ context.Context, b Binding) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.guests[b.ID]
	g.Port.Connected = true
	f.links++
	f.guests[b.ID] = g
	if f.fail == "connect" {
		return "", ErrBlocked
	}
	return "connect", nil
}
func (f *fake) readiness(_ context.Context, b Binding) (Readiness, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := Readiness{b.Generation, b.Image, b.Instance, "boot", b.Sources(), true, true, true, true, true, true}
	if f.fail == "link-local" {
		q.Sources[2] = "fe80::bad/128"
	}
	if f.fail == "address" {
		q.Sources[1] = "2001:db8::1/128"
	}
	if f.fail == "timeout" {
		f.now = f.now.Add(90 * time.Second)
	}
	if f.fail == "reboot" && f.mints > 0 {
		q.Boot = "other"
	}
	return q, nil
}
func (f *fake) stopOwned(_ context.Context, b Binding) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.guests[b.ID]
	if g.Generation != b.Generation {
		return "", ErrBlocked
	}
	f.stops++
	g.Stopped = true
	g.Port.Connected = false
	f.guests[b.ID] = g
	return "stop", nil
}
func (f *fake) removeOwned(_ context.Context, b Binding) (string, error) {
	f.mu.Lock()
	g := f.guests[b.ID]
	if g.Generation != b.Generation || !g.Stopped {
		f.mu.Unlock()
		return "", ErrBlocked
	}
	f.active++
	f.peak = max(f.peak, f.active)
	f.mu.Unlock()
	time.Sleep(time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active--
	f.deletes++
	delete(f.guests, b.ID)
	return "delete", nil
}
func (f *fake) await(_ context.Context, _ Binding, task string) error {
	if f.fail == "pending:"+task {
		return ErrBlocked
	}
	return nil
}
func (f *fake) absent(_ context.Context, r Record) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, exists := f.guests[r.Binding.ID]
	return !exists && r.Binding.ID != f.faultID, nil
}
func (f *fake) mint(_ context.Context, b Binding, j WorkflowClass) (int64, time.Time, []byte, error) {
	f.mints++
	if f.fail == "prefix-at-delivery" {
		f.route.Network = netip.MustParsePrefix("2600:abcd:43::/64")
	}
	if f.fail == "mint" {
		return 0, time.Time{}, nil, ErrBlocked
	}
	f.actual.Runner = b.Runner
	f.actual.Registration = int64(b.ID)
	f.audits[f.actual.Registration] = f.actual
	return f.actual.Registration, f.now.Add(time.Minute), []byte("inert"), nil
}
func (f *fake) deliverOnce(context.Context, Binding, []byte) error {
	f.deliveries++
	if f.fail == "delivery" {
		return ErrBlocked
	}
	return nil
}
func (f *fake) revoke(context.Context, Binding, int64) error {
	if f.fail == "github" || f.fail == "mint" {
		return ErrBlocked
	}
	return nil
}

func (f *fake) template(_ context.Context, n Placement) (TemplateState, error) {
	p := n.Profile
	return TemplateState{
		ID: n.Template, Node: p.Node, Image: p.Image, Model: "virtio", Bridge: p.VNet, Network: p.network(),
		NICs: 1, Template: true, Stopped: true, Disconnected: f.fail != "connected-template",
		NICFirewall: true, ShapeMatches: true, NoCloud: true, Agent: true,
	}, nil
}

func (f *fake) quiescent(context.Context, Binding) (bool, error) {
	return f.fail != "clone", nil
}

func (f *fake) eligibility(context.Context, Platform) (Eligibility, error) {
	j := f.authorized
	if f.fail == "slow" && f.mints > 0 {
		f.now = f.now.Add(time.Minute)
	}
	e := Eligibility{Complete: true, SelectedRepos: true, RestrictedWorkflows: true, Reviewed: true, Ephemeral: true,
		GroupID: j.GroupID, ScaleSetID: j.ScaleSetID, Platform: j.Platform, InputsDigest: j.InputsDigest,
		Repositories: []string{j.Repository}, Workflows: []string{j.Repository + "/.github/workflows/" + j.Workflow + "@" + j.SHA}}
	if f.fail == "scope" && f.deliveries > 0 {
		e.RestrictedWorkflows = false
	}
	if f.fail == "broadened" && f.mints > 0 {
		e.Workflows = append(e.Workflows, "extra")
	}
	return e, nil
}

func (f *fake) assignments(_ context.Context, id int64) ([]Assignment, error) {
	if f.fail == "assignment" {
		return nil, ErrBlocked
	}
	if f.fail == "ambiguous" {
		return []Assignment{f.actual, f.actual}, nil
	}
	return []Assignment{f.audits[id]}, nil
}
