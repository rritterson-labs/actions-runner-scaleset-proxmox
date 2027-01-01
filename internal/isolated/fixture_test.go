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
	authorized                                       Job
}

func newFake() *fake {
	now := time.Unix(1700000000, 0)
	return &fake{now: now, route: Prefix{Network: netip.MustParsePrefix("2001:db8::/64"), Observed: now, Revision: "r1"}, inventoryState: Inventory{Complete: true, DrainKnown: true}, guests: map[int]Guest{}, occupied: map[int]bool{}}
}

func fixture(t *testing.T, n int, live bool) (*Controller, *fake, Job) {
	t.Helper()
	p := profile()
	var j Job
	if live {
		j = Job{"sample/repo", "smoke.yaml", strings.Repeat("f", 40), strings.Repeat("c", 64), 1, 2, 1}
	} else {
		p.Egress = Egress{Lookup: "lookup.example"}
	}
	f := newFake()
	f.authorized = j
	c, err := New(Limits{n, n, min(2, n), time.Hour, time.Minute}, []Placement{{p, 900, n, true}}, f)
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
	if f.fail == "route" {
		return Prefix{}, ErrBlocked
	}
	return f.route, nil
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
	f.guests[b.ID] = Guest{ID: b.ID, Template: r.Template, Generation: b.Generation, Image: b.Image, Node: b.Node, Pool: "workers", Stopped: true, EmptyFirewall: true, PrivateVolumes: true, Port: Port{NICs: 1}}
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
		f.route.Revision = "r2"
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
func (f *fake) eligible(_ context.Context, j Job) bool {
	return j == f.authorized && !(f.fail == "queue" && f.mints > 0) && !(f.fail == "scope" && f.deliveries > 0)
}
func (f *fake) mint(context.Context, Binding) (int64, time.Time, []byte, error) {
	f.mints++
	if f.fail == "mint" {
		return 0, time.Time{}, nil, ErrBlocked
	}
	return 7, f.now.Add(time.Minute), []byte("inert"), nil
}
func (f *fake) deliverOnce(context.Context, Binding, []byte) error {
	f.deliveries++
	if f.fail == "delivery" {
		return ErrBlocked
	}
	return nil
}
func (f *fake) assigned(context.Context, Job, int64) bool { return f.fail != "assignment" }
func (f *fake) revoke(context.Context, Binding, int64) error {
	if f.fail == "github" || f.fail == "mint" {
		return ErrBlocked
	}
	return nil
}

func (f *fake) template(_ context.Context, n Placement) (TemplateState, error) {
	p := n.Profile
	return TemplateState{
		ID: n.Template, Node: p.Node, Image: p.Image, Model: "virtio", Bridge: p.Attachment,
		NICs: 1, Tag: p.Tag, Template: true, Stopped: true, Disconnected: f.fail != "connected-template",
		NICFirewall: true, ShapeMatches: true, NoCloud: true, Agent: true,
	}, nil
}

func (f *fake) quiescent(context.Context, Binding) (bool, error) {
	return f.fail != "clone", nil
}
