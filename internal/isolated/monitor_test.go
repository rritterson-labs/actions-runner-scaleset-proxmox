package isolated

import (
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestSharedRouteLoop(t *testing.T) {
	for _, mode := range []string{"outage", "recovery", "rollover", "custom"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, f, _ := fixture(t, 10, false)
				must(t, c.Drain(t.Context()))
				c.now = time.Now
				f.clock = time.Now
				if mode == "custom" {
					c.limits.OutageTimeout = 77 * time.Second
				}
				must(t, c.Release(t.Context()))
				done := make(chan struct{})
				var workers sync.WaitGroup
				defer workers.Wait()
				defer close(done)
				for range 10 {
					r, err := c.Reserve(t.Context(), WorkflowClass{})
					must(t, err)
					workers.Go(func() { c.Run(t.Context(), r.Binding, done, time.Second) })
				}
				var calls, links, stops, slots, users int
				var observed time.Time
				var enabled bool
				wait := func() {
					synctest.Wait()
					f.mu.Lock()
					calls, links, stops = f.reads, f.links, f.stops
					f.mu.Unlock()
					c.mu.Lock()
					observed, enabled, slots, users = c.prefix.Observed, c.enabled, len(c.slots), c.routes.users
					c.mu.Unlock()
				}
				setRoute := func(fault string, changed bool) {
					f.mu.Lock()
					defer f.mu.Unlock()
					f.fail = fault
					if changed {
						f.route.Network = netip.MustParsePrefix("2600:abcd:43::/64")
					}
				}
				wait()
				if links != 10 {
					t.Fatal("missing workers", links)
				}
				reads := calls
				start := time.Now()
				time.Sleep(30 * time.Second)
				wait()
				if calls != reads+1 || !observed.Equal(start.Add(30*time.Second)) {
					t.Fatal("one unchanged observation expected", calls-reads)
				}
				last := observed
				setRoute("route", false)
				time.Sleep(30 * time.Second)
				wait()
				if c.Desired(10) != 0 || stops != 0 || observed != last {
					t.Fatal("outage did not suspend only admissions")
				}
				switch mode {
				case "recovery":
					setRoute("", false)
					time.Sleep(30 * time.Second)
					wait()
					if c.Desired(10) != 10 || stops != 0 || !observed.After(last) {
						t.Fatal("recovery")
					}
					time.Sleep(250 * time.Second)
					wait()
					if stops != 0 {
						t.Fatal("obsolete deadline")
					}
					return
				case "rollover":
					setRoute("", true)
					time.Sleep(30 * time.Second)
				default:
					budget := 300 * time.Second
					if mode == "custom" {
						budget = 77 * time.Second
					}
					time.Sleep(budget - 31*time.Second)
					wait()
					if stops != 0 {
						t.Fatal("early retirement")
					}
					time.Sleep(time.Second)
				}
				wait()
				if stops != 10 || enabled {
					t.Fatal("not isolated at deadline or rollover", stops)
				}
				time.Sleep(time.Second)
				wait()
				if slots != 0 || users != 0 {
					t.Fatal("cleanup or poll loop leaked")
				}
				reads = calls
				time.Sleep(time.Minute)
				wait()
				if calls != reads {
					t.Fatal("idle polling")
				}
			})
		})
	}
}

func TestRouteAdmission(t *testing.T) {
	c, f, j := fixture(t, 2, true)
	r, err := c.Reserve(t.Context(), j)
	must(t, err)
	before := f.reads
	must(t, c.admit(t.Context(), r.Binding))
	if f.reads != before+3 || f.deliveries != 1 {
		t.Fatal("need connect, mint and delivery reads")
	}
	for _, fault := range []string{"route", "stale", "interface"} {
		f.now = f.now.Add(time.Second)
		f.fail = fault
		if fault == "interface" {
			f.route.Interface = "other"
		}
		if _, err := c.Reserve(t.Context(), j); err == nil || c.Desired(1) != 0 {
			t.Fatal(fault)
		}
		must(t, c.check(t.Context(), c.lookup(r.Binding), false, true))
	}
	f.route.Interface = "r0"
	f.fail = ""
	_, err = c.refresh(t.Context())
	must(t, err)
	if c.Desired(1) != 1 {
		t.Fatal("unchanged recovery")
	}
	must(t, c.Drain(t.Context()))
}

func TestGuestMismatchIsLocal(t *testing.T) {
	for _, fault := range []string{"address", "link-local"} {
		c, f, j := fixture(t, 2, false)
		a, err := c.Reserve(t.Context(), j)
		must(t, err)
		must(t, c.admit(t.Context(), a.Binding))
		b, err := c.Reserve(t.Context(), j)
		must(t, err)
		f.fail = fault
		if c.admit(t.Context(), b.Binding) == nil || f.stops != 1 || c.Desired(1) != 1 {
			t.Fatal(fault)
		}
		must(t, c.check(t.Context(), c.lookup(a.Binding), false, true))
		must(t, c.Drain(t.Context()))
	}
}
