package isolated

import (
	"context"
	"errors"
	"fmt"
 "net/netip"
	"sync"
	"testing"
	"time"
)

func provision(t *testing.T, c *Controller, n int) []Binding {
	t.Helper()
	results := make(chan Record, n+5)
	var wg sync.WaitGroup
	for range n + 5 {
		wg.Go(func() {
			r, err := c.Reserve(t.Context(), WorkflowClass{})
			if err == nil {
				results <- r
			} else if !errors.Is(err, ErrCapacity) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	close(results)
	seen := map[string]bool{}
	var workers []Binding
	for r := range results {
		b := r.Binding
		for _, s := range []string{fmt.Sprint(b.ID), b.MAC, b.Instance, b.Runner, b.Generation, b.Global.String(), b.V4.String(), r.SeedRef} {
			if seen[s] {
				t.Fatal("duplicate identity", s)
			}
			seen[s] = true
		}
		workers = append(workers, b)
		wg.Go(func() {
			if err := c.admit(t.Context(), b); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(workers) != n {
		t.Fatal(len(workers))
	}
	return workers
}

func TestConcurrent(t *testing.T) {
	for _, n := range []int{1, 6, 10} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			c, f, _ := fixture(t, n, false)
			workers := provision(t, c, n)
			if len(f.guests) != n || f.starts != n || f.links != n {
				t.Fatal("wrong capacity")
			}
			if _, err := c.Reserve(t.Context(), WorkflowClass{}); !errors.Is(err, ErrCapacity) {
				t.Fatal("overallocated")
			}
			old := workers[0]
			must(t, c.Retire(t.Context(), old))
			for _, b := range workers[1:] {
				if f.guests[b.ID].Generation != b.Generation {
					t.Fatal("cross-worker mutation")
				}
			}
			r, err := c.Reserve(t.Context(), WorkflowClass{})
			must(t, err)
			if r.Binding.ID != old.ID || r.Binding.MAC == old.MAC || r.Binding.Instance == old.Instance || c.Retire(t.Context(), old) == nil {
				t.Fatal("unsafe reuse")
			}
			must(t, c.Drain(t.Context()))
			if f.peak > c.limits.Cleanup || len(f.guests) != 0 || c.Desired(10) != 0 {
				t.Fatal("drain failure")
			}
		})
	}
}

func TestReplacement(t *testing.T) {
	c, f, _ := fixture(t, 10, false)
	provision(t, c, 10)
	replacement, err := New(c.limits, c.placements, f)
	must(t, err)
	replacement.now = c.now
	i, err := replacement.Startup(t.Context())
	if err == nil || len(i.Workers) != 10 || replacement.Release(t.Context()) == nil || f.deletes != 0 || f.stops != 0 {
		t.Fatal("adopted prior controller inventory")
	}
	clear(f.guests) // administrator resolved the inventory
	if _, err = replacement.Reserve(t.Context(), WorkflowClass{}); err == nil {
		t.Fatal("lost drain")
	}
	must(t, replacement.Release(t.Context()))
}

func TestReconcile(t *testing.T) {
	c, f, _ := fixture(t, 1, false)
	must(t, c.Drain(t.Context()))
	for _, field := range []*[]string{&f.inventoryState.Tasks, &f.inventoryState.Occupied, &f.inventoryState.Workers, &f.inventoryState.Seeds, &f.inventoryState.Disks, &f.inventoryState.Registrations, &f.inventoryState.Unresolved} {
		*field = []string{"unknown"}
		if c.Release(t.Context()) == nil {
			t.Fatal("unknown resource")
		}
		*field = nil
	}
	f.inventoryState.DrainKnown = false
	if c.Release(t.Context()) == nil {
		t.Fatal("unknown drain")
	}
	f.inventoryState.DrainKnown = true
	f.inventoryState.Drain = true
	if c.Release(t.Context()) == nil {
		t.Fatal("admin drain")
	}
	f.inventoryState.Drain = false
	f.inventoryState.Complete = false
	if c.Release(t.Context()) == nil {
		t.Fatal("incomplete visibility")
	}
}

func TestQuarantine(t *testing.T) {
	c, f, _ := fixture(t, 6, false)
	bs := provision(t, c, 6)
	f.faultID = bs[0].ID
	if c.Retire(t.Context(), bs[0]) == nil {
		t.Fatal("unverified deletion")
	}
	if _, err := c.Reserve(t.Context(), WorkflowClass{}); !errors.Is(err, ErrCapacity) {
		t.Fatal("lost quota")
	}
	must(t, c.Retire(t.Context(), bs[1]))
	r, err := c.Reserve(t.Context(), WorkflowClass{})
	must(t, err)
	if r.Binding.ID == f.faultID {
		t.Fatal("quarantined slot reused")
	}
	must(t, c.Drain(t.Context()))
	f.inventoryState.Disks = []string{"unowned"}
	if c.Release(t.Context()) == nil {
		t.Fatal("disk residue")
	}
	f.inventoryState.Disks = nil
	must(t, c.Release(t.Context()))
}

func TestDrainBeforeBootAndExhaustion(t *testing.T) {
	c, f, _ := fixture(t, 6, false)
	for id := 3011; id < 3020; id++ {
		f.occupied[id] = true
	}
	r, err := c.Reserve(t.Context(), WorkflowClass{})
	must(t, err)
	if _, err = c.Reserve(t.Context(), WorkflowClass{}); !errors.Is(err, ErrCapacity) {
		t.Fatal("no eligible slot")
	}
	must(t, c.Drain(t.Context()))
	if c.admit(t.Context(), r.Binding) == nil || f.starts != 0 || c.Desired(6) != 0 {
		t.Fatal("drain bypass")
	}
}

func TestOwnership(t *testing.T) {
	c, f, _ := fixture(t, 1, false)
	b := provision(t, c, 1)[0]
	g := f.guests[b.ID]
	g.Generation = "foreign"
	f.guests[b.ID] = g
	if c.Retire(t.Context(), b) == nil || f.deletes != 0 || f.stops != 0 {
		t.Fatal("mutated unrelated worker")
	}
}

func TestFailure(t *testing.T) {
	for _, fault := range []string{"connected-template", "clone", "pending:clone", "connect", "rollover", "timeout", "address", "mint", "reboot", "delivery", "broadened", "scope", "assignment", "ambiguous", "prefix-at-delivery", "slow", "github"} {
		t.Run(fault, func(t *testing.T) {
			c, f, j := fixture(t, 1, true)
			r, err := c.Reserve(t.Context(), j)
			must(t, err)
			f.fail = fault
			err = c.admit(t.Context(), r.Binding)
			if (fault == "prefix-at-delivery" || fault == "slow" || fault == "broadened") && f.deliveries != 0 {
				t.Fatal("delivered after invalidation")
			}
			if fault == "github" {
				must(t, err)
				err = c.Retire(t.Context(), r.Binding)
			}
			if err == nil || c.admit(t.Context(), r.Binding) == nil || f.mints > 1 || f.deliveries > 1 {
				t.Fatal("admitted or replayed")
			}
			if (fault == "pending:clone" || fault == "clone" || fault == "connected-template") && f.deletes != 0 {
				t.Fatal("task pending")
			}
			if fault == "github" && (f.stops != 1 || f.deletes != 1 || len(c.slots) != 1) {
				t.Fatal("outage blocked local cleanup or released capacity")
			}
			if (fault == "broadened" || fault == "reboot") && f.deliveries > 0 {
				t.Fatal("stale delivery")
			}
			if fault == "rollover" && f.links > 0 {
				t.Fatal("connected after rollover")
			}
		})
	}
}

func TestNormalRuntime(t *testing.T) {
	for _, mode := range []string{"completion", "cancellation", "timeout", "rollover"} {
		t.Run(mode, func(t *testing.T) {
			c, f, _ := fixture(t, 6, false)
			if mode == "timeout" {
				c.limits.Lifetime = 150 * time.Millisecond
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			var wg sync.WaitGroup
			for range 6 {
				r, err := c.Reserve(ctx, WorkflowClass{})
				must(t, err)
				wg.Go(func() {
					err := c.Run(ctx, r.Binding, done, 10*time.Millisecond)
					if mode == "completion" && err != nil {
						t.Error(err)
					}
				})
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				f.mu.Lock()
				connected := f.links
				f.mu.Unlock()
				if connected == 6 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("workers failed to connect")
				}
				time.Sleep(time.Millisecond)
			}
			switch mode {
			case "completion":
				close(done)
			case "cancellation":
				cancel()
			case "rollover":
				f.mu.Lock()
				f.route.Network = netip.MustParsePrefix("2600:abcd:43::/64")
				f.mu.Unlock()
                c.refresh(ctx)
			}
			wg.Wait()
			if len(f.guests) != 0 || f.stops != 6 || f.deletes != 6 || f.mints != 0 {
				t.Fatal("runtime leak")
			}
		})
	}
}

func TestPlacementAndPrefix(t *testing.T) {
	c, f, _ := fixture(t, 6, false)
	first := c.placements[0]
	first.Capacity = 2
	second := first
	second.Profile.Node = "other"
	second.Capacity = 4
	c, err := New(c.limits, []Placement{first, second}, f)
	must(t, err)
	c.now = func() time.Time { return f.now }
	must(t, c.Release(t.Context()))
	provision(t, c, 6)
	counts := map[string]int{}
	for _, g := range f.guests {
		counts[g.Node]++
	}
	if counts["node"] != 2 || counts["other"] != 4 {
		t.Fatal(counts)
	}
	must(t, c.Drain(t.Context()))
	f.fail = "route"
	if c.Release(t.Context()) == nil {
		t.Fatal("prefix unavailable")
	}
}
func TestAdmission(t *testing.T) {
	for name, mutate := range map[string]func(*Guest){
		"VM firewall":  func(v *Guest) { v.Port.Firewall = false },
		"NIC firewall": func(v *Guest) { v.Port.NICFirewall = false },
		"tag":          func(v *Guest) { v.Port.Tag++ },
		"raw":          func(v *Guest) { v.Port.VNet = "vmbr9" },
		"zone":         func(v *Guest) { v.Port.Network.VLANZone = false },
		"inactive":     func(v *Guest) { v.Port.Network.Active = false },
		"awareness":    func(v *Guest) { v.Port.Network.GuestVLANAware = true },
		"isolation":    func(v *Guest) { v.Port.Network.IsolatedPorts = false },
		"second NIC":   func(v *Guest) { v.Port.NICs++ },
		"source":       func(v *Guest) { v.Port.Sources[1] = "2001:db8::/64" },
		"group":        func(v *Guest) { v.Port.Group = "" },
		"helper":       func(v *Guest) { v.Port.DHCP = true },
		"policy":       func(v *Guest) { v.Port.Policy = "changed" },
		"early link":   func(v *Guest) { v.Port.Connected = true },
		"trunk":        func(v *Guest) { v.Port.Trunk = true },
		"HA":           func(v *Guest) { v.Port.HA = true },
		"onboot":       func(v *Guest) { v.Port.OnBoot = true },
	} {
		t.Run(name, func(t *testing.T) {
			c, f, j := fixture(t, 1, false)
			f.change = mutate
			r, err := c.Reserve(t.Context(), j)
			must(t, err)
			if c.admit(t.Context(), r.Binding) == nil || f.links != 0 || f.mints != 0 {
				t.Fatal("unsafe transition")
			}
		})
	}
}

type heldClient struct {
	*fake
	entered chan struct{}
}

func (h *heldClient) await(ctx context.Context, b Binding, task string) error {
	if task == "clone" {
		select {
		case h.entered <- struct{}{}:
			<-ctx.Done()
			return ctx.Err()
		default:
			// A second read during cleanup confirms the task finished.
		}
	}
	return h.fake.await(ctx, b, task)
}

func TestDrainDuringClone(t *testing.T) {
	c, f, _ := fixture(t, 1, false)
	h := &heldClient{fake: f, entered: make(chan struct{}, 1)}
	c.client = h
	r, err := c.Reserve(t.Context(), WorkflowClass{})
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- c.admit(t.Context(), r.Binding) }()
	deadline := time.Now().Add(time.Second)
	for len(h.entered) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("clone did not start")
		}
		time.Sleep(time.Millisecond)
	}
	must(t, c.Drain(t.Context()))
	if <-done == nil || f.starts != 0 || f.deletes != 1 {
		t.Fatal("drain admitted a pending boot or dropped cleanup")
	}
}

func TestRunningBudget(t *testing.T) {
	c, f, _ := fixture(t, 6, false)
	c.limits.Running = 1
	first, err := c.Reserve(t.Context(), WorkflowClass{})
	must(t, err)
	second, err := c.Reserve(t.Context(), WorkflowClass{})
	must(t, err)
	must(t, c.admit(t.Context(), first.Binding))
	if !errors.Is(c.admit(t.Context(), second.Binding), ErrCapacity) || f.starts != 1 {
		t.Fatal("running budget exceeded")
	}
	must(t, c.Drain(t.Context()))
}

func TestAssignmentScope(t *testing.T) {
	for _, field := range []string{"repo", "workflow", "sha", "os", "inputs", "arch", "disabled"} {
		t.Run(field, func(t *testing.T) {
			c, f, j := fixture(t, 1, true)
			switch field {
			case "repo":
				j.Repository = "other/repo"
			case "workflow":
				j.Workflow = "other.yaml"
			case "sha":
				j.SHA = j.InputsDigest[:40]
			case "os":
				j.Platform.OS = "other"
			case "inputs":
				j.InputsDigest = j.SHA + j.SHA[:24]
			case "arch":
				j.Platform.Arch = "arm64"
			case "disabled":
				c.jobs = nil
			}
			r, err := c.Reserve(t.Context(), j)
			if err == nil {
				err = c.admit(t.Context(), r.Binding)
			}
			if err == nil || f.starts != 0 || f.mints != 0 {
				t.Fatal("unauthorized assignment")
			}
		})
	}
}

type slowInventory struct {
	*fake
	waiting chan struct{}
	resume  chan struct{}
}

func (s *slowInventory) vacant(ctx context.Context, b Binding) (bool, error) {
	close(s.waiting)
	select {
	case <-s.resume:
		return s.fake.vacant(ctx, b)
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func TestRetireWhileInventoryBlocked(t *testing.T) {
	c, f, _ := fixture(t, 2, false)
	r, err := c.Reserve(t.Context(), WorkflowClass{})
	must(t, err)
	must(t, c.admit(t.Context(), r.Binding))
	s := &slowInventory{f, make(chan struct{}), make(chan struct{})}
	c.client = s
	reserved := make(chan error, 1)
	go func() {
		_, err := c.Reserve(t.Context(), WorkflowClass{})
		reserved <- err
	}()
	<-s.waiting
	retired := make(chan error, 1)
	go func() { retired <- c.Retire(t.Context(), r.Binding) }()
	select {
	case err := <-retired:
		must(t, err)
	case <-time.After(time.Second):
		close(s.resume)
		t.Fatal("inventory blocked containment")
	}
	close(s.resume)
	must(t, <-reserved)
	must(t, c.Drain(t.Context()))
}
