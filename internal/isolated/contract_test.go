package isolated

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var ip = netip.MustParseAddr

func profile() Profile {
	ndp := true
	return Profile{Egress: Egress{Lookup: "lookup.example", Proxy: "http://proxy.example:3128", Trust: strings.Repeat("d", 64), Checks: []string{"check.example"}}, Node: "node", Pool: "workers", Attachment: "access", Group: "baseline", Storage: "seeds",
		Interface: "r0", Subnet: netip.MustParsePrefix("192.0.2.0/24"), Gateway: ip("192.0.2.1"),
		FirstID: 3010, LastID: 3019, FirstHost: 10, LastHost: 19, Offset: 3000, Tag: 123,
		DNS: []netip.Addr{ip("192.0.2.2"), ip("192.0.2.3")}, NTP: []netip.Addr{ip("192.0.2.4")},
		Policy: strings.Repeat("a", 64), Image: strings.Repeat("b", 64), NDP: &ndp}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestIdentity(t *testing.T) {
	p := profile()
	for id := 3009; id <= 3020; id++ {
		a, err := p.Address(id)
		if id == 3009 || id == 3020 {
			if err == nil {
				t.Fatal(id)
			}
			continue
		}
		must(t, err)
		n, err := p.Slot(a)
		must(t, err)
		if n != id {
			t.Fatal(a)
		}
	}
	for _, s := range []string{"192.0.2.9", "192.0.2.20", "198.51.100.11"} {
		if _, err := p.Slot(ip(s)); err == nil {
			t.Fatal(s)
		}
	}
	m, _ := net.ParseMAC("02:11:22:33:44:55")
	for _, prefix := range []string{"fe80::", "2001:db8::"} {
		a, err := EUI64(netip.MustParsePrefix(prefix+"/64"), m)
		must(t, err)
		if a != ip(prefix+"11:22ff:fe33:4455") {
			t.Fatal(a)
		}
	}
}

func TestRoutes(t *testing.T) {
	_, f, _ := fixture(t)
	const entry = `{"proto":"inet6","destination":"2001:db8::/64","netif":"r0","gateway":"link#4","flags":"U"}`
	for _, row := range []string{entry, "", entry + "," + entry, strings.Replace(entry, "r0", "r1", 1),
		strings.Replace(entry, "link#4", "fe80::1", 1), strings.Replace(entry, "db8", "db9", 1), entry + ",null," + entry} {
		_, err := selectPrefix([]byte("["+row+"]"), "r0", f.prefix, f.now, time.Minute)
		if (err == nil) != (row == entry) {
			t.Fatal(row)
		}
	}
	if _, err := selectPrefix([]byte("["+entry+"]"), "r0", f.prefix, f.now.Add(time.Minute), time.Minute); err == nil {
		t.Fatal("expired")
	}
}

type fake struct {
	now                             time.Time
	prefix                          Prefix
	calls                           []string
	fail                            string
	fenced, removed, armed, expired bool
	change                          func(Record, *Evidence)
	missing                         string
}

func (f *fake) Vacant(context.Context, Binding) bool { return true }
func (f *fake) Execute(_ context.Context, r Record, op string) (Receipt, error) {
	if f.fenced {
		return Receipt{}, ErrBlocked
	}
	f.calls = append(f.calls, op)
	if op == f.fail {
		return Receipt{}, errors.New("lost response")
	}
	if op == "mint" {
		return Receipt{Registration: 7, Expires: f.now.Add(time.Minute)}, nil
	}
	if op == "arm-expiry" {
		f.armed = true
	}
	if op == "ready" && f.fail == "timeout" {
		f.now = f.now.Add(90 * time.Second)
	}
	if op == "ready" {
		return Receipt{Boot: "boot"}, nil
	}
	return Receipt{Task: op}, nil
}
func (f *fake) Await(_ context.Context, _ Binding, task string) error {
	if f.fail == "pending:"+task {
		return ErrBlocked
	}
	return nil
}
func (f *fake) Observe(_ context.Context, r Record) (Evidence, error) {
	v := Evidence{Binding: r.Binding, Prefix: f.prefix, Port: r.Binding.Port(profile()), ValidUntil: f.now.Add(time.Minute),
		Independent: true, Stopped: true, ExpiryArmed: f.armed, FirstPacket: true, Continuous: true, Effective: true,
		Gateway: true, Peers: true, ImageReady: true, LiveEgress: true, Restricted: true, Eligible: true, AssignmentVerified: true, Job: r.Job}
	v.Boot = "boot"
	v.Readiness = Readiness{r.Binding.Generation, r.Binding.Image, r.Binding.Instance, v.Boot, r.Binding.Sources(), true, true, true, true, true, true}
	v.Port.Connected = slices.Contains([]string{"connect", "ready", "mint", "deliver", "audit"}, r.Stage)
	if f.change != nil {
		f.change(r, &v)
	}
	return v, nil
}
func (f *fake) Fence(context.Context, Record) error {
	f.fenced = true
	if f.fail == "owner" {
		return ErrBlocked
	}
	return nil
}
func (f *fake) Cleanup(_ context.Context, _ Record, op string) (Receipt, error) {
	if !f.fenced {
		panic("unfenced cleanup")
	}
	if op == "remove-owned" {
		f.removed = true
	}
	if f.fail == "github" && strings.Contains(op, "revoke") {
		return Receipt{}, ErrBlocked
	}
	return Receipt{Task: op}, nil
}
func (f *fake) Absent(context.Context, Record) (Absence, error) {
	return Absence{VM: f.removed, Disks: f.missing != "disk", Seeds: f.missing != "seed", Ports: true, Firewall: true,
		Conntrack: f.missing != "conntrack", Gateway: true, Neighbors: f.missing != "neighbor", Tasks: true, Expiry: true,
		Registration: f.fail != "github", Local: true, Independent: true}, nil
}

func fixture(t *testing.T) (Engine, *fake, Job) {
	t.Helper()
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	now := time.Unix(1700000000, 0)
	f := &fake{now: now, prefix: Prefix{netip.MustParsePrefix("2001:db8::/64"), now, "r1"}}
	e := Engine{Journal: Journal{dir}, Profile: profile(), TTL: time.Minute, Authority: f, Now: func() time.Time { return f.now }}
	return e, f, Job{"sample/repo", "smoke.yaml", strings.Repeat("f", 40), strings.Repeat("c", 64), 1, 2, 1}
}

func TestSingleSlot(t *testing.T) {
	e, f, j := fixture(t)
	ctx := t.Context()
	var won atomic.Int32
	var group sync.WaitGroup
	for i := range 20 {
		group.Go(func() {
			if _, err := e.Reserve(ctx, 3010+i%10, f.prefix, j); err == nil {
				won.Add(1)
			}
		})
	}
	group.Wait()
	if won.Load() != 1 {
		t.Fatal(won.Load())
	}
	r, err := e.Journal.Load()
	must(t, err)
	must(t, e.Admit(ctx, r.Binding))
	must(t, e.Retire(ctx, r.Binding))
	next, err := e.Reserve(ctx, r.Binding.ID, f.prefix, j)
	must(t, err)
	a, b := r.Binding, next.Binding
	ra, files, err := r.Render(e.Profile)
	must(t, err)
	rb, _, err := next.Render(e.Profile)
	must(t, err)
	if a.MAC == b.MAC || a.Instance == b.Instance || a.Global == b.Global || a.Runner == b.Runner || ra == rb ||
		e.Retire(ctx, a) == nil || e.Admit(ctx, a) == nil {
		t.Fatal("stale generation")
	}
	network := files[a.Runner+"-network.yaml"]
	for _, token := range []string{a.MAC, a.V4.String() + "/24", "dhcp4: false", "dhcp6: false", "ipv6-privacy: false", "eui64", "use-dns: false"} {
		if !strings.Contains(network, token) {
			t.Fatal(token)
		}
	}
}

func TestAdmission(t *testing.T) {
	for name, mutate := range map[string]func(*Evidence){
		"VM firewall":  func(v *Evidence) { v.Port.Firewall = false },
		"NIC firewall": func(v *Evidence) { v.Port.NICFirewall = false },
		"tag":          func(v *Evidence) { v.Port.Tag++ },
		"second NIC":   func(v *Evidence) { v.Port.NICs++ },
		"source":       func(v *Evidence) { v.Port.Sources[1] = "2001:db8::/64" },
		"group":        func(v *Evidence) { v.Port.Group = "" },
		"helper":       func(v *Evidence) { v.Port.DHCP = true },
		"policy":       func(v *Evidence) { v.Port.Policy = "changed" },
		"authority":    func(v *Evidence) { v.Independent = false },
		"transition":   func(v *Evidence) { v.Continuous = false },
		"early link":   func(v *Evidence) { v.Port.Connected = true },
		"prefix":       func(v *Evidence) { v.Prefix.Revision = "changed" },
		"repository":   func(v *Evidence) { v.Job.Repository = "other" },
		"revision":     func(v *Evidence) { v.Job.SHA = "other" },
		"inputs":       func(v *Evidence) { v.Job.InputsDigest = "other" },
		"retry":        func(v *Evidence) { v.Job.Attempt++ },
		"queue":        func(v *Evidence) { v.Eligible = false },
		"ambiguous":    func(v *Evidence) { v.Restricted = false },
	} {
		t.Run(name, func(t *testing.T) {
			e, f, j := fixture(t)
			f.change = func(r Record, v *Evidence) {
				if r.Stage == "boot-disconnected" {
					mutate(v)
				}
			}
			r, err := e.Reserve(t.Context(), 3010, f.prefix, j)
			must(t, err)
			if e.Admit(t.Context(), r.Binding) == nil || !f.fenced || slices.Contains(f.calls, "connect") {
				t.Fatal(f.calls)
			}
		})
	}
}

func TestRecovery(t *testing.T) {
	for _, fault := range []string{"clone-disconnected", "pending:clone-disconnected", "timeout", "mint", "deliver", "boot changed", "before mint", "after mint", "after delivery", "assignment", "rollover", "inert", "restart", "expiry", "github", "owner", "disk", "seed", "conntrack", "neighbor"} {
		t.Run(fault, func(t *testing.T) {
			e, f, j := fixture(t)
			ctx := t.Context()
			f.fail, f.missing = fault, fault
			if fault == "inert" {
				j = Job{}
				e.Profile.Egress = Egress{Lookup: "lookup.example"}
			}
			r, err := e.Reserve(ctx, 3010, f.prefix, j)
			must(t, err)
			f.change = func(r Record, v *Evidence) {
				if fault == "before mint" && r.Stage == "ready" || fault == "after mint" && r.Stage == "mint" || fault == "after delivery" && r.Stage == "deliver" {
					v.Restricted = false
				}
				if fault == "boot changed" && r.Stage == "mint" {
					v.Boot = "other"
					v.Readiness.Boot = v.Boot
				}
				if fault == "assignment" {
					v.AssignmentVerified = false
				}
			}
			switch fault {
			case "restart":
				must(t, e.Journal.intent(r, "intent:clone-disconnected"))
				e.Journal = Journal{e.Journal.Dir}
				if e.Admit(ctx, r.Binding) == nil || len(f.calls) > 0 {
					t.Fatal("replayed")
				}
				must(t, e.Retire(ctx, r.Binding))
			case "rollover", "expiry", "inert", "github", "owner", "disk", "seed", "conntrack", "neighbor":
				must(t, e.Admit(ctx, r.Binding))
				if fault == "rollover" {
					f.prefix.Network = netip.MustParsePrefix("2001:db8:1::/64")
					if e.Monitor(ctx, r.Binding) == nil {
						t.Fatal("prefix drift")
					}
				} else if fault == "expiry" {
					f.tick(time.Minute)
					if !f.expired {
						t.Fatal("expiry not independent")
					}
				} else if fault == "inert" {
					if slices.Contains(f.calls, "mint") {
						t.Fatal("registered")
					}
					must(t, e.Retire(ctx, r.Binding))
				} else {
					if e.Retire(ctx, r.Binding) == nil || fault == "github" && !f.removed || fault == "owner" && f.removed {
						t.Fatal("unsafe cleanup")
					}
					if _, err = e.Reserve(ctx, 3011, f.prefix, j); err == nil {
						t.Fatal("overallocated")
					}
				}
			default:
				if e.Admit(ctx, r.Binding) == nil {
					t.Fatal("unexpected admission")
				}
				if fault == "before mint" && slices.Contains(f.calls, "mint") || fault == "after mint" && slices.Contains(f.calls, "deliver") {
					t.Fatal(f.calls)
				}
				if e.Admit(ctx, r.Binding) == nil {
					t.Fatal("replay")
				}
			}
			if !f.fenced {
				t.Fatal("not isolated")
			}
		})
	}
}

func (f *fake) tick(elapsed time.Duration) {
	f.now = f.now.Add(elapsed)
	if f.armed && !f.now.Before(f.prefix.Observed.Add(time.Minute)) {
		f.fenced, f.expired = true, true
	}
}

func TestPolicyAndReadiness(t *testing.T) {
	e, f, j := fixture(t)
	r, err := e.Reserve(t.Context(), 3010, f.prefix, j)
	must(t, err)
	_, files, err := r.Render(e.Profile)
	must(t, err)
	user := files[r.Binding.Runner+"-user.yaml"]
	if !strings.Contains(user, "/etc/runner-network.json") || !strings.Contains(user, r.Binding.Global.String()) || !strings.Contains(user, "package_update: false") {
		t.Fatal("missing contract")
	}
	for _, s := range []string{"", "http://user@proxy.example:3128", "http://proxy.example:3128/p", "http://proxy.example:0"} {
		p := e.Profile
		p.Egress.Proxy = s
		if _, _, err = r.Render(p); err == nil {
			t.Fatal("invalid proxy")
		}
	}
	f.change = func(r Record, v *Evidence) { v.Readiness.Sources[1] = "2001:db8::1/128" }
	if err = e.Admit(t.Context(), r.Binding); err == nil || !strings.Contains(err.Error(), "network.sources") || slices.Contains(f.calls, "mint") {
		t.Fatal("source mismatch")
	}
}

func TestFirewallPlan(t *testing.T) {
	e, f, j := fixture(t)
	r, err := e.Reserve(t.Context(), 3010, f.prefix, j)
	must(t, err)
	if _, err = r.FirewallPlan(e.Profile, true, true, false, r.Binding.Policy); err == nil {
		t.Fatal("inherited rules")
	}
	ops, err := r.FirewallPlan(e.Profile, true, true, true, r.Binding.Policy)
	must(t, err)
	if len(ops) != 6 || ops[0].Fields["dhcp"] != "0" {
		t.Fatal("unexpected plan")
	}
	for _, op := range ops {
		if !strings.HasPrefix(op.Path, "/nodes/node/qemu/3010/firewall/") {
			t.Fatal(op.Path)
		}
	}
	a := r.Binding.Sources()
	if !r.Binding.EquivalentSources(append(a[:], r.Binding.Local.String())) || r.Binding.EquivalentSources(a[:2]) ||
		r.Binding.EquivalentSources(append(a[:], "2001:db8::/64")) {
		t.Fatal("source expansion")
	}
}

// Only hosted synthetic fixtures leave the test directory. Never serialize
// deployment settings or a registration envelope.
func TestImageContract(t *testing.T) {
	dir := os.Getenv("ISOLATED_TEST_OUTPUT")
	if dir == "" {
		t.Skip("image consumer check not requested")
	}
	for _, mode := range []string{"inert", "live"} {
		e, f, j := fixture(t)
		if mode == "inert" {
			j = Job{}
			e.Profile.Egress = Egress{Lookup: "lookup.example"}
		}
		r, err := e.Reserve(t.Context(), 3010, f.prefix, j)
		must(t, err)
		_, files, err := r.Render(e.Profile)
		must(t, err)
		for _, kind := range []string{"user", "network", "meta"} {
			must(t, os.WriteFile(dir+"/"+mode+"-"+kind+".yaml", []byte(files[r.Binding.Runner+"-"+kind+".yaml"]), 0600))
		}
	}
}

func TestInvalidate(t *testing.T) {
	e, f, j := fixture(t)
	r, err := e.Reserve(t.Context(), 3010, f.prefix, j)
	must(t, err)
	must(t, e.Admit(t.Context(), r.Binding))
	ch := make(chan struct{})
	close(ch)
	must(t, e.Supervise(t.Context(), r.Binding, ch, time.Second))
	if !f.fenced || !f.removed {
		t.Fatal("generation survived invalidation")
	}
}

func TestRefuseMissingAuthorityAndStaleEvidence(t *testing.T) {
	e, f, j := fixture(t)
	ctx := t.Context()
	e.Authority = nil
	if _, err := e.Reserve(ctx, 3010, f.prefix, j); err == nil {
		t.Fatal("missing authority")
	}
	e.Authority = f
	r, err := e.Reserve(ctx, 3010, f.prefix, j)
	must(t, err)
	f.change = func(_ Record, v *Evidence) { v.ValidUntil = f.now }
	if e.Admit(ctx, r.Binding) == nil || len(f.calls) != 0 || !f.fenced {
		t.Fatal("stale evidence")
	}
}

func TestNoGitHubWaitBeforeLocalRemoval(t *testing.T) {
	e, f, j := fixture(t)
	r, err := e.Reserve(t.Context(), 3010, f.prefix, j)
	must(t, err)
	f.fail = "pending:request-revoke"
	f.missing = "disk"
	if e.Retire(t.Context(), r.Binding) == nil || !f.removed {
		t.Fatal("local reconciliation must proceed while revocation is pending")
	}
	got, err := e.Journal.Load()
	must(t, err)
	if got.Stage != "quarantined" {
		t.Fatal(got.Stage)
	}
}
