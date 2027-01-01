package isolated

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

var ip = netip.MustParseAddr

func profile() Profile {
	ndp := true
	return Profile{Platform: Platform{"linux", "amd64"}, Egress: Egress{Lookup: "lookup.example", Proxy: "http://proxy.example:3128", Trust: strings.Repeat("d", 64), Checks: []string{"check.example"}}, Node: "node", Pool: "workers", VNet: "access", Group: "baseline", Storage: "seeds",
		Interface: "r0", Subnet: netip.MustParsePrefix("192.0.2.0/24"), Gateway: ip("192.0.2.1"),
		FirstID: 3010, LastID: 3019, FirstHost: 10, LastHost: 19, Offset: 3000,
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
	f := newFake()
	const entry = `{"proto":"ipv6","intf_description":"example","destination":"2600:abcd:42::/64","netif":"r0","gateway":"link#4","flags":"U"}`
	for _, row := range []string{entry, "", entry + "," + entry, strings.Replace(entry, "r0", "r1", 1),
		strings.Replace(entry, "link#4", "fe80::1", 1), strings.Replace(entry, "2600:abcd:42", "2001:db8:42", 1), entry + ",null", strings.Replace(entry, "ipv6", "inet6", 1), entry + "," + strings.Replace(entry, "r0", "r1", 1), strings.Replace(entry, "link#4", "link#0", 1)} {
		_, err := selectPrefix([]byte("["+row+"]"), "r0", f.now)
		if (err == nil) != (row == entry) {
			t.Fatal(row)
		}
	}
	if f.route.Valid(f.now.Add(time.Minute), time.Minute) {
		t.Fatal("expired")
	}
}

func TestFirewallPlan(t *testing.T) {
	e, _, j := fixture(t, 1, false)
	r, err := e.Reserve(t.Context(), j)
	must(t, err)
	if _, err = r.FirewallPlan(e.placements[0].Profile, true, true, false, r.Binding.Policy); err == nil {
		t.Fatal("inherited rules")
	}
	ops, err := r.FirewallPlan(e.placements[0].Profile, true, true, true, r.Binding.Policy)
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
		e, _, j := fixture(t, 1, mode == "live")
		r, err := e.Reserve(t.Context(), j)
		must(t, err)
		_, files, err := r.Render(e.placements[0].Profile)
		must(t, err)
		for _, kind := range []string{"user", "network", "meta"} {
			must(t, os.WriteFile(dir+"/"+mode+"-"+kind+".yaml", []byte(files[r.Binding.Runner+"-"+kind+".yaml"]), 0600))
		}
	}
}

func TestFixedPlan(t *testing.T) {
	c, _, job := fixture(t, 1, false)
	r, err := c.Reserve(t.Context(), job)
	must(t, err)
	n := c.placements[0]
	plan, err := planWorker(r, n)
	must(t, err)
	if plan.clone.Path != "/nodes/node/qemu/900/clone" || plan.clone.Fields["full"] != "0" ||
		!strings.HasSuffix(plan.configure.Fields["net0"], "firewall=1,link_down=1") ||
		plan.configure.Fields["net0"] != plan.disconnect.Fields["net0"] ||
		!strings.HasSuffix(plan.connect.Fields["net0"], "firewall=1,link_down=0") ||
		plan.destroy.Path != "/nodes/node/qemu/3010" || len(plan.destroy.Fields) != 0 {
		t.Fatal("unexpected lifecycle operation")
	}
	for _, mutate := range []func(*Record){
		func(r *Record) { r.Binding.MAC += ",trunks=10" },
		func(r *Record) { r.Binding.Node = "../other" },
		func(r *Record) { r.SeedRef += ",vendor=other" },
		func(r *Record) { r.Template++ },
		func(r *Record) { r.Binding.Runner = "../other" },
	} {
		corrupt := r
		mutate(&corrupt)
		if _, err = planWorker(corrupt, n); err == nil {
			t.Fatal("unvalidated option")
		}
	}
}

func TestDynamicRoute(t *testing.T) {
	f := newFake()
	row := `{"proto":"ipv6","destination":"2600:abcd:42::/64","gateway":"link#735","flags":"U","netif":"vlan0.123","intf_description":"ignored"}`
	for _, bad := range []string{"2001:db8::/64", "3fff:1::/64", "fc00::/64", "fe80::/64", "2002::/64", "2600:abcd:42::1/64", "2600:abcd:42::/48"} {
		p := f.route
		p.Network = netip.MustParsePrefix(bad)
		if p.Valid(f.now, time.Minute) {
			t.Fatal(bad)
		}
	}
	got, err := selectPrefix([]byte("["+row+"]"), "vlan0.123", f.now)
	must(t, err)
	if got.Network != f.route.Network || got.Interface != "vlan0.123" || got.Observed != f.now {
		t.Fatal(got)
	}
	for _, other := range []string{strings.Replace(row, "abcd", "abce", 1), strings.Replace(row, "link#735", "link#111", 1)} {
		if _, err := selectPrefix([]byte("["+row+","+other+"]"), "vlan0.123", f.now); err == nil {
			t.Fatal("ambiguous")
		}
	}
}

func TestVNetOnly(t *testing.T) {
	c, f, j := fixture(t, 1, false)
	r, err := c.Reserve(t.Context(), j)
	must(t, err)
	n := c.placements[0]
	plan, err := planWorker(r, n)
	must(t, err)
	base := "virtio=" + r.Binding.MAC + ",bridge=access,firewall=1,link_down="
	if plan.configure.Fields["net0"] != base+"1" || plan.connect.Fields["net0"] != base+"0" || plan.disconnect.Fields["net0"] != base+"1" {
		t.Fatal("unexpected NIC parameters")
	}
	for _, name := range []string{"", "vmbr9", "access,tag=1", "toolongname"} {
		bad := n
		bad.Profile.VNet = name
		if _, err := New(c.limits, []Placement{bad}, f); err == nil {
			t.Fatal(name)
		}
	}
	template, err := f.template(t.Context(), n)
	must(t, err)
	template.Tag = 123
	if n.accepts(template) {
		t.Fatal("tagged template")
	}
}

func TestInterchangeableWorkers(t *testing.T) {
	c, f, class := fixture(t, 2, true)
	for i := 1; i <= 2; i++ {
		r, err := c.Reserve(t.Context(), class)
		must(t, err)
		// The queue may change after reservation. Observe only the actual job.
		f.actual.Run += 10
		f.actual.JobID += 20
		f.actual.Attempt = i
		must(t, c.admit(t.Context(), r.Binding))
		if c.lookup(r.Binding).r.Assignment != f.actual {
			t.Fatal("missing audit")
		}
	}
	for _, w := range c.slots {
		must(t, c.check(t.Context(), w, false, true))
	}
	if f.mints != 2 || f.deliveries != 2 {
		t.Fatal("incorrect registration count")
	}
	must(t, c.Drain(t.Context()))
}

func TestAuditMismatch(t *testing.T) {
	for _, mutate := range []func(*Assignment){
		func(a *Assignment) { a.Class.SHA = strings.Repeat("9", 40) },
		func(a *Assignment) { a.Class.GroupID++ },
		func(a *Assignment) { a.JobID = 0 },
		func(a *Assignment) { a.Attempt = 0 },
	} {
		c, f, j := fixture(t, 1, true)
		r, err := c.Reserve(t.Context(), j)
		must(t, err)
		mutate(&f.actual)
		if c.admit(t.Context(), r.Binding) == nil || f.stops != 1 || f.deliveries != 1 {
			t.Fatal("audit failure not contained")
		}
	}
}

func TestPoolMonitoring(t *testing.T) {
	for _, fault := range []string{"extra", "replaced", "scope", "expired"} {
		t.Run(fault, func(t *testing.T) {
			c, f, j := fixture(t, 1, true)
			r, err := c.Reserve(t.Context(), j)
			must(t, err)
			must(t, c.admit(t.Context(), r.Binding))
			w := c.lookup(r.Binding)
			must(t, c.check(t.Context(), w, false, true))
			switch fault {
			case "extra":
				f.fail = "ambiguous"
			case "replaced":
				a := f.audits[w.r.Registration]
				a.JobID++
				f.audits[w.r.Registration] = a
			case "scope":
				f.fail = "scope"
			case "expired":
				f.now = f.now.Add(c.limits.OutageTimeout)
			}
			if c.check(t.Context(), w, false, true) == nil {
				t.Fatal("drift accepted")
			}
			must(t, c.Drain(t.Context()))
		})
	}
}

func TestRefreshBudget(t *testing.T) {
	c, _, j := fixture(t, 1, false)
	r, err := c.Reserve(t.Context(), j)
	must(t, err)
	done := make(chan struct{})
	close(done)
	if c.Run(t.Context(), r.Binding, done, 31*time.Second) == nil {
		t.Fatal("slow refresh")
	}
	must(t, c.Run(t.Context(), r.Binding, done, 30*time.Second))
}

func TestRejectInvalidRouteOrigin(t *testing.T) {
	for _, origin := range []string{"http://router.example", "https://router.example/path", "https://router.example?query=1"} {
		if _, err := ReadPrefix(t.Context(), origin, "r0", "fixture", "fixture"); err == nil {
			t.Fatal("invalid diagnostics origin accepted")
		}
	}
}
