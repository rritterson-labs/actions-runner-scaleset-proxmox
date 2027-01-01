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
	f := newFake()
	const entry = `{"proto":"inet6","destination":"2001:db8::/64","netif":"r0","gateway":"link#4","flags":"U"}`
	for _, row := range []string{entry, "", entry + "," + entry, strings.Replace(entry, "r0", "r1", 1),
		strings.Replace(entry, "link#4", "fe80::1", 1), strings.Replace(entry, "db8", "db9", 1), entry + ",null," + entry} {
		_, err := selectPrefix([]byte("["+row+"]"), "r0", f.route, f.now, time.Minute)
		if (err == nil) != (row == entry) {
			t.Fatal(row)
		}
	}
	if _, err := selectPrefix([]byte("["+entry+"]"), "r0", f.route, f.now.Add(time.Minute), time.Minute); err == nil {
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
