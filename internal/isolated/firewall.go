package isolated

import (
	"fmt"
	"net/netip"
	"slices"
)

// Change describes an intent for a generation-fenced adapter, never a direct
// API request. No generic policy writer and no shared-object mutations.
type Change struct {
	Method, Path string
	Fields       map[string]string
}

// FirewallPlan requires a fresh stopped slot. Any inherited firewall state
// must be reconciled under independent ownership before calling this planner.
func (r Record) FirewallPlan(p Profile, stopped, disconnected, empty bool, observedPolicy string) ([]Change, error) {
	b := r.Binding
	if b.ProfileHash != p.hash() || !stopped || !disconnected || !empty || p.NDP == nil || !label.MatchString(p.Node) ||
		!label.MatchString(p.Group) || b.Node != p.Node || observedPolicy != b.Policy || b.Policy != p.Policy ||
		!digest.MatchString(b.Policy) || b.Generation == "" {
		return nil, ErrBlocked
	}
	ip, err := p.Address(b.ID)
	if err != nil || ip != b.V4 {
		return nil, ErrBlocked
	}
	base := fmt.Sprintf("/nodes/%s/qemu/%d/firewall", b.Node, b.ID)
	ndp := "0"
	if *p.NDP {
		ndp = "1"
	}
	out := []Change{
		{"PUT", base + "/options", map[string]string{"enable": "1", "policy_in": "DROP", "policy_out": "DROP", "macfilter": "1", "ipfilter": "1", "dhcp": "0", "radv": "0", "ndp": ndp}},
		{"POST", base + "/ipset", map[string]string{"name": "ipfilter-net0", "comment": b.Generation}},
	}
	for _, cidr := range b.Sources() {
		out = append(out, Change{"POST", base + "/ipset/ipfilter-net0", map[string]string{"cidr": cidr}})
	}
	return append(out, Change{"POST", base + "/rules", map[string]string{"type": "group", "action": p.Group, "iface": "net0", "enable": "1", "comment": b.Generation}}), nil
}

// EquivalentSources accepts only positive host entries. Generated duplicates
// are harmless only when they represent exactly the same address.
func (b Binding) EquivalentSources(entries []string) bool {
	wanted := b.Sources()
	seen := map[string]bool{}
	for _, s := range entries {
		if a, err := netip.ParseAddr(s); err == nil {
			s = netip.PrefixFrom(a, a.BitLen()).String()
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() != p.Addr().BitLen() || !slices.Contains(wanted[:], p.String()) {
			return false
		}
		seen[p.String()] = true
	}
	return len(seen) == 3
}
