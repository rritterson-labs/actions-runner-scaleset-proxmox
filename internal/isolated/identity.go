// Package isolated models admission for a disconnected single-use worker.
// One trusted controller owns an in-memory registry. No live transport is linked.
package isolated

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

var linkLocal = netip.MustParsePrefix("fe80::/64")
var label = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,62}$`)
var digest = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Profile pins one network, image and resource pool for a placement.
type Profile struct {
	Platform                                     Platform
	Egress                                       Egress
	Node, Pool, VNet, Interface, Group, Storage  string
	Subnet                                       netip.Prefix
	Gateway                                      netip.Addr
	FirstID, LastID, Offset, FirstHost, LastHost int
	DNS, NTP                                     []netip.Addr
	Policy, Image                                string
	NDP                                          *bool
}

// Address maps an authorized VMID to its reserved IPv4 address.
func (p Profile) Address(id int) (netip.Addr, error) {
	if !p.Subnet.Addr().Is4() || p.Subnet.Bits() != 24 || p.Subnet != p.Subnet.Masked() ||
		!p.Subnet.Contains(p.Gateway) || p.FirstHost < 1 || p.LastHost > 254 ||
		p.FirstHost > p.LastHost || p.Offset < 0 || p.FirstID < 100 || p.LastID > 999999999 ||
		p.FirstID > p.LastID || p.FirstID-p.Offset != p.FirstHost || p.LastID-p.Offset != p.LastHost ||
		id < p.FirstID || id > p.LastID {
		return netip.Addr{}, errors.New("invalid slot or mapping")
	}
	g := int(p.Gateway.As4()[3])
	if g == 0 || g == 255 || g >= p.FirstHost && g <= p.LastHost {
		return netip.Addr{}, errors.New("gateway conflict")
	}
	a := p.Subnet.Addr().As4()
	host := id - p.Offset
	if host < 1 || host > 254 {
		return netip.Addr{}, errors.New("invalid host octet")
	}
	a[3] = byte(host)
	return netip.AddrFrom4(a), nil
}

// Slot checks the inverse mapping for a worker address.
func (p Profile) Slot(ip netip.Addr) (int, error) {
	if !ip.Is4() {
		return 0, errors.New("IPv4 required")
	}
	id := p.Offset + int(ip.As4()[3])
	if a, err := p.Address(id); err != nil || a != ip {
		return 0, errors.New("unallocated address")
	}
	return id, nil
}

// Prefix records one connected route observed on the configured interface.
type Prefix struct {
	Network   netip.Prefix
	Observed  time.Time
	Interface string
}

// Valid checks the route scope and age against the supplied budget.
func (p Prefix) Valid(now time.Time, ttl time.Duration) bool {
	return p.Network.Bits() == 64 && p.Network == p.Network.Masked() &&
		usableGlobal(p.Network.Addr()) &&
		!p.Observed.IsZero() && !now.Before(p.Observed) && now.Sub(p.Observed) < ttl && label.MatchString(p.Interface)
}

// EUI64 derives a modified EUI-64 address on a /64 network.
func EUI64(prefix netip.Prefix, mac net.HardwareAddr) (netip.Addr, error) {
	if !prefix.Addr().Is6() || prefix.Bits() != 64 || prefix != prefix.Masked() ||
		len(mac) != 6 || mac[0]&1 != 0 || slices.Equal(mac, make([]byte, 6)) {
		return netip.Addr{}, errors.New("invalid prefix or MAC")
	}
	a := prefix.Addr().As16()
	copy(a[8:], []byte{mac[0] ^ 2, mac[1], mac[2], 255, 254, mac[3], mac[4], mac[5]})
	return netip.AddrFrom16(a), nil
}

// Binding identifies one allocation generation and its network identities.
type Binding struct {
	Network                                                           netip.Prefix
	ProfileHash                                                       string
	ID                                                                int
	Generation, Instance, MAC, Runner, Node, Policy, Image, Interface string
	V4, Global, Local                                                 netip.Addr
}

// NewBinding generates fresh identities for one validated allocation.
func NewBinding(p Profile, id int, prefix Prefix, now time.Time, ttl time.Duration) (Binding, error) {
	ip, err := p.Address(id)
	if err != nil || prefix.Interface != p.Interface || !prefix.Valid(now, ttl) || !validVNet(p.VNet) || p.NDP == nil ||
		!digest.MatchString(p.Policy) || !digest.MatchString(p.Image) {
		return Binding{}, errors.New("profile or prefix rejected")
	}
	for _, s := range []string{p.Node, p.Pool, p.Storage, p.VNet, p.Group, p.Interface} {
		if !label.MatchString(s) {
			return Binding{}, errors.New("invalid label")
		}
	}
	for _, list := range [][]netip.Addr{p.DNS, p.NTP} {
		if len(list) == 0 || len(list) > 4 {
			return Binding{}, errors.New("missing or excessive dependencies")
		}
		for _, a := range list {
			if !a.Is4() || !a.IsGlobalUnicast() {
				return Binding{}, errors.New("invalid dependency")
			}
		}
	}
	var raw [38]byte
	rand.Read(raw[:])
	m := net.HardwareAddr(raw[:6])
	m[0] = m[0]&0xfc | 2
	g := hex.EncodeToString(raw[6:22])
	global, err := EUI64(prefix.Network, m)
	if err != nil {
		return Binding{}, err
	}
	local, err := EUI64(linkLocal, m)
	return Binding{ProfileHash: p.hash(), ID: id, Generation: g, Instance: "iid-isolated-" + hex.EncodeToString(raw[22:]),
		MAC: m.String(), Runner: fmt.Sprintf("worker-%d-%s", id, g), Node: p.Node,
		Policy: p.Policy, Image: p.Image, Interface: prefix.Interface, Network: prefix.Network, V4: ip, Global: global, Local: local}, err
}

// Sources returns the exact host prefixes allowed on the worker port.
func (b Binding) Sources() [3]string {
	return [3]string{b.V4.String() + "/32", b.Global.String() + "/128", b.Local.String() + "/128"}
}

func (b Binding) seeds(p Profile) (string, map[string]string) {
	prefix := b.Runner + "-"
	ref := p.Storage + ":snippets/" + prefix
	dns := make([]string, 0, len(p.DNS))
	for _, a := range p.DNS {
		dns = append(dns, a.String())
	}
	network := fmt.Sprintf(`version: 2
ethernets:
  worker:
    match:
      macaddress: %q
    dhcp4: false
    dhcp6: false
    accept-ra: true
    ipv6-address-generation: eui64
    ipv6-privacy: false
    ra-overrides:
      use-dns: false
      use-domains: false
    addresses: [%s/24]
    routes:
      - to: default
        via: %s
    nameservers:
      addresses: [%s]
`, b.MAC, b.V4, p.Gateway, strings.Join(dns, ", "))
	user := fmt.Sprintf(`#cloud-config
hostname: worker-%d
users: []
disable_root: true
ssh_pwauth: false
package_update: false
package_upgrade: false
package_reboot_if_required: false
write_files:
  - path: /etc/systemd/resolved.conf.d/99-worker.conf
    permissions: '0644'
    content: |
      [Resolve]
      DNS=
      FallbackDNS=
      Domains=
      LLMNR=no
      MulticastDNS=no
  - path: /etc/chrony/chrony.conf
    permissions: '0644'
    content: |
      port 0
      rtcsync
      makestep 1 3
      driftfile /var/lib/chrony/chrony.drift
`, b.ID)
	for _, a := range p.NTP {
		user += fmt.Sprintf("      server %s iburst minpoll 8 maxpoll 12\n", a)
	}
	user += "runcmd:\n  - [systemctl, restart, systemd-resolved.service]\n  - [systemctl, restart, chrony.service]\n"
	return "user=" + ref + "user.yaml,network=" + ref + "network.yaml,meta=" + ref + "meta.yaml", map[string]string{
		prefix + "user.yaml": user, prefix + "network.yaml": network, prefix + "meta.yaml": "instance-id: " + b.Instance + "\n",
	}
}

func (p Profile) hash() string {
	raw, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
