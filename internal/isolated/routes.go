package isolated

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"time"
)

type route struct {
	Netif, Destination, Gateway, Flags, Proto string
	Children                                  []json.RawMessage `json:"_children"`
}

var connected = regexp.MustCompile(`^link#[1-9][0-9]*$`)
var errRoutes = errors.New("unverified connected IPv6 route")

// ReadPrefix retains only the connected route and its local observation time.
func ReadPrefix(ctx context.Context, origin, iface, key, secret string) (Prefix, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.Fragment != "" || key == "" || secret == "" || !label.MatchString(iface) {
		return Prefix{}, errRoutes
	}
	u.Path = "/api/diagnostics/interface/get_routes"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Prefix{}, errRoutes
	}
	req.SetBasicAuth(key, secret)
	req.Header.Set("Cache-Control", "no-cache, no-store")
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return Prefix{}, errRoutes
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK || res.Header.Get("Age") != "" {
		return Prefix{}, errRoutes
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil || len(data) >= 1<<20 {
		return Prefix{}, errRoutes
	}
	return selectPrefix(data, iface, time.Now())
}

func selectPrefix(data []byte, iface string, now time.Time) (Prefix, error) {
	var table []*route
	if !label.MatchString(iface) || now.IsZero() || json.Unmarshal(data, &table) != nil {
		return Prefix{}, errRoutes
	}
	var selected netip.Prefix
	for _, r := range table {
		if r == nil || len(r.Children) != 0 {
			return Prefix{}, errRoutes
		}
		p, err := netip.ParsePrefix(r.Destination)
		if err != nil {
			if r.Netif == iface && r.Destination != "default" {
				if _, e := netip.ParseAddr(r.Destination); e != nil {
					return Prefix{}, errRoutes
				}
			}
			continue
		}
		if !p.Addr().Is6() || p.Addr().As16()[0]>>5 != 1 || p.Bits() != 64 {
			continue
		}
		if r.Netif != iface {
			continue
		}
		if selected.IsValid() || !usableGlobal(p.Addr()) || p != p.Masked() ||
			r.Proto != "ipv6" || !connected.MatchString(r.Gateway) || r.Flags != "U" {
			return Prefix{}, errRoutes
		}
		selected = p
	}
	if !selected.IsValid() {
		return Prefix{}, errRoutes
	}
	for _, r := range table {
		if r.Netif != iface {
			if p, err := netip.ParsePrefix(r.Destination); err == nil && p.Masked() == selected {
				return Prefix{}, errRoutes
			}
		}
	}
	return Prefix{Network: selected, Interface: iface, Observed: now}, nil
}

// Restrict delegated unicast to 2000::/3 and exclude documentation,
// protocol assignments, deprecated 6to4 and former 6bone space.
var excluded = []netip.Prefix{
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3ffe::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func usableGlobal(a netip.Addr) bool {
	if !a.Is6() || a.As16()[0]>>5 != 1 {
		return false
	}
	for _, block := range excluded {
		if block.Contains(a) {
			return false
		}
	}
	return true
}
