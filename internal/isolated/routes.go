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

// ReadPrefix requires a separate, fresh advertisement observation. A routing
// table alone cannot certify the age or revision of a router advertisement.
func ReadPrefix(ctx context.Context, origin, iface, key, secret string, ad Prefix, ttl time.Duration) (Prefix, error) {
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
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Age") != "" {
		return Prefix{}, errRoutes
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil || len(data) >= 1<<20 {
		return Prefix{}, errRoutes
	}
	return selectPrefix(data, iface, ad, time.Now(), ttl)
}

func selectPrefix(data []byte, iface string, ad Prefix, now time.Time, ttl time.Duration) (Prefix, error) {
	var table []route
	if !ad.Valid(now, ttl) || json.Unmarshal(data, &table) != nil {
		return Prefix{}, errRoutes
	}
	count := 0
	for _, r := range table {
		if len(r.Children) != 0 {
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
			if p.Masked() == ad.Network {
				return Prefix{}, errRoutes
			}
			continue
		}
		if r.Proto != "inet6" || !connected.MatchString(r.Gateway) || r.Flags != "U" || ad.Network != p {
			return Prefix{}, errRoutes
		}
		count++
	}
	if count != 1 {
		return Prefix{}, errRoutes
	}
	return ad, nil
}
