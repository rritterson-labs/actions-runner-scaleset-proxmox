package isolated

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Egress specifies the dependencies for inert or live readiness checks.
type Egress struct {
	Lookup, Proxy, Trust string
	Checks               []string
}

var hostname = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,251}$`)

func (p Egress) valid(live bool) bool {
	if !hostname.MatchString(p.Lookup) {
		return false
	}
	if !live {
		return p.Proxy == "" && len(p.Checks) == 0 && p.Trust == ""
	}
	u, err := url.Parse(p.Proxy)
	if err != nil || u.User != nil || !hostname.MatchString(u.Hostname()) ||
		(u.Scheme != "https" && u.Scheme != "http") || p.Proxy != u.Scheme+"://"+u.Host ||
		!digest.MatchString(p.Trust) || len(p.Checks) == 0 || len(p.Checks) > 3 {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != u.Port() {
		return false
	}
	for _, h := range p.Checks {
		if !hostname.MatchString(h) {
			return false
		}
	}
	return true
}

// Render produces nonsecret NoCloud data, including the isolated listener's
// operational checks. Proxy credentials, private keys and JIT are forbidden.
func (r Record) Render(p Profile) (string, map[string]string, error) {
	b := r.Binding
	if b.ProfileHash != p.hash() || !p.Egress.valid(r.Live) || b.Policy != p.Policy || b.Node != p.Node || b.Image != p.Image {
		return "", nil, ErrBlocked
	}
	addr, err := p.Address(b.ID)
	if err != nil || addr != b.V4 {
		return "", nil, ErrBlocked
	}
	ref, files := b.seeds(p)
	buf, err := json.Marshal(map[string]any{
		"instance": b.Instance, "mac": b.MAC, "addresses": []string{b.V4.String(), b.Global.String(), b.Local.String()},
		"gateway": p.Gateway, "dns": p.DNS, "ntp": p.NTP, "live": r.Live, "lookup": p.Egress.Lookup,
		"proxy": p.Egress.Proxy, "trust": p.Egress.Trust, "checks": p.Egress.Checks,
	})
	if err != nil {
		return "", nil, err
	}
	key := b.Runner + "-user.yaml"
	files[key] = strings.Replace(files[key], "write_files:\n", "write_files:\n  - path: /etc/runner-network.json\n    permissions: '0644'\n    content: |\n      "+string(buf)+"\n", 1)
	return ref, files, nil
}

// Readiness holds guest diagnostics for a single boot.
type Readiness struct {
	Generation, Image, Instance, Boot                                    string
	Sources                                                              [3]string
	CloudInit, DNS, Time, Account, NoInfrastructureAccess, PristineInbox bool
}

// Check validates guest state against the expected generation and boot.
func (q Readiness) Check(b Binding, boot string) error {
	switch {
	case q.Generation != b.Generation || q.Image != b.Image || q.Instance != b.Instance || q.Boot == "" || q.Boot != boot:
		return errors.New("image.identity")
	case !q.CloudInit:
		return errors.New("image.nocloud")
	case q.Sources != b.Sources():
		return errors.New("network.sources")
	case !q.DNS:
		return errors.New("network.dns")
	case !q.Time:
		return errors.New("network.clock")
	case !q.Account || !q.NoInfrastructureAccess || !q.PristineInbox:
		return errors.New("image.privileges-or-inbox")
	}
	return nil
}
