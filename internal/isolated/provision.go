package isolated

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
)

// fixedPlan is the only source of worker mutations for an eventual PVE
// transport. It has no URL, command, file, rule or free-form options input.
// All data is nonsecret. Never record JIT in a plan.
type fixedPlan struct {
	clone, configure, start, connect, disconnect, stop, destroy Change
}

var generationID = regexp.MustCompile("^[0-9a-f]{32}$")

func planWorker(r Record, n Placement) (fixedPlan, error) {
	b, p := r.Binding, n.Profile
	if !n.Qualified || n.Template != r.Template || r.Template < 100 || r.Template > 999999999 ||
		r.Template >= p.FirstID && r.Template <= p.LastID || !label.MatchString(p.Pool) ||
		!label.MatchString(p.Storage) || !label.MatchString(p.VNet) || !label.MatchString(p.Node) ||
		!generationID.MatchString(b.Generation) || b.Runner != fmt.Sprintf("worker-%d-%s", b.ID, b.Generation) ||
		!validVNet(p.VNet) || b.ProfileHash != p.hash() {
		return fixedPlan{}, ErrBlocked
	}
	mac, err := net.ParseMAC(b.MAC)
	if err != nil || mac.String() != b.MAC || len(mac) != 6 || mac[0]&3 != 2 {
		return fixedPlan{}, ErrBlocked
	}
	global, err := EUI64(r.Prefix.Network, mac)
	if err != nil || b.Global != global || b.Network != r.Prefix.Network || b.Interface != r.Prefix.Interface || b.Interface != p.Interface {
		return fixedPlan{}, ErrBlocked
	}
	local, err := EUI64(linkLocal, mac)
	if err != nil || b.Local != local {
		return fixedPlan{}, ErrBlocked
	}
	ref, _, err := r.Render(p)
	if err != nil || ref != r.SeedRef {
		return fixedPlan{}, ErrBlocked
	}
	base := "/nodes/" + p.Node + "/qemu/"
	id := strconv.Itoa(b.ID)
	vm := base + id
	nic := fmt.Sprintf("virtio=%s,bridge=%s,firewall=1", b.MAC, p.VNet)
	down := nic + ",link_down=1"
	return fixedPlan{
		clone: Change{"POST", base + strconv.Itoa(n.Template) + "/clone", map[string]string{
			"newid": id, "full": "0", "pool": p.Pool, "name": b.Runner,
			"description": "worker-generation=" + b.Generation,
		}},
		configure: Change{"PUT", vm + "/config", map[string]string{
			"net0": down, "onboot": "0", "citype": "nocloud", "ciupgrade": "0", "cicustom": ref,
		}},
		start:      Change{"POST", vm + "/status/start", nil},
		connect:    Change{"PUT", vm + "/config", map[string]string{"net0": nic + ",link_down=0"}},
		disconnect: Change{"PUT", vm + "/config", map[string]string{"net0": down}},
		stop:       Change{"POST", vm + "/status/stop", nil},
		destroy:    Change{"DELETE", vm, nil},
	}, nil
}
