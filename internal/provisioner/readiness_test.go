package provisioner

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/luthermonson/go-proxmox"
	"github.com/stretchr/testify/require"
)

func TestReadinessProtocol(t *testing.T) {
	const boot = "06c57cfb-38fc-4500-a180-d15853bfc3b8"
	const valid = `{"version":1,"instance_id":"iid-test","boot_id":"` + boot + `","generation":"gen","state":"ready"}`
	parse := func(s string) (string, error) { return parseReport(s, "iid-test", "gen") }
	got, err := parse(valid + "\n")
	require.NoError(t, err)
	require.Equal(t, boot, got)
	got, err = parse(strings.NewReplacer("ready", "starting", "iid-test", "").Replace(valid))
	require.NoError(t, err)
	require.Empty(t, got)
	for _, s := range []string{
		valid + "{}", valid + " extra", valid + strings.Repeat(" ", 4096), valid[:len(valid)-1], "\xff" + valid,
		`{"state":"failed",` + valid[1:], `{"other":1,` + valid[1:],
		strings.Replace(valid, "version", "Version", 1), strings.Replace(valid, ":1", ":2", 1),
		strings.Replace(valid, "ready", "spent", 1), strings.Replace(valid, "ready", "failed", 1),
		strings.Replace(valid, boot, "malformed", 1), strings.Replace(valid, "iid-test", "", 1),
		strings.Replace(valid, `"iid-test"`, "null", 1), strings.Replace(valid, `"gen"`, `"other"`, 1),
	} {
		_, err = parse(s)
		require.ErrorIs(t, err, errReport)
	}
}

func TestAdmissionNeverRestartsDeadline(t *testing.T) {
	p := &pmox{}
	p.cfg.RunnerGeneration = "pinned"
	vm := &VM{InstanceID: "iid-test", startedAt: time.Now().Add(-time.Minute)}
	require.ErrorIs(t, p.WaitReady(t.Context(), vm, time.Second), context.DeadlineExceeded)
	require.ErrorIs(t, p.RecheckReady(t.Context(), vm), errReport)
	require.Empty(t, vm.BootID)
}

func TestRunnerNIC(t *testing.T) {
	p := &pmox{}
	p.cfg.Network.Bridge = "vmbr0"
	p.cfg.Network.VLANTag = 123
	var upgrade proxmox.IntOrBool
	const nic = "virtio=02:00:00:00:00:AA,bridge=vmbr0,tag=123,firewall=1"
	c := &proxmox.VirtualMachineConfig{CIType: "nocloud", CIUpgrade: &upgrade, Nets: map[string]string{"net0": nic}}
	mac, err := p.runnerMAC(c)
	require.NoError(t, err)
	require.Equal(t, "02:00:00:00:00:aa", mac)
	for _, bad := range []string{"", nic + ",trunks=10", strings.Replace(nic, "tag=123", "tag=1", 1), strings.Replace(nic, "firewall=1", "firewall=0", 1), strings.Replace(nic, "vmbr0", "vmbr1", 1)} {
		c.Nets["net0"] = bad
		_, err = p.runnerMAC(c)
		require.Error(t, err)
	}
	c.Nets["net0"] = nic
	c.Nets["net1"] = nic
	_, err = p.runnerMAC(c)
	require.Error(t, err)
}
