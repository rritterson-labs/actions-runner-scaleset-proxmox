package provisioner

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luthermonson/go-proxmox"
	"github.com/stretchr/testify/require"

	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/testutil/fakeproxmox"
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

func TestRunnerEnvelope(t *testing.T) {
	const fixture = `{".runner":"e30=",".credentials":"e30="}`
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	require.True(t, runnerEnvelope(enc(fixture)))
	require.True(t, runnerEnvelope(enc(`{".credentials_rsaparams":"e30=",`+fixture[1:])))
	for _, bad := range []string{fixture + "{}", `{".runner":"e30="}`, `{".runner":"e30=",` + fixture[1:], `{"../file":"e30=",` + fixture[1:], strings.Replace(fixture, "e30=", "", 1), strings.Replace(fixture, "e30=", "-123", 1), strings.Repeat(" ", 60000) + fixture} {
		require.False(t, runnerEnvelope(enc(bad)))
	}
	require.False(t, runnerEnvelope("-_"))
}

func TestSeedReadbackAndStartBudget(t *testing.T) {
	fp := fakeproxmox.New(t, fakeproxmox.Options{})
	var delayed atomic.Bool
	original := fp.Config.Handler
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/status/start") {
			delayed.Store(true)
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
			return
		}
		original.ServeHTTP(w, r)
	}))
	defer proxy.Close()
	p := newTestProvisioner(t, proxy, "pve1")
	p.cfg.RunnerGeneration = "pinned"
	p.cfg.RunnerSnippetDir = t.TempDir()
	p.cfg.Storage.Snippets = "private"
	p.cfg.Network.VLANTag = 123
	p.cfg.Network.Bridge = "vmbr0"
	fp.SeedVM("pve1", 10042, "gh-runner-test-10042", false, []string{"gh-scaleset", "gh-scaleset-owner-test-scaleset"})
	for key, value := range map[string]any{"citype": "nocloud", "ciupgrade": 0, "net0": "virtio=02:00:00:00:00:AA,bridge=vmbr0,tag=123,firewall=1"} {
		require.NoError(t, fp.SetVMConfig(10042, key, value))
	}
	vm := &VM{VMID: 10042, Node: "pve1", Name: "gh-runner-test-10042"}
	ctx := t.Context()
	require.ErrorContains(t, p.bindSeed(ctx, vm), "marker")
	require.NoError(t, os.WriteFile(filepath.Join(p.cfg.RunnerSnippetDir, ".runner-storage"), []byte("private\n"), 0600))
	require.NoError(t, p.bindSeed(ctx, vm))
	require.NoError(t, p.verifySeed(ctx, vm))
	require.Error(t, p.bindSeed(ctx, vm))
	meta := filepath.Join(p.cfg.RunnerSnippetDir, "runner-10042-meta.yaml")
	require.NoError(t, os.WriteFile(meta, []byte("instance-id: wrong\n"), 0600))
	require.Error(t, p.verifySeed(ctx, vm))
	current, err := p.getOwnedVM(ctx, vm)
	require.NoError(t, err)
	start := time.Now()
	require.Error(t, p.startInternal(ctx, current, start.Add(-DefaultStartupBudget+400*time.Millisecond)))
	require.True(t, delayed.Load())
	require.Less(t, time.Since(start), 2*time.Second)
}

func TestExternalRunnerNIC(t *testing.T) {
	p := &pmox{}
	p.cfg.Network.Bridge = "vmbr0"
	p.cfg.Network.VLANTag = 123
	var upgrade proxmox.IntOrBool
	const nic = "virtio=02:00:00:00:00:AA,bridge=vmbr0,tag=123"
	c := &proxmox.VirtualMachineConfig{CIType: "nocloud", CIUpgrade: &upgrade, Nets: map[string]string{"net0": nic}}
	_, err := p.runnerMAC(c)
	require.Error(t, err)
	p.cfg.RunnerIsolation = "external"
	for _, suffix := range []string{"", ",firewall=0", ",firewall=1", ",queues=2"} {
		c.Nets["net0"] = nic + suffix
		mac, err := p.runnerMAC(c)
		require.NoError(t, err)
		require.Equal(t, "02:00:00:00:00:aa", mac)
	}
	for _, bad := range []string{
		nic + ",trunks=1", nic + ",tag=456", nic + ",bridge=vmbr1", nic + ",firewall=0,firewall=1", nic + ",firewall=2",
		strings.Replace(nic, "vmbr0", "vmbr1", 1), strings.TrimSuffix(nic, ",tag=123"),
		strings.Replace(nic, "virtio", "e1000", 1), nic + ",virtio=02:00:00:00:00:BB",
	} {
		c.Nets["net0"] = bad
		_, err := p.runnerMAC(c)
		require.Error(t, err, bad)
	}
	c.Nets["net0"], c.Nets["net1"] = nic, nic
	_, err = p.runnerMAC(c)
	require.Error(t, err)
}

func TestExternalSnippetSlotReuse(t *testing.T) {
	p := &pmox{}
	dir := t.TempDir()
	p.cfg.RunnerSnippetDir = dir
	p.cfg.Storage.Snippets = "runner-seeds"
	marker := filepath.Join(dir, ".runner-storage")
	require.NoError(t, os.WriteFile(marker, []byte("other\n"), 0600))
	vm := &VM{VMID: 10000, InstanceID: "iid-first"}
	_, first := p.snippets(vm, "02:00:00:00:ab:01")
	require.ErrorContains(t, p.publishSeed(first), "marker")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	require.NoError(t, os.WriteFile(marker, []byte("runner-seeds\n"), 0600))
	require.NoError(t, p.publishSeed(first))
	metadata := filepath.Join(dir, "runner-10000-meta.yaml")
	old, err := os.Stat(metadata)
	require.NoError(t, err)
	vm.InstanceID = "iid-second"
	_, second := p.snippets(vm, "02:00:00:00:ab:02")
	require.NoError(t, p.publishSeed(second))
	for name, want := range second {
		path := filepath.Join(dir, name)
		fi, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0640), fi.Mode().Perm())
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, want, string(data))
		if path == metadata {
			require.False(t, os.SameFile(old, fi))
		}
	}
	entries, err = os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 4)
}

func TestRunnerFixedSources(t *testing.T) {
	p := &pmox{}
	p.cfg.RunnerDNS = []string{"1.1.1.1", "1.0.0.1"}
	p.cfg.RunnerNTP = []string{"129.6.15.28", "132.163.97.1", "132.163.96.1"}
	vm := &VM{VMID: 10000, InstanceID: "iid-test"}
	_, files := p.snippets(vm, "02:00:00:00:ab:01")
	for _, kind := range []string{"user", "network"} {
		data, err := os.ReadFile("testdata/fixed-" + kind + ".yaml")
		require.NoError(t, err)
		require.Equal(t, string(data), files["runner-10000-"+kind+".yaml"])
	}
	p.cfg.RunnerDNS = []string{"192.0.2.1"}
	p.cfg.RunnerNTP = []string{"192.0.2.2"}
	_, other := p.snippets(vm, "02:00:00:00:ab:02")
	require.Contains(t, other["runner-10000-network.yaml"], "addresses: [192.0.2.1]")
	require.Contains(t, other["runner-10000-user.yaml"], "server 192.0.2.2 iburst")
	require.NotContains(t, other["runner-10000-user.yaml"], "129.6.15.28")
	require.Equal(t, files["runner-10000-meta.yaml"], other["runner-10000-meta.yaml"])
}

func TestCloneRejectsReusedTemplateID(t *testing.T) {
	t.Parallel()
	fp := fakeproxmox.New(t, fakeproxmox.Options{})
	p := newTestProvisioner(t, fp.Server, "pve1")
	require.NoError(t, p.discoverTemplateNode(t.Context()))
	fp.SeedVM("pve1", 9000, "replacement", false, nil)
	before := fp.Snapshot()
	_, err := p.Clone(t.Context(), CloneOptions{
		NewVMID: 10000, Name: "gh-runner-test-10000", Node: "pve1", Linked: true,
	})
	require.ErrorIs(t, err, ErrTemplateNotFound)
	require.Equal(t, before, fp.Snapshot())
}
