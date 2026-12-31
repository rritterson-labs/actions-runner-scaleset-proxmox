//go:build e2e

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/testutil/fakegithub"
)

// Exercise the real app and both HTTP clients, reading the generated seed
// and simulating a guest agent with a non-registering JIT fixture.
func TestLinuxReadiness(t *testing.T) {
	results := map[string]string{
		"success": "succeeded", "external_success": "succeeded",
		"external_failure": "failed", "external_cancel": "canceled", "external_timeout": "timed_out",
	}
	for _, fault := range []string{
		"success", "external_success", "external_failure", "external_cancel", "external_timeout",
		"external_storage_lost", "external_never_ready", "external_stop_booting", "external_withdraw",
		"external_pool_denied", "external_vlan", "external_denied", "external_drift",
		"external_seed", "seed", "spent", "before_mint", "before_write", "seed_changed",
		"lost_ack", "invalid_jit", "truncated", "wrong_instance", "generation",
	} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			o := identityRecoveryOptions(t)
			o.MaxAllocatedWorkers = 1
			external := strings.HasPrefix(fault, "external_")
			result, completes := results[fault]
			if fault == "external_never_ready" && testing.Short() {
				t.Skip("exercises the full 90-second admission deadline")
			}
			nic := "virtio=02:00:00:00:AB:01,bridge=vmbr0,tag=123"
			if external {
				o.FirewallEnabled = false
				o.RunnerIsolation = "external"
				o.ResourcePool = "CI-Workers"
				if fault == "external_vlan" {
					nic = strings.Replace(nic, "tag=123", "tag=124", 1)
				}
			}
			const fixture = `{".runner":"e30=",".credentials":"e30="}`
			if fault != "invalid_jit" {
				o.FakeGitHub = fakegithub.New(t, fakegithub.Options{ScaleSet: fakegithub.ScaleSetOptions{Name: identitySetName, Labels: []string{"self-hosted", "linux", "x64", "e2e"}}, JITFixture: fixture})
			}
			o.RunnerGeneration = strings.Repeat("b", 40) + "-123-1"
			o.RunnerSnippetDir = t.TempDir()
			if fault != "seed" && fault != "external_seed" {
				require.NoError(t, os.WriteFile(filepath.Join(o.RunnerSnippetDir, ".runner-storage"), []byte("local\n"), 0600))
			}
			for k, v := range map[string]any{"net0": nic, "citype": "nocloud", "ciupgrade": 0} {
				require.NoError(t, o.FakeProxmox.SetVMConfig(9000, k, v))
			}
			var unavailable, denied atomic.Bool
			p, gh := o.FakeProxmox, o.FakeGitHub
			var probes, writes, renames, starts, deletes atomic.Int32
			var started, deleted atomic.Int64
			original := p.Config.Handler
			proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := r.URL.Path
				if external && strings.Contains(path, "/firewall") {
					t.Error("unexpected firewall API request with external isolation")
				}
				switch {
				case strings.HasSuffix(path, "/clone") && deletes.Load() > 0:
					// Test one allocation. A still-pending job can legitimately
					// request another clone after the first has been deleted.
					http.Error(w, "fixture exhausted", http.StatusConflict)
					return
				case strings.HasSuffix(path, "/clone"):
					assertClonePool(t, r, o.ResourcePool)
					if fault == "external_pool_denied" {
						gh.SetStatistics(fakegithub.Statistics{})
						denied.Store(true)
						http.Error(w, "pool allocation denied", http.StatusForbidden)
						return
					}
				case fault == "external_denied" && r.Method == http.MethodPut && strings.HasSuffix(path, "/qemu/10000/config"):
					denied.Store(true)
					http.Error(w, "cloud-init change denied", http.StatusForbidden)
					return
				case strings.HasSuffix(path, "/status/start"):
					if external {
						found := false
						for _, vm := range p.Snapshot() {
							if vm.VMID == 10000 {
								found = true
								if vm.Config["net0"] != nic || vm.Running {
									t.Error("unexpected change to inherited access port or VM state")
								}
							}
						}
						if !found {
							t.Error("missing worker before start")
						}
					}
					data, err := os.ReadFile(filepath.Join(o.RunnerSnippetDir, "runner-10000-network.yaml"))
					if err != nil || !strings.Contains(string(data), "02:00:00:00:ab:01") {
						t.Error("start before MAC-matched seed binding")
					}
					user, readErr := os.ReadFile(filepath.Join(o.RunnerSnippetDir, "runner-10000-user.yaml"))
					if readErr != nil || strings.Contains(string(data), "addresses: [1.1.1.1, 1.0.0.1]") != external || strings.Contains(string(user), "server 132.163.96.1 iburst") != external {
						t.Error("incorrect runner DNS or time settings before boot")
					}
					started.Store(time.Now().UnixMilli())
					starts.Add(1)
				case strings.HasSuffix(path, "/agent/exec"):
					var req struct {
						Command []string `json:"command"`
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						t.Error(err)
					}
					if slices.Equal(req.Command, []string{"/usr/local/libexec/runner-ready", "--json"}) {
						if completes && !unavailable.Swap(true) {
							http.Error(w, "agent not running", 500)
							return
						}
						probes.Add(1)
						_, _ = w.Write([]byte(`{"data":{"pid":123}}`))
						return
					}
					if !slices.Equal(req.Command, []string{"mv", "/opt/actions-runner/jitconfig.env.tmp", "/opt/actions-runner/jitconfig.env"}) {
						t.Error("unexpected command")
					}
					renames.Add(1)
					_, _ = w.Write([]byte(`{"data":{"pid":4242}}`))
					return
				case strings.HasSuffix(path, "/agent/exec-status") && r.URL.Query().Get("pid") == "123":
					n := probes.Load()
					data, err := os.ReadFile(filepath.Join(o.RunnerSnippetDir, "runner-10000-meta.yaml"))
					if err != nil {
						t.Error(err)
					}
					id := strings.TrimSpace(strings.TrimPrefix(string(data), "instance-id: "))
					state, boot, instance, gen := "ready", "06c57cfb-38fc-4500-a180-d15853bfc3b8", id, o.RunnerGeneration
					if n <= 3 && gh.JITMintCount() != 0 {
						t.Error("premature mint")
					}
					if n == 1 || fault == "external_never_ready" {
						state = "starting"
						instance = ""
						boot = "16c57cfb-38fc-4500-a180-d15853bfc3b8"
					}
					if fault == "wrong_instance" {
						instance = "iid-other"
					}
					if fault == "spent" && n == 2 {
						state = "spent"
					}
					if fault == "generation" {
						gen += "1"
					}
					if fault == "before_mint" && n == 3 {
						state = "starting"
					}
					if fault == "external_drift" && n == 4 {
						if err := p.SetVMConfig(10000, "net0", nic+",trunks=200"); err != nil {
							t.Error(err)
						}
					}
					if fault == "external_storage_lost" && n == 4 {
						if err := os.Remove(filepath.Join(o.RunnerSnippetDir, ".runner-storage")); err != nil {
							t.Error(err)
						}
					}
					if fault == "seed_changed" && n == 4 {
						if err := p.SetVMConfig(10000, "cicustom", "meta=other:snippets/unrelated.yaml"); err != nil {
							t.Error(err)
						}
					}
					if fault == "before_write" && n == 4 {
						boot = "26c57cfb-38fc-4500-a180-d15853bfc3b8"
					}
					report := fmt.Sprintf(`{"version":1,"state":"%s","instance_id":"%s","boot_id":"%s","generation":"%s"}`, state, instance, boot, gen)
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"exited": true, "exitcode": 0, "out-data": report, "out-truncated": fault == "truncated"}})
					return
				case strings.HasSuffix(path, "/agent/exec-status") && fault == "lost_ack":
					http.Error(w, "agent disappeared", 500)
					return
				case strings.HasSuffix(path, "/agent/file-write"):
					if probes.Load() != 4 || gh.JITMintCount() != 1 {
						t.Error("premature write")
					}
					var body struct{ File, Content string }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.File != "/opt/actions-runner/jitconfig.env.tmp" || body.Content != "JIT_CONFIG='"+base64.StdEncoding.EncodeToString([]byte(fixture))+"'\n" {
						t.Error("incompatible delivery envelope")
					}
					writes.Add(1)
				case strings.HasSuffix(path, "/qemu/10000") && r.Method == "DELETE":
					gh.SetStatistics(fakegithub.Statistics{})
					deleted.Store(time.Now().UnixMilli())
					deletes.Add(1)
				}
				original.ServeHTTP(w, r)
			}))
			t.Cleanup(proxy.Close)
			p.URL = proxy.URL
			gh.SetStatistics(fakegithub.Statistics{TotalAssignedJobs: 1})
			h := Start(t, o)
			if fault == "external_stop_booting" || fault == "external_withdraw" {
				require.Eventually(t, func() bool { return probes.Load() > 0 }, 20*time.Second, 20*time.Millisecond)
				if fault == "external_stop_booting" {
					// Stop the process between the starting and ready reports.
					h.Stop(t)
				} else {
					// The job was canceled before GitHub assigned a runner.
					gh.SetStatistics(fakegithub.Statistics{})
					require.NoError(t, gh.PostJobResult("", 0, "canceled"))
					require.Eventually(t, func() bool { return len(p.Snapshot()) == 1 }, 20*time.Second, 50*time.Millisecond)
				}
				require.Len(t, p.Snapshot(), 1)
				require.Equal(t, int32(1), starts.Load())
				require.Equal(t, int32(1), deletes.Load())
				require.Zero(t, gh.JITMintCount())
				require.Zero(t, writes.Load())
				require.Zero(t, renames.Load())
				return
			}
			if fault == "external_pool_denied" {
				require.Eventually(t, denied.Load, 20*time.Second, 100*time.Millisecond)
				h.Stop(t)
				require.Len(t, p.Snapshot(), 1)
				require.Zero(t, starts.Load())
				require.Zero(t, deletes.Load())
				require.Zero(t, gh.JITMintCount())
				require.Zero(t, writes.Load())
				return
			}
			if completes {
				require.Eventually(t, func() bool { return renames.Load() == 1 }, 30*time.Second, 100*time.Millisecond)
				require.Equal(t, int32(1), writes.Load())
				require.Equal(t, int32(4), probes.Load())
				require.Equal(t, 1, gh.JITMintCount())
				_, name := awaitAssignedVM(t, h, identitySetName)
				jit, ok := gh.JITMintIDForRunner(name)
				require.True(t, ok)
				gh.SetRunner(fakegithub.Runner{ID: int64(jit), Name: name, Status: "online", Busy: true})
				require.NoError(t, gh.PostJobStarted(name, jit))
				identityAwaitRunning(t, h)
				gh.SetStatistics(fakegithub.Statistics{})
				require.NoError(t, gh.PostJobResult(name, jit, result))
				require.Eventually(t, func() bool { return len(p.Snapshot()) == 1 && slices.Contains(gh.RunnerDeletions(), int64(jit)) }, 25*time.Second, 100*time.Millisecond)
				require.Equal(t, 1, gh.JITMintCount())
				return
			}
			limit := 30 * time.Second
			if fault == "external_never_ready" {
				limit = 115 * time.Second
			}
			require.Eventually(t, func() bool { return deletes.Load() > 0 && len(p.Snapshot()) == 1 }, limit, 100*time.Millisecond)
			if fault == "external_never_ready" {
				elapsed := time.Duration(deleted.Load()-started.Load()) * time.Millisecond
				// Include the API's start and shutdown tasks, plus polling jitter.
				require.GreaterOrEqual(t, elapsed, 89*time.Second)
				require.Less(t, elapsed, 105*time.Second)
				require.Greater(t, probes.Load(), int32(1))
				t.Logf("unready guest retired after %s without registration", elapsed)
			}
			require.Equal(t, fault == "external_denied", denied.Load())
			if fault == "seed" || fault == "external_vlan" || fault == "external_seed" || fault == "external_denied" {
				require.Zero(t, starts.Load())
			} else {
				require.Equal(t, int32(1), starts.Load())
			}
			if fault == "external_storage_lost" || fault == "external_drift" || fault == "before_write" || fault == "seed_changed" || fault == "invalid_jit" || fault == "lost_ack" {
				require.Equal(t, 1, gh.JITMintCount())
				require.Contains(t, gh.RunnerDeletions(), int64(firstJITRunnerID))
			} else {
				require.Zero(t, gh.JITMintCount())
			}
			if fault == "lost_ack" {
				require.Equal(t, int32(1), writes.Load())
				require.Equal(t, int32(1), renames.Load())
				return
			}
			require.Zero(t, writes.Load())
			require.Zero(t, renames.Load())
		})
	}
}
