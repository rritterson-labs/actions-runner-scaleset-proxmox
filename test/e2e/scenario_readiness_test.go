//go:build e2e

package e2e

import (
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

// Exercise the real app and both HTTP clients. Only the generated seed and
// readiness command are scripted. The normal fake handles the rename.
func TestLinuxReadiness(t *testing.T) {
	for _, fault := range []string{"success", "seed", "spent", "before_mint", "before_write", "truncated", "wrong_instance", "generation"} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			o := identityRecoveryOptions(t)
			o.MaxAllocatedWorkers = 1
			o.RunnerGeneration = strings.Repeat("b", 40) + "-123-1"
			o.RunnerSnippetDir = t.TempDir()
			if fault != "seed" {
				require.NoError(t, os.WriteFile(filepath.Join(o.RunnerSnippetDir, ".runner-storage"), []byte("local\n"), 0600))
			}
			for k, v := range map[string]any{"net0": "virtio=02:00:00:00:AB:01,bridge=vmbr0,tag=123", "citype": "nocloud", "ciupgrade": 0} {
				require.NoError(t, o.FakeProxmox.SetVMConfig(9000, k, v))
			}
			var unavailable atomic.Bool
			p, gh := o.FakeProxmox, o.FakeGitHub
			var probes, writes, renames, starts, deletes atomic.Int32
			original := p.Config.Handler
			proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := r.URL.Path
				switch {
				case strings.HasSuffix(path, "/status/start"):
					data, err := os.ReadFile(filepath.Join(o.RunnerSnippetDir, "runner-10000-network.yaml"))
					if err != nil || !strings.Contains(string(data), "02:00:00:00:ab:01") {
						t.Error("start before MAC-matched seed binding")
					}
					starts.Add(1)
				case strings.HasSuffix(path, "/agent/exec"):
					var req struct {
						Command []string `json:"command"`
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						t.Error(err)
					}
					if slices.Equal(req.Command, []string{"/usr/local/libexec/runner-ready", "--json"}) {
						if fault == "success" && !unavailable.Swap(true) {
							http.Error(w, "agent not running", 500)
							return
						}
						probes.Add(1)
						_, _ = w.Write([]byte(`{"data":{"pid":123}}`))
						return
					}
					if len(req.Command) != 3 || req.Command[0] != "mv" {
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
					if n == 1 {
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
					if fault == "before_write" && n == 4 {
						boot = "26c57cfb-38fc-4500-a180-d15853bfc3b8"
					}
					report := fmt.Sprintf(`{"version":1,"state":"%s","instance_id":"%s","boot_id":"%s","generation":"%s"}`, state, instance, boot, gen)
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"exited": true, "exitcode": 0, "out-data": report, "out-truncated": fault == "truncated"}})
					return
				case strings.HasSuffix(path, "/agent/file-write"):
					if probes.Load() != 4 || gh.JITMintCount() != 1 {
						t.Error("premature write")
					}
					writes.Add(1)
				case strings.HasSuffix(path, "/qemu/10000") && r.Method == "DELETE":
					deletes.Add(1)
				}
				original.ServeHTTP(w, r)
			}))
			t.Cleanup(proxy.Close)
			p.URL = proxy.URL
			gh.SetStatistics(fakegithub.Statistics{TotalAssignedJobs: 1})
			Start(t, o)
			if fault == "success" {
				require.Eventually(t, func() bool { return renames.Load() == 1 }, 30*time.Second, 100*time.Millisecond)
				require.Equal(t, int32(1), writes.Load())
				require.Equal(t, int32(4), probes.Load())
				require.Equal(t, 1, gh.JITMintCount())
				return
			}
			require.Eventually(t, func() bool { return deletes.Load() > 0 && len(p.Snapshot()) == 1 }, 30*time.Second, 100*time.Millisecond)
			if fault == "seed" {
				require.Zero(t, starts.Load())
			} else {
				require.Equal(t, int32(1), starts.Load())
			}
			if fault == "before_write" {
				require.Equal(t, 1, gh.JITMintCount())
				require.Contains(t, gh.RunnerDeletions(), int64(firstJITRunnerID))
			} else {
				require.Zero(t, gh.JITMintCount())
			}
			require.Zero(t, writes.Load())
			require.Zero(t, renames.Load())
		})
	}
}
