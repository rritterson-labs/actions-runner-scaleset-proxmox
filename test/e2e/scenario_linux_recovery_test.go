//go:build e2e

package e2e

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// After a crash the process has no durable proof of a guest's lease.
// Even a worker with valid tags and a busy registration must block startup.
func TestLinuxRecovery(t *testing.T) {
	for _, scenario := range []string{"idle", "busy", "foreign_stopped"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			var o Options
			if scenario == "busy" {
				o = identityInheritedJob(t)
			} else {
				o = identityRecoveryOptions(t)
			}
			o.MaxAllocatedWorkers = 1
			o.RunnerGeneration = strings.Repeat("b", 40) + "-123-1"
			o.RunnerSnippetDir = t.TempDir()
			o.FirewallEnabled = false
			o.ResourcePool = "CI-Workers"
			o.RunnerIsolation = "external"
			p, gh := o.FakeProxmox, o.FakeGitHub
			if scenario == "foreign_stopped" {
				p.SeedVM("pve1", 10000, "unrelated", false, nil)
			}
			before := p.Snapshot()
			var scans, sessions, mutations atomic.Int32
			pve := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/nodes/pve1/qemu") {
					scans.Add(1)
				}
				if r.Method != http.MethodGet {
					mutations.Add(1)
				}
				p.Config.Handler.ServeHTTP(w, r)
			}))
			t.Cleanup(pve.Close)
			p.URL = pve.URL
			github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/sessions") {
					sessions.Add(1)
				}
				gh.Config.Handler.ServeHTTP(w, r)
			}))
			t.Cleanup(github.Close)
			gh.URL = github.URL
			if scenario == "idle" {
				Start(t, o).Stop(t)
				Start(t, o).Stop(t)
				require.Equal(t, int32(2), sessions.Load())
			} else {
				h := startWithoutWaiting(t, o)
				// Observe multiple adoption attempts, not just a slow startup.
				require.Eventually(t, func() bool { return scans.Load() >= 2 }, 15*time.Second, 50*time.Millisecond)
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, h.ObsURL+"/readyz", nil)
				require.NoError(t, err)
				resp, err := http.DefaultClient.Do(req)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
				h.Stop(t)
				require.Zero(t, sessions.Load())
			}
			require.Equal(t, before, p.Snapshot())
			require.Zero(t, mutations.Load())
			require.Empty(t, gh.RunnerDeletions())
			require.Zero(t, gh.JITMintCount())
		})
	}
}
