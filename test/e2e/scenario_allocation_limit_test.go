//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/tags"
	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/testutil/fakegithub"
)

// Two 8 GiB workers fit after the 4 GiB reserve. Keep the same node,
// one concurrent job and zero standbys in all runs.
func TestWorkerAllocationCeiling(t *testing.T) {
	for _, tc := range []struct {
		name   string
		limit  int
		orphan bool
	}{
		{name: "uncapped_control"},
		{name: "one_worker", limit: 1},
		{name: "inventory_only", limit: 1, orphan: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var o Options
			if tc.orphan {
				o = identityRecoveryOptions(t)
			} else {
				o = identityInheritedJob(t)
			}
			o.MaxAllocatedWorkers = tc.limit
			o.ResourcePool = "replacement-workers"
			o.Capacity = &CapacitySpec{ReserveMemoryMB: 4096}
			p, gh := o.FakeProxmox, o.FakeGitHub
			p.SetNodeCapacity("pve1", 20<<30, 8)

			// Hold both the DELETE itself and subsequent task confirmation.
			// The fake removes the VM from inventory as soon as it accepts DELETE.
			deleting, confirming := make(chan struct{}, 1), make(chan struct{}, 1)
			accept, finish := make(chan struct{}), make(chan struct{})
			allowDelete := sync.OnceFunc(func() { close(accept) })
			allowConfirmation := sync.OnceFunc(func() { close(finish) })
			var clones atomic.Int32
			var confirmed, earlyClone, delivered atomic.Bool
			original := p.Config.Handler
			proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := r.URL.Path
				switch {
				case r.Method == http.MethodDelete && strings.HasSuffix(path, "/qemu/10000"):
					select {
					case deleting <- struct{}{}:
					default:
					}
					select {
					case <-accept:
					case <-r.Context().Done():
						return
					}
				case strings.Contains(path, ":qmdestroy:10000:") && strings.HasSuffix(path, "/status"):
					select {
					case confirming <- struct{}{}:
					default:
					}
					select {
					case <-finish:
					case <-r.Context().Done():
						return
					}
					// Record the task result before forwarding the response, so the
					// clone assertion observes the server's actual completion event.
					result := httptest.NewRecorder()
					original.ServeHTTP(result, r)
					var status struct {
						Data struct {
							ExitStatus string `json:"exitstatus"`
						} `json:"data"`
					}
					if err := json.Unmarshal(result.Body.Bytes(), &status); err != nil {
						t.Error(err)
					}
					if status.Data.ExitStatus == "OK" {
						confirmed.Store(true)
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(result.Code)
					_, _ = w.Write(result.Body.Bytes())
					return
				case strings.HasSuffix(path, "/clone"):
					assertClonePool(t, r, o.ResourcePool)
					if !confirmed.Load() {
						earlyClone.Store(true)
					}
					clones.Add(1)
				case strings.HasSuffix(path, "/agent/exec-status"):
					delivered.Store(true)
				}
				original.ServeHTTP(w, r)
			}))
			t.Cleanup(proxy.Close)
			p.URL = proxy.URL
			defer allowDelete()
			defer allowConfirmation()
			h := Start(t, o)
			// Statistics are delivered with the next GitHub message.
			requestReplacement := func() {
				gh.SetStatistics(fakegithub.Statistics{TotalAssignedJobs: 1})
				require.NoError(t, gh.PostJobCompleted(identityLiveName, identityLiveID))
			}
			if tc.orphan {
				// Appears after startup without a pool row. Wait for the orphan
				// sweep to initiate deletion before introducing demand.
				owner, err := tags.OwnerTag(identitySetName)
				require.NoError(t, err)
				p.SeedVM("pve1", 10000, identityLiveName, false, []string{tags.Marker, owner, tags.ProfileTag("linux")})
			} else {
				identityAwaitRunning(t, h)
				requestReplacement()
			}
			select {
			case <-deleting:
			case <-time.After(20 * time.Second):
				t.Fatal("no worker DELETE")
			}

			if tc.orphan {
				requestReplacement()
			}
			// Require new admission attempts at each gate. Silence is not proof.
			verifyDeferred := func() {
				t.Helper()
				deferred := func() float64 { return h.MetricValue(t, "scaleset_clone_deferred_allocation_total") }
				before := deferred()
				require.Eventually(t, func() bool { return deferred() >= before+2 }, 10*time.Second, 50*time.Millisecond)
				require.Zero(t, clones.Load())
				require.Zero(t, gh.JITMintCount())
			}
			if tc.limit == 1 {
				verifyDeferred()
				require.Len(t, p.Snapshot(), 2)
			} else {
				require.Eventually(t, func() bool { return len(p.Snapshot()) == 3 }, 15*time.Second, 50*time.Millisecond)
				require.Equal(t, int32(1), clones.Load())
			}
			vms := p.Snapshot()
			require.Equal(t, 10000, vms[1].VMID)
			require.False(t, vms[1].Running)
			t.Logf("DELETE held: %d allocated workers, %d replacement clone requests", len(vms)-1, clones.Load())
			allowDelete()
			select {
			case <-confirming:
			case <-time.After(15 * time.Second):
				t.Fatal("no destroy task status poll")
			}
			if tc.limit == 1 {
				require.Len(t, p.Snapshot(), 1)
				verifyDeferred()
				t.Log("old VM absent, destroy task unconfirmed: zero replacement clone requests")
			}
			allowConfirmation()
			require.Eventually(t, func() bool {
				return delivered.Load() && gh.JITMintCount() == 1 && (tc.orphan || slices.Contains(gh.RunnerDeletions(), int64(identityLiveID)))
			}, 30*time.Second, 100*time.Millisecond)
			require.True(t, confirmed.Load())
			require.Equal(t, tc.limit == 0, earlyClone.Load())
			id, name := awaitAssignedVM(t, h, identitySetName)
			require.NotEqual(t, 10000, id)
			jit, ok := gh.JITMintIDForRunner(name)
			require.True(t, ok)
			gh.SetRunner(fakegithub.Runner{ID: int64(jit), Name: name, Status: "online", Busy: true})
			require.NoError(t, gh.PostJobStarted(name, jit))
			identityAwaitRunning(t, h)
			gh.SetStatistics(fakegithub.Statistics{})
			require.NoError(t, gh.PostJobCompleted(name, jit))
			require.Eventually(t, func() bool { return len(p.Snapshot()) == 1 && slices.Contains(gh.RunnerDeletions(), int64(jit)) }, 25*time.Second, 100*time.Millisecond)
			require.Equal(t, int32(1), clones.Load())
			t.Logf("replacement VM %d completed and was removed", id)
		})
	}
}

// Check the real client payload before forwarding it to the fake PVE server.
func assertClonePool(t *testing.T, r *http.Request, want string) {
	t.Helper()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error(err)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Error(err)
		return
	}
	got, present := payload["pool"]
	if present != (want != "") || (present && got != want) {
		t.Errorf("clone pool = %v (present %t), expected %q", got, present, want)
	}
}
