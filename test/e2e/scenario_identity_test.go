//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/tags"
	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/testutil/fakegithub"
	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/testutil/fakeproxmox"
	"github.com/stretchr/testify/require"
)

const (
	identitySetName  = "recovery"
	identityPrefix   = "gh-runner-" + identitySetName + "-"
	identityLiveName = identityPrefix + "10000"
	identityLiveID   = 702
)

func identityRecoveryOptions(t *testing.T) Options {
	return Options{
		ScaleSetName: identitySetName, MaxConcurrentRunners: 1, FirewallEnabled: true,
		Profiles:    []ProfileSpec{{Name: "linux", CPUCores: 4, MemoryMB: 8192, MaxConcurrentRunners: 1}},
		FakeGitHub:  fakegithub.New(t, fakegithub.Options{ScaleSet: fakegithub.ScaleSetOptions{Name: identitySetName, Labels: []string{"self-hosted", "linux", "x64", "e2e"}}}),
		FakeProxmox: fakeproxmox.New(t, fakeproxmox.Options{}),
	}
}

func identityInheritedJob(t *testing.T) Options {
	o := identityRecoveryOptions(t)
	owner, err := tags.OwnerTag(identitySetName)
	require.NoError(t, err)
	o.FakeProxmox.SeedVM("pve1", 10000, identityLiveName, true, []string{tags.Marker, owner, tags.ProfileTag("linux")})
	require.NoError(t, o.FakeProxmox.SetVMConfig(10000, "memory", 8192))
	o.FakeGitHub.SetRunner(fakegithub.Runner{ID: identityLiveID, Name: identityLiveName, Status: "online", Busy: true})
	return o
}

func identityAwaitRunning(t *testing.T, h *Harness) {
	t.Helper()
	require.Eventually(t, func() bool { return h.MetricValue(t, "scaleset_pool_size", formatLabel("state", "running")) == 1 }, 15*time.Second, 100*time.Millisecond)
}

func TestWorkerOwnership(t *testing.T) {
	o := identityRecoveryOptions(t)
	own, err := tags.OwnerTag(identitySetName)
	require.NoError(t, err)
	other, err := tags.OwnerTag("other")
	require.NoError(t, err)
	p := o.FakeProxmox
	// Deliberate namespace collisions in an unrestricted fake API.
	p.SeedVM("pve1", 10001, "foreign", false, []string{tags.Marker, other})
	p.SeedVM("pve1", 12001, identityPrefix+"12001", false, nil)
	p.SeedVM("pve1", 10002, identityPrefix+"10002", false, nil)
	p.SeedVM("pve1", 10003, identityPrefix+"10003", false, []string{tags.Marker, other})
	p.SeedVM("pve1", 12002, "stale-tag", false, []string{tags.Marker, own})
	p.SeedVM("pve1", 12003, "owner-without-marker", false, []string{own})
	p.SeedVM("pve1", 10004, identityPrefix+"10004", false, []string{tags.Marker, own})
	p.SeedVM("pve1", 10005, identityPrefix+"10005", false, []string{tags.Marker, own, other})
	p.SeedVM("pve1", 10006, identityPrefix+"10007", false, []string{tags.Marker, own})
	p.SeedVM("pve1", 12004, identityPrefix+"12004", false, []string{tags.Marker, own})
	// Wait for a genuine orphan to expire in the same sweep as the
	// conflicting, out-of-range and nested scale-set registrations.
	for id, suffix := range map[int64]string{801: "10003", 802: "12005", 803: "gpu-10001", 804: "10008", 805: "10007"} {
		o.FakeGitHub.SetRunner(fakegithub.Runner{ID: id, Name: identityPrefix + suffix, Status: "online", Busy: id == 801})
	}
	Start(t, o)
	require.Eventually(t, func() bool {
		ids := []int{}
		for _, vm := range p.Snapshot() {
			ids = append(ids, vm.VMID)
		}
		return slices.Contains(o.FakeGitHub.RunnerDeletions(), int64(804)) && slices.Equal(ids, []int{9000, 10001, 10002, 10003, 10005, 10006, 12001, 12002, 12003, 12004})
	}, 20*time.Second, 100*time.Millisecond, "only the confirmed worker should be reclaimed")
	require.Equal(t, []int64{804}, o.FakeGitHub.RunnerDeletions())
}

// After VMID reuse only the current registration may retire the worker.
func TestWorkerStaleCompletion(t *testing.T) {
	o := identityInheritedJob(t)
	h := Start(t, o)
	identityAwaitRunning(t, h)
	require.NoError(t, o.FakeGitHub.PostJobCompleted(identityLiveName, identityLiveID-1))
	// A second stale callback acts as a barrier for the first listener dispatch.
	require.NoError(t, o.FakeGitHub.PostJobCompleted(identityLiveName, identityLiveID-1))
	require.Eventually(t, func() bool {
		return h.MetricValue(t, "scaleset_listener_messages_total", formatLabel("kind", "job_completed")) >= 2
	}, 15*time.Second, 100*time.Millisecond)
	// The gauge can lag a transition into draining. Query the store directly.
	resp := h.AdminRequest(t, http.MethodGet, "/admin/state", nil)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var current poolStateView
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&current))
	require.Equal(t, 1, current.Pool.Running)
	require.Empty(t, o.FakeGitHub.RunnerDeletions())
	require.NoError(t, o.FakeGitHub.PostJobCompleted(identityLiveName, identityLiveID))
	require.Eventually(t, func() bool {
		return len(o.FakeProxmox.Snapshot()) == 1 && slices.Contains(o.FakeGitHub.RunnerDeletions(), int64(identityLiveID))
	}, 25*time.Second, 100*time.Millisecond)
}

// A failed adoption must abort the leader attempt before it subscribes to
// jobs. A later successful listing must recover the inherited registration.
func TestWorkerStartupRetriesBeforeListening(t *testing.T) {
	t.Parallel()
	o := identityInheritedJob(t)
	gh := o.FakeGitHub
	original := gh.Config.Handler
	var listings, sessions atomic.Int32
	var premature atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/actions/runners"):
			if listings.Add(1) == 1 {
				http.Error(w, "simulated runner listing denial", http.StatusForbidden)
				return
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/sessions"):
			if listings.Load() < 2 {
				premature.Store(true)
			}
			sessions.Add(1)
		}
		original.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	gh.URL = proxy.URL

	h := Start(t, o)
	identityAwaitRunning(t, h)
	require.Eventually(t, func() bool { return sessions.Load() > 0 }, 10*time.Second, 50*time.Millisecond)
	require.False(t, premature.Load(), "startup must not open a session after a failed listing")
	require.Empty(t, gh.RunnerDeletions())
	require.Zero(t, gh.JITMintCount())
	h.Stop(t)

	h = Start(t, o)
	identityAwaitRunning(t, h)
	require.Empty(t, gh.RunnerDeletions())
	require.NoError(t, gh.PostJobCompleted(identityLiveName, identityLiveID))
	require.Eventually(t, func() bool {
		return len(o.FakeProxmox.Snapshot()) == 1 && slices.Contains(gh.RunnerDeletions(), int64(identityLiveID))
	}, 25*time.Second, 100*time.Millisecond)
	require.Zero(t, gh.JITMintCount())
}

func TestWorkerAdoptionUsesScaleSetRange(t *testing.T) {
	t.Parallel()
	p := fakeproxmox.New(t, fakeproxmox.Options{})
	// The harness splits the global range at 10500. Each scale set has a
	// valid worker at its boundary and a lookalike in the other range.
	for name, ids := range map[string][]int{"alpha": {10499, 10501}, "beta": {10500, 10498}} {
		owner, err := tags.OwnerTag(name)
		require.NoError(t, err)
		for _, id := range ids {
			p.SeedVM("pve1", id, fmt.Sprintf("gh-runner-%s-%d", name, id), false, []string{tags.Marker, owner})
		}
	}
	h := Start(t, Options{FakeProxmox: p, Scalesets: []ScalesetSpec{{Name: "alpha"}, {Name: "beta"}}})
	require.Eventually(t, func() bool {
		var ids []int
		for _, vm := range p.Snapshot() {
			ids = append(ids, vm.VMID)
		}
		return slices.Equal(ids, []int{9000, 10498, 10501})
	}, 15*time.Second, 100*time.Millisecond)
	// Wait for pending shutdown work to finish before checking the survivors.
	h.Stop(t)
	require.Len(t, p.Snapshot(), 3)
}
