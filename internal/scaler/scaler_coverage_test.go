package scaler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/stretchr/testify/require"

	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/pool"
	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/provisioner"
	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/testutil/fakegithub"
)

// newScalesetClient builds a *scaleset.Client wired to a fakegithub
// server so the real provisionOne / cleanupStaleRunnerByName paths can be
// exercised (the scaler holds a concrete *scaleset.Client, so there's no
// interface seam to stub). Retries are disabled to keep the tests fast
// and deterministic.
func newScalesetClient(t *testing.T, fg *fakegithub.Server, org string) *scaleset.Client {
	t.Helper()
	cli, err := scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{
		GitHubConfigURL:     fg.ConfigURL(org),
		PersonalAccessToken: "ghp_test",
		SystemInfo:          scaleset.SystemInfo{System: "t", Version: "0", CommitSHA: "t"},
	}, scaleset.WithRetryMax(0))
	require.NoError(t, err)
	return cli
}

type deliveryProbe struct {
	stubProvForScaler
	injections int
}

func (p *deliveryProbe) InjectJITConfig(context.Context, *provisioner.VM, string) error {
	p.injections++
	return nil
}

func TestProvisionOne_SetRunnerIDFailureBlocksDelivery(t *testing.T) {
	t.Parallel()
	fg := fakegithub.New(t, fakegithub.Options{})
	cli := newScalesetClient(t, fg, "octocat")

	fp := &fakePool{setRunnerIDErr: errors.New("store: row not found")}
	log := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	probe := &deliveryProbe{}
	s := New(Config{
		ScaleSetID:   fg.ScaleSetID(),
		ScaleSetName: "test",
		NamePrefix:   "gh-runner-test-",
		WorkFolder:   "_work",
	}, cli, fp, probe, log, nil)

	ok := s.provisionOne(context.Background(), &pool.VM{
		VMID: 10042, Node: "pve1", Name: "gh-runner-test-10042",
	})

	require.False(t, ok)
	require.Zero(t, probe.injections)
	require.Equal(t, []int64{100001}, fg.RunnerDeletions())
	fp.mu.Lock()
	defer fp.mu.Unlock()
	require.Equal(t, []markedRunningCall{{VMID: 10042, RunnerID: 100001}}, fp.setRunnerIDCalls,
		"SetRunnerID must have been attempted with the minted runner id before injection")
	require.Empty(t, fp.markedCompleted,
		"a failed binding must not release a different assignment")
}

// TestCleanupStaleRunnerByName_UsesOwnBoundedTimeout pins the detached-
// context contract (#358): cleanupStaleRunnerByName takes no caller ctx —
// it builds its own context.WithTimeout(context.Background(), ...) so a
// cancelled listener ctx can never abort the idempotent GitHub deregister
// and leave a stale registration behind. This test proves the "own
// timeout" half: pointed at a GitHub API whose handshake hangs forever,
// the call must still return promptly (bounded by staleRunnerCleanupTimeout)
// rather than blocking on the OS-level connect/read timeout.
func TestCleanupStaleRunnerByName_UsesOwnBoundedTimeout(t *testing.T) {
	// Serial: mutates the package-level staleRunnerCleanupTimeout var.
	orig := staleRunnerCleanupTimeout
	staleRunnerCleanupTimeout = 200 * time.Millisecond
	t.Cleanup(func() { staleRunnerCleanupTimeout = orig })

	// A server that hangs every request until its context fires. The
	// scaleset client's first handshake call (registration-token) never
	// gets a response, so only the client's own request-context timeout
	// (derived from staleRunnerCleanupTimeout) can unblock it.
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	cli, err := scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{
		GitHubConfigURL:     srv.URL + "/octocat",
		PersonalAccessToken: "ghp_test",
		SystemInfo:          scaleset.SystemInfo{System: "t", Version: "0", CommitSHA: "t"},
	}, scaleset.WithRetryMax(0))
	require.NoError(t, err)

	log := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	s := New(Config{ScaleSetName: "test", NamePrefix: "gh-runner-test-"}, cli, &fakePool{}, stubProvForScaler{}, log, nil)

	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		s.cleanupStaleRunnerByName("gh-runner-test-10042")
	}()

	select {
	case <-done:
		require.Less(t, time.Since(start), 3*time.Second,
			"cleanupStaleRunnerByName must return within its own timeout, not the OS connect/read timeout")
	case <-time.After(5 * time.Second):
		t.Fatal("cleanupStaleRunnerByName blocked past its own bounded timeout — detached-context timeout regressed")
	}
}

// Record the full assignment so a bare VMID cleanup cannot satisfy the test.
type bindingPool struct {
	fakePool
	released []pool.VM
}

func (p *bindingPool) ReleaseUnbound(_ context.Context, a *pool.VM) error {
	p.released = append(p.released, *a)
	return nil
}

func TestProvisionOne_MintIdentity(t *testing.T) {
	t.Parallel()
	const name = "gh-runner-test-10042"
	for _, tc := range []struct {
		label     string
		id        int
		name      string
		setOffset int
	}{
		{"null", 0, "", 0},
		{"missing", 0, "", 0},
		{"zero", 0, name, 0},
		{"negative", -1, name, 0},
		{"other_worker", 702, "gh-runner-test-10043", 0},
		{"other_scale_set", 702, name, 1},
		{"matched", 702, name, 0},
	} {
		t.Run(tc.label, func(t *testing.T) {
			fg := fakegithub.New(t, fakegithub.Options{})
			original := fg.Config.Handler
			var mints atomic.Int32
			var ref *scaleset.RunnerReference
			if tc.name != "" {
				ref = &scaleset.RunnerReference{ID: tc.id, Name: tc.name, RunnerScaleSetID: fg.ScaleSetID() + tc.setOffset}
			}
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/generatejitconfig") {
					mints.Add(1)
					w.Header().Set("Content-Type", "application/json")
					var response *scaleset.RunnerScaleSetJitRunnerConfig
					if tc.label != "null" {
						response = &scaleset.RunnerScaleSetJitRunnerConfig{Runner: ref, EncodedJITConfig: "e30="}
					}
					if err := json.NewEncoder(w).Encode(response); err != nil {
						t.Error(err)
					}
					return
				}
				original.ServeHTTP(w, r)
			}))
			defer proxy.Close()
			fg.URL = proxy.URL
			fp := &bindingPool{}
			probe := &deliveryProbe{}
			s := New(Config{ScaleSetID: fg.ScaleSetID(), ScaleSetName: "test", NamePrefix: "gh-runner-test-", WorkFolder: "_work"}, newScalesetClient(t, fg, "octocat"), fp, probe, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
			a := pool.VM{VMID: 10042, Node: "pve1", Name: name, AssignedAt: time.Now()}
			ok := s.provisionOne(t.Context(), &a)
			require.Equal(t, int32(1), mints.Load())
			require.Empty(t, fg.RunnerDeletions())
			require.Empty(t, fp.markedCompleted)
			if tc.label == "matched" {
				require.True(t, ok)
				require.Equal(t, 1, probe.injections)
				require.Equal(t, []markedRunningCall{{VMID: a.VMID, RunnerID: 702}}, fp.setRunnerIDCalls)
				require.Empty(t, fp.released)
				return
			}
			require.False(t, ok)
			require.Zero(t, probe.injections)
			require.Empty(t, fp.setRunnerIDCalls)
			require.Equal(t, []pool.VM{a}, fp.released)
		})
	}
}

func TestCleanupStaleRunnerRequiresMatchingRegistration(t *testing.T) {
	t.Parallel()
	const name = "gh-runner-test-10042"
	for _, tc := range []struct {
		label       string
		id          int
		runnerName  string
		setOffset   int
		wantDeleted []int64
	}{
		{"invalid_id", 0, name, 0, nil},
		{"different_name", 701, name + "0", 0, nil},
		{"different_scale_set", 701, name, 1, nil},
		{"matched", 701, name, 0, []int64{701}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			fg := fakegithub.New(t, fakegithub.Options{})
			original := fg.Config.Handler
			var lookedUp atomic.Bool
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Query().Get("agentName") == name {
					lookedUp.Store(true)
					ref := scaleset.RunnerReference{ID: tc.id, Name: tc.runnerName, RunnerScaleSetID: fg.ScaleSetID() + tc.setOffset}
					if err := json.NewEncoder(w).Encode(scaleset.RunnerReferenceList{Count: 1, RunnerReferences: []scaleset.RunnerReference{ref}}); err != nil {
						t.Error(err)
					}
					return
				}
				original.ServeHTTP(w, r)
			}))
			defer proxy.Close()
			fg.URL = proxy.URL
			s := New(Config{ScaleSetID: fg.ScaleSetID()}, newScalesetClient(t, fg, "octocat"), &fakePool{}, stubProvForScaler{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
			s.cleanupStaleRunnerByName(name)
			require.True(t, lookedUp.Load())
			require.ElementsMatch(t, tc.wantDeleted, fg.RunnerDeletions())
		})
	}
}
