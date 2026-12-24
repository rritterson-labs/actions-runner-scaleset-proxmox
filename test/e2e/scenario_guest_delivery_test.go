//go:build e2e

package e2e

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeffresc/actions-runner-scaleset-proxmox/internal/testutil/fakegithub"
)

// The agent may have accepted a write even when its reply is lost.
// The next job must never get a second delivery attempt on this VM.
func TestGuestDeliveryFailureRetiresWorker(t *testing.T) {
	for _, fault := range []string{"lost_status", "lost_write", "lost_rename", "missing_pid", "missing_code", "signal", "redirect", "short_write", "failed_poll", "conflict"} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			o := identityRecoveryOptions(t)
			o.MaxAllocatedWorkers = 1
			p, gh := o.FakeProxmox, o.FakeGitHub
			var writes, renames atomic.Int32
			original := p.Config.Handler
			proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/agent/file-write"):
					writes.Add(1)
					if fault == "conflict" {
						_, _ = w.Write([]byte(`{"data":null,"errors":{"file":"denied"}}`))
						return
					}
					if fault == "short_write" {
						_, _ = w.Write([]byte(`{"data":{"written":0}}`))
						return
					}
					if fault == "lost_write" {
						original.ServeHTTP(httptest.NewRecorder(), r)
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
				case strings.HasSuffix(r.URL.Path, "/agent/exec"):
					renames.Add(1)
					switch fault {
					case "lost_rename":
						original.ServeHTTP(httptest.NewRecorder(), r)
						w.WriteHeader(http.StatusInternalServerError)
						return
					case "missing_pid":
						_, _ = w.Write([]byte(`{"data":null}`))
						return
					case "redirect":
						http.Redirect(w, r, r.URL.Path, http.StatusTemporaryRedirect)
						return
					}
				case strings.HasSuffix(r.URL.Path, "/agent/exec-status"):
					switch fault {
					case "lost_status":
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(`{"errors":{"agent":"QEMU guest agent is not running"}}`))
						return
					case "failed_poll":
						w.WriteHeader(http.StatusNotFound)
						_, _ = w.Write([]byte(`{"data":{"exited":true,"exitcode":0}}`))
						return
					case "missing_code":
						_, _ = w.Write([]byte(`{"data":{"exited":true}}`))
						return
					case "signal":
						_, _ = w.Write([]byte(`{"data":{"exited":true,"signal":9,"exitcode":0}}`))
						return
					}
				}
				original.ServeHTTP(w, r)
			}))
			t.Cleanup(proxy.Close)
			p.URL = proxy.URL
			gh.SetStatistics(fakegithub.Statistics{TotalAssignedJobs: 1})
			Start(t, o)
			require.Eventually(t, func() bool {
				return slices.Contains(gh.RunnerDeletions(), int64(firstJITRunnerID)) && len(p.Snapshot()) == 1
			}, 30*time.Second, 100*time.Millisecond)
			require.Equal(t, 1, gh.JITMintCount())
			require.Equal(t, int32(1), writes.Load())
			if fault == "lost_write" || fault == "short_write" || fault == "conflict" {
				require.Zero(t, renames.Load())
			} else {
				require.Equal(t, int32(1), renames.Load())
			}
		})
	}
}
