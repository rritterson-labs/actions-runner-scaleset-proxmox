//go:build e2e

package e2e

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Probe concurrently and keep the returned ports unbound as app.Run does
// during startup. No address may be reused even after the probe closes.
func TestParallelHarnessAddresses(t *testing.T) {
	results := make([]string, 128)
	errs := make([]error, len(results))
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() { results[i], errs[i] = nextHarnessAddr(t.Context()) })
	}
	wg.Wait()
	seen := map[string]bool{}
	for i, addr := range results {
		require.NoError(t, errs[i])
		require.False(t, seen[addr], "duplicate listener %s", addr)
		seen[addr] = true
	}
}
