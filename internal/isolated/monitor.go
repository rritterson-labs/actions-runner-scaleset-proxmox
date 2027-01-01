package isolated

import (
	"context"
	"sync"
	"time"
)

const (
	routeInterval = 30 * time.Second
	routeMaxAge   = routeInterval + 5*time.Second
	// DefaultOutageTimeout bounds operation since the last valid route.
	DefaultOutageTimeout = 300 * time.Second
)

// read serializes the shared poll and mandatory admission reads. The
// controller mutex protects the published observation and monitor lifecycle.
type routeMonitor struct {
	read   sync.Mutex
	failed bool
	users  int
	stop   context.CancelFunc
	expiry *time.Timer
}

func (c *Controller) readRoute(ctx context.Context) (Prefix, error) {
	started := c.now()
	read, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p, err := c.client.prefix(read)
	if err != nil || read.Err() != nil || p.Interface != c.placements[0].Profile.Interface ||
		p.Observed.Before(started) || !p.Valid(c.now(), routeMaxAge) {
		return Prefix{}, errRoutes
	}
	return p, nil
}

func (c *Controller) currentLocked(p Prefix) bool {
	return c.enabled && !c.routes.failed && p.Network == c.prefix.Network && p.Interface == c.prefix.Interface && p.Valid(c.now(), routeMaxAge)
}

func (c *Controller) observation(w *worker) (Prefix, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.prefix, c.allowedLocked(w, c.prefix)
}

func (c *Controller) allowed(w *worker, p Prefix) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.allowedLocked(w, p)
}

func (c *Controller) allowedLocked(w *worker, p Prefix) bool {
	b := w.r.Binding
	if !c.enabled || w.ctx.Err() != nil || b.Network != p.Network || b.Interface != p.Interface || p.Network != c.prefix.Network {
		return false
	}
	if w.r.Stage == "running" {
		return c.prefix.Valid(c.now(), c.limits.OutageTimeout)
	}
	return c.currentLocked(p)
}

func (c *Controller) fresh(ctx context.Context, w *worker) error {
	p, err := c.refresh(ctx)
	if err != nil || ctx.Err() != nil || !c.allowed(w, p) {
		return errRoutes
	}
	w.r.Prefix = p
	return nil
}

// Only one interface is supported. A confirmed replacement invalidates
// the whole old allocation set until cleanup and explicit release.
func (c *Controller) invalidateLocked() {
	c.enabled = false
	for _, w := range c.slots {
		w.cancel(errRoutes)
	}
}

func (c *Controller) refresh(ctx context.Context) (Prefix, error) {
	c.routes.read.Lock()
	defer c.routes.read.Unlock()
	if ctx.Err() != nil {
		return Prefix{}, errRoutes
	}
	p, err := c.readRoute(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enabled || ctx.Err() != nil {
		return Prefix{}, errRoutes
	}
	if c.routes.users > 0 && !c.prefix.Valid(c.now(), c.limits.OutageTimeout) {
		c.invalidateLocked()
		return Prefix{}, errRoutes
	}
	if err != nil || p.Observed.Before(c.prefix.Observed) {
		c.routes.failed = true
		return Prefix{}, errRoutes
	}
	if p.Network != c.prefix.Network {
		c.invalidateLocked()
		return Prefix{}, errRoutes
	}
	c.prefix = p
	c.routes.failed = false
	if c.routes.users > 0 {
		c.armExpiryLocked()
	}
	return p, nil
}

// Even a slow or failed poll must not extend the last successful read.
func (c *Controller) armExpiryLocked() {
	if c.routes.expiry != nil {
		c.routes.expiry.Stop()
	}
	deadline := c.prefix.Observed.Add(c.limits.OutageTimeout)
	c.routes.expiry = time.AfterFunc(deadline.Sub(c.now()), func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.routes.users > 0 && !c.prefix.Valid(c.now(), c.limits.OutageTimeout) {
			c.invalidateLocked()
		}
	})
}

// Each Run joins one shared loop, including during disconnected boot.
// Per-worker health checks consume the snapshot without polling the API.
func (c *Controller) monitor(parent context.Context) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.routes.users++
	if c.routes.users == 1 {
		ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
		c.routes.stop = cancel
		c.armExpiryLocked()
		go func() {
			ticker := time.NewTicker(routeInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					// refresh publishes failures and enforces the outage deadline.
					_, _ = c.refresh(ctx)
				}
			}
		}()
	}
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.routes.users--
		if c.routes.users == 0 {
			c.routes.stop()
			c.routes.expiry.Stop()
		}
	}
}
