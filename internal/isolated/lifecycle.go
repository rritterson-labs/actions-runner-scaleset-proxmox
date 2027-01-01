package isolated

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// Port is the exact desired stopped configuration. VLAN membership and the
// effective group revision require independent evidence in addition to this.
type Port struct {
	Node, Pool, Attachment, Group, Policy, MAC, Device, Model, Input, Output, Set string
	NICs, Tag                                                                     int
	Firewall, NICFirewall, MACFilter, IPFilter, NDP                               bool
	DHCP, RA, Trunk, HA, OnBoot, Connected                                        bool
	Sources                                                                       [3]string
}

func (b Binding) Port(p Profile) Port {
	return Port{Node: p.Node, Pool: p.Pool, Attachment: p.Attachment, Group: p.Group, Policy: p.Policy,
		MAC: b.MAC, Device: "net0", Model: "virtio", Input: "DROP", Output: "DROP", Set: "ipfilter-net0",
		NICs: 1, Tag: p.Tag, Firewall: true, NICFirewall: true, MACFilter: true, IPFilter: true, NDP: *p.NDP, Sources: b.Sources()}
}

type Job struct {
	Repository, Workflow, SHA, InputsDigest string
	Run, JobID                              int64
	Attempt                                 int
}

type Receipt struct {
	Boot         string
	Task         string
	Registration int64
	Expires      time.Time
}

// Each authority MUST atomically enforce the fence at the mutation, including
// delayed execution. Minted bytes stay in a volatile broker, never in Receipt.
type Authority interface {
	Vacant(context.Context, Binding) bool
	Execute(context.Context, Record, string) (Receipt, error)
	Await(context.Context, Binding, string) error
	Observe(context.Context, Record) (Evidence, error)
	// Fence isolates and stops only the proven generation. It must remain
	// effective through cleanup and final release, even if this client dies.
	Fence(context.Context, Record) error
	Cleanup(context.Context, Record, string) (Receipt, error)
	Absent(context.Context, Record) (Absence, error)
}

type Absence struct {
	VM, Disks, Seeds, Ports, Firewall, Conntrack, Gateway, Neighbors, Tasks, Expiry, Registration, Local, Independent bool
}

func (a Absence) Complete() bool {
	return a.VM && a.Disks && a.Seeds && a.Ports && a.Firewall && a.Conntrack && a.Gateway &&
		a.Neighbors && a.Tasks && a.Expiry && a.Registration && a.Local && a.Independent
}

type Evidence struct {
	Boot                                                                                  string
	Readiness                                                                             Readiness
	Binding                                                                               Binding
	Prefix                                                                                Prefix
	Port                                                                                  Port
	ValidUntil                                                                            time.Time
	Independent, Stopped, ExpiryArmed, FirstPacket, Continuous, Effective, Gateway, Peers bool
	ImageReady, LiveEgress, Restricted, Eligible, AssignmentVerified                      bool
	Job                                                                                   Job
}

type Engine struct {
	Journal   Journal
	Profile   Profile
	Authority Authority
	TTL       time.Duration
	Now       func() time.Time
}

var sha = regexp.MustCompile(`^[a-f0-9]{40}$`)

func (e Engine) Reserve(ctx context.Context, id int, prefix Prefix, job Job) (Record, error) {
	if e.Authority == nil || e.Now == nil || e.TTL <= 0 {
		return Record{}, ErrBlocked
	}
	b, err := NewBinding(e.Profile, id, prefix, e.Now(), e.TTL)
	if err != nil {
		return Record{}, err
	}
	live := job != (Job{})
	if !e.Profile.Egress.valid(live) {
		return Record{}, ErrBlocked
	}
	if live && (job.Repository == "" || job.Workflow == "" || !sha.MatchString(job.SHA) ||
		job.Attempt != 1 || job.JobID <= 0 || job.Run <= 0 || !digest.MatchString(job.InputsDigest)) {
		return Record{}, ErrBlocked
	}
	if !e.Authority.Vacant(ctx, b) {
		return Record{}, ErrBlocked
	}
	r := Record{Binding: b, Prefix: prefix, Stage: "reserved", Live: live, Job: job, Events: []string{"reserved"}}
	return r, e.Journal.reserve(r)
}

func (e Engine) verify(ctx context.Context, r Record, phase string) error {
	if r.Binding.ProfileHash == "" || e.Profile.hash() != r.Binding.ProfileHash {
		return errors.New("profile drift")
	}
	v, err := e.Authority.Observe(ctx, r)
	now := e.Now()
	if err != nil || !v.Independent || v.Binding != r.Binding ||
		!now.Before(v.ValidUntil) || !v.Prefix.Valid(now, e.TTL) ||
		v.Prefix.Network != r.Prefix.Network || v.Prefix.Revision != r.Binding.Revision ||
		v.Prefix.Observed.Before(r.Prefix.Observed) {
		return errors.New("authority or prefix stale")
	}
	if r.Live && (!v.LiveEgress || !v.Restricted || !v.Eligible || v.Job != r.Job) {
		return errors.New("assignment scope not proven")
	}
	if phase == "clone-disconnected" {
		return nil
	}
	if phase == "configure" {
		if !v.Stopped || v.Port.Connected || v.Port.NICs != 1 || v.Port.HA || v.Port.OnBoot || v.Port.Trunk {
			return ErrBlocked
		}
		return nil
	}
	want := r.Binding.Port(e.Profile)
	want.Connected = phase == "ready" || phase == "mint" || phase == "deliver" || phase == "audit" || phase == "monitor"
	if v.Port != want {
		return errors.New("attachment or source binding mismatch")
	}
	if phase == "arm-expiry" || phase == "boot-disconnected" {
		if !v.Stopped || phase == "boot-disconnected" && !v.ExpiryArmed {
			return ErrBlocked
		}
		return nil
	}
	if !v.ExpiryArmed || !v.FirstPacket || !v.Continuous || !v.Effective || !v.Gateway || !v.Peers {
		return errors.New("network enforcement unproven")
	}
	if phase == "connect" {
		return nil
	}
	if phase == "ready" && !now.Before(r.Deadline) {
		return errors.New("readiness expired")
	}
	if phase == "ready" {
		return nil
	}
	if !v.ImageReady || r.Boot == "" || r.Boot != v.Boot {
		return errors.New("image not ready")
	}
	if phase == "mint" || phase == "deliver" || phase == "monitor" && !r.Live {
		if err := v.Readiness.Check(r.Binding, r.Boot); err != nil {
			return err
		}
	}
	if r.Live && (phase == "audit" || phase == "monitor") && !v.AssignmentVerified {
		return ErrBlocked
	}
	if phase == "deliver" && (r.Registration <= 0 || !now.Before(r.Expires)) {
		return ErrBlocked
	}
	return nil
}

func (e Engine) step(ctx context.Context, r *Record, op string) error {
	if !r.Deadline.IsZero() && (op == "connect" || op == "ready") {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Deadline.Sub(e.Now()))
		defer cancel()
	}
	if err := e.verify(ctx, *r, op); err != nil {
		return err
	}
	if op == "configure" {
		if _, _, err := r.Render(e.Profile); err != nil {
			return err
		}
	}
	intent := "intent:" + op
	if op == "boot-disconnected" {
		r.Deadline = e.Now().Add(90 * time.Second)
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
	}
	if ctx.Err() != nil {
		return ErrBlocked
	}
	if err := e.Journal.intent(*r, intent); err != nil {
		return err
	}
	r.Stage = intent
	out, err := e.Authority.Execute(ctx, *r, op)
	if err != nil {
		return fmt.Errorf("%s outcome uncertain", op)
	}
	if err = e.Journal.move(r.Binding, intent, "pending:"+op, out); err != nil {
		return err
	}
	if out.Task != "" {
		r.Tasks = append(r.Tasks, out.Task)
		if err = e.Authority.Await(ctx, r.Binding, out.Task); err != nil {
			return ErrBlocked
		}
	}
	if op == "ready" {
		r.Boot = out.Boot
	}
	if op == "mint" {
		if out.Registration <= 0 || !e.Now().Before(out.Expires) {
			return ErrBlocked
		}
		r.Registration, r.Expires = out.Registration, out.Expires
	}
	if err = e.Journal.move(r.Binding, "pending:"+op, op, Receipt{}); err != nil {
		return err
	}
	r.Stage = op
	return nil
}

// Admit never resumes an interrupted generation. The caller supplies only
// the expected fence, never a replacement job or mutable admission record.
func (e Engine) Admit(ctx context.Context, b Binding) (err error) {
	r, err := e.Journal.Load()
	if err != nil || e.Authority == nil || r.Binding != b || r.Stage != "reserved" {
		return ErrBlocked
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, e.Retire(context.WithoutCancel(ctx), b))
		}
	}()
	for _, op := range []string{"clone-disconnected", "configure", "arm-expiry", "boot-disconnected", "connect", "ready"} {
		if err = e.step(ctx, &r, op); err != nil {
			return err
		}
	}
	if !e.Now().Before(r.Deadline) {
		return errors.New("readiness expired")
	}
	if !r.Live {
		return e.verify(ctx, r, "monitor")
	}
	for _, op := range []string{"mint", "deliver", "audit"} {
		if err = e.step(ctx, &r, op); err != nil {
			return err
		}
	}
	return e.verify(ctx, r, "monitor")
}

func (e Engine) Monitor(ctx context.Context, b Binding) error {
	r, err := e.Journal.Load()
	if err != nil || r.Binding != b || e.Authority == nil {
		return ErrBlocked
	}
	if r.Stage != "audit" && (r.Live || r.Stage != "ready") {
		return ErrBlocked
	}
	if err = e.verify(ctx, r, "monitor"); err != nil {
		return errors.Join(err, e.Retire(context.WithoutCancel(ctx), b))
	}
	return nil
}

// Retire also handles restart. Cleanup actions are reconciliation requests,
// never unconditional retries. Any uncertainty keeps both reservations.
func (e Engine) Retire(ctx context.Context, b Binding) error {
	r, err := e.Journal.Load()
	if err != nil || r.Binding != b || r.Stage == "released" || r.Stage == "" || e.Authority == nil {
		return ErrBlocked
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	if err = e.Journal.move(b, r.Stage, "terminating", Receipt{}); err != nil {
		return err
	}
	if err = e.Authority.Fence(ctx, r); err != nil {
		return errors.Join(ErrBlocked, e.Journal.move(b, "terminating", "quarantined", Receipt{}))
	}
	state := "terminating"
	// Fence has already isolated and stopped the guest. Keep local cleanup
	// independent of GitHub availability. The external fence survives release.
	ok := true
	for _, op := range []string{"request-revoke", "drain", "remove-owned", "reconcile-registration"} {
		if err = e.Journal.move(b, state, "cleanup:"+op, Receipt{}); err != nil {
			return err
		}
		out, callErr := e.Authority.Cleanup(ctx, r, op)
		state = "checked:" + op
		if err = e.Journal.move(b, "cleanup:"+op, state, out); err != nil {
			return err
		}
		if callErr != nil {
			ok = false
			if op == "request-revoke" {
				continue
			}
			break
		}
		if out.Task != "" {
			r.Tasks = append(r.Tasks, out.Task)
			// The broker queues revocation locally. Its remote completion
			// belongs to reconciliation after local cleanup.
			if op == "request-revoke" {
				continue
			}
			if e.Authority.Await(ctx, b, out.Task) != nil {
				ok = false
				break
			}
		}
	}
	absent, err := e.Authority.Absent(ctx, r)
	if !ok || err != nil || !absent.Complete() {
		return errors.Join(ErrBlocked, e.Journal.move(b, state, "quarantined", Receipt{}))
	}
	return e.Journal.move(b, state, "released", Receipt{})
}

// Supervise polls a single admitted generation. A closed event source, job
// completion, cancellation or any invalidation ends this lease permanently.
// Independent expiry must still operate while this process is unavailable.
func (e Engine) Supervise(ctx context.Context, b Binding, invalidated <-chan struct{}, interval time.Duration) error {
	if interval <= 0 || interval >= e.TTL || invalidated == nil {
		return errors.Join(ErrBlocked, e.Retire(ctx, b))
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		check, cancel := context.WithTimeout(ctx, interval)
		err := e.Monitor(check, b)
		cancel()
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), e.Retire(ctx, b))
		case <-invalidated:
			return e.Retire(ctx, b)
		case <-ticker.C:
		}
	}
}
