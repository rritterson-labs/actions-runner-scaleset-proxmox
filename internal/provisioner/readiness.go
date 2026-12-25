package provisioner

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// DefaultStartupBudget covers the start request, task and all guest boots.
const DefaultStartupBudget = 90 * time.Second

var (
	errGuestUnavailable = errors.New("guest handoff returned HTTP 500")
	bootPattern         = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)
	errReport           = errors.New("invalid guest readiness report")
)

func completeOutput(flag any) bool {
	return flag == nil || flag == false || flag == float64(0)
}

// Consume exactly five distinct keys. Unmarshalling straight into a struct
// would accept duplicate, case-insensitive and missing fields.
func parseReport(raw, instance, generation string) (string, error) {
	if len(raw) > 4096 || !utf8.ValidString(raw) {
		return "", errReport
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return "", errReport
	}
	fields := make(map[string]any, 5)
	for d.More() {
		k, err := d.Token()
		key, ok := k.(string)
		if !ok || err != nil {
			return "", errReport
		}
		if _, exists := fields[key]; exists {
			return "", errReport
		}
		v, err := d.Token()
		if err != nil {
			return "", errReport
		}
		fields[key] = v
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') || len(fields) != 5 {
		return "", errReport
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return "", errReport
	}
	boot, _ := fields["boot_id"].(string)
	id, ok := fields["instance_id"].(string)
	if !ok || instance == "" || generation == "" || fields["generation"] != generation || fields["version"] != json.Number("1") || !bootPattern.MatchString(boot) {
		return "", errReport
	}
	if fields["state"] == "starting" && (id == "" || id == instance) {
		return "", nil
	}
	if fields["state"] != "ready" || id != instance {
		return "", errReport
	}
	return boot, nil
}

func (p *pmox) probe(ctx context.Context, vm *VM) (string, error) {
	var out string
	if err := p.execGuest(ctx, vm.Node, vm.VMID, []string{"/usr/local/libexec/runner-ready", "--json"}, &out); err != nil {
		if errors.Is(err, errGuestUnavailable) {
			return "", ErrGuestAgentNotReady
		}
		return "", errors.New("guest readiness command failed")
	}
	return parseReport(out, vm.InstanceID, p.cfg.RunnerGeneration)
}

func (p *pmox) awaitAdmission(ctx context.Context, vm *VM, timeout time.Duration) error {
	if vm.InstanceID == "" || vm.startedAt.IsZero() || vm.BootID != "" {
		return errReport
	}
	ctx, cancel := context.WithDeadline(ctx, vm.startedAt.Add(timeout))
	defer cancel()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := p.getOwnedVM(ctx, vm); err != nil {
			return err
		}
		boot, err := p.probe(ctx, vm)
		if err != nil && !errors.Is(err, ErrGuestAgentNotReady) {
			return err
		}
		if boot != "" {
			if err := p.verifySeed(ctx, vm); err != nil {
				return errReport
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			vm.BootID = boot
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// RecheckReady never learns a new identity or waits for another boot.
func (p *pmox) RecheckReady(ctx context.Context, vm *VM) error {
	if p.cfg.RunnerGeneration == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if vm.BootID == "" || vm.InstanceID == "" {
		return errReport
	}
	if err := p.verifySeed(ctx, vm); err != nil {
		return errReport
	}
	boot, err := p.probe(ctx, vm)
	if err != nil || boot != vm.BootID || p.verifySeed(ctx, vm) != nil || vm.AssignmentValid == nil || !vm.AssignmentValid(ctx) {
		return errors.New("worker lost readiness")
	}
	return ctx.Err()
}
