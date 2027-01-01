# Single-use Linux runner qualification

This opt-in pilot targets the [Ubuntu runner image](https://github.com/rritterson-labs/proxmox-image-factory/pull/8) and its [version 1 contract](https://github.com/rritterson-labs/proxmox-actions-runner/pull/4). Keep real assignments disabled during infrastructure qualification. The controller has no dry-run mode. Starting it against a live scope can create and destroy VMs and issue registrations.

The [example configuration](linux-pilot.example.yaml) uses a dedicated repository, GitHub App, single node, linked clones and loopback metrics. The included IDs, storage, bridge, VLAN and generation are placeholders. Supply the App key outside Git and inject SCALESET_PROXMOX_AUTH_TOKEN_SECRET through a protected service environment. Build this reviewed fork with `go build -trimpath -o bin/scaleset ./cmd/scaleset`. Upstream releases lack these changes.

## Hosted evidence and private checks

Same-repository pull requests produce a three-day Linux amd64 controller candidate from the Build job. Require the reviewed source and all CI checks to pass before considering it. In a fresh directory verify `sha256sum --strict -c SHA256SUMS` and compare REVISION against the GitHub checkout merge commit. This identifies the controller build independently of the guest generation. The candidate is unsigned. Checksums detect transfer errors. Keep the controller stopped until the private pilot is approved.

The hosted simulators use a private temporary directory and synthetic credentials. They check snippet replacement, file modes, mount marker mismatch, denied cloud-init updates, the inherited access port, drift during admission and retirement after a job. Verify the following operations independently with the provisioning identity against authorized disposable resources before enabling a real assignment.

| Scope | Positive evidence | Negative evidence |
|---|---|---|
| Inventory and placement | Compare controller visibility with independent inventory for the whole reserved range and template | Reject a hidden or conflicting allocation |
| Template and workers | Clone from the approved template, set ownership, CPU, memory and custom cloud-init, observe task completion | Verify no mutation rights over unrelated guests or the source template |
| Storage | Allocate and delete a private linked clone and EFI volume, verify the base survives | Verify no write access to unrelated images or snippets |
| Guest agent | Read readiness and deliver an inert payload on an owned disposable worker | Verify denial on an out-of-scope test fixture |
| Snippets | Confirm the service account can replace files and the hypervisor can read them with the deployed mount and service sandbox | Verify a worker cannot read or write the share and an unmounted path fails closed |

Keep an independent cleanup identity. Test denied operations using controlled fixtures only. If a failure leaves an ambiguous clone, stop and reconcile by ownership before any retry. Neither a simulated 403 nor a dedicated VMID range establishes the actual Proxmox grants.

## Prerequisites

- Use one standalone process and one scale set with one profile. Set both max_concurrent_runners and max_allocated_workers to 1, hot_size and warm_size to 0 and recycle_mode to destroy. Omit schedules, canaries and profile network overrides. Keep the admin API disabled. Reserve an exclusive VMID range and name prefix. Keep templates outside it.
- Prepare an unbooted, generation-approved template with q35, private EFI variables, VirtIO SCSI, QGA and a NoCloud drive. Set citype=nocloud and ciupgrade=0. Clear cicustom, ciuser, cipassword and sshkeys. Use a single inherited VirtIO net0 with an explicit access tag and bridge matching proxmox.network. By default enable proxmox.firewall and provision its security group independently. See the external isolation option below. Verify external isolation, DHCP, DNS and time before the pilot. No guest-reported identity proves isolation.
- Set proxmox.runner_generation to the exact generation from the verified manifest. Bind it to the approved disk digest in the private inventory. Also set proxmox.runner_snippet_dir to an absolute path on the controller. Omitting both settings preserves upstream agent-only readiness for legacy images. Never omit them for this image.
- Map that directory to the snippets directory of the Proxmox storage named in proxmox.storage.snippets. Dedicate it exclusively to this controller and VMID range. Limit write access to the controller, with read access for the hypervisor and no access from workers. Do not grant write access to other guests' snippets. Put the storage ID followed by one LF in .runner-storage. Check group access to 0640 files and atomic rename across the mount. With the packaged systemd unit add RequiresMountsFor under Unit and ReadWritePaths under Service for this directory. Treat this as privileged infrastructure access.
- Pre-create a dedicated worker resource pool and set `proxmox.resource_pool` to its ID (for example `CI-Workers`). This setting is required for external isolation. Other configurations may omit it to preserve existing behavior. Use a simple 1–64 character ID beginning with a letter or digit and containing only ASCII letters, digits, dots, underscores and hyphens. Both linked and full clones send `pool` at creation, including replacements. A denied request never falls back to unpooled allocation. This is separate from the controller’s standby pool and disk storage.
- Scope VM.Allocate and worker management rights to the worker pool. Keep template audit and clone rights separate. Do not grant global VM allocation. A VMID range is only an allocation policy. Compare against independent inventory because scoped accounts can miss occupied IDs. Verify membership before boot in the inert trial, deny an out-of-pool clone, delete the worker and verify its replacement joins the same pool. Confirm the API token can configure cloud-init on owned workers. Test actual ACLs, TLS trust, firewall enforcement, volume access and denial outside the pilot scope before admitting jobs. Retain independent cleanup access.

## External isolation for the single-worker pilot

Only use this when an independently managed network enforces the intended isolation. In the example, replace the entire proxmox.firewall block with this entry inside proxmox.

```yaml
  runner_isolation: external
```

This explicitly opts out of controller-managed firewall calls and security groups. The controller leaves an inherited NIC firewall flag alone. It still requires exactly one VirtIO net0 on the configured bridge and tagged access VLAN, without trunks. Merely disabling the firewall cannot select this mode. A configured group, enabled firewall or DHCP firewall setting conflicts with it. Omitting runner_isolation restores the requirement for a managed firewall on generation-checked runners.

The controller cannot verify switch or gateway policy. Confirm allowed egress and denied internal routes with an inert clone, including IPv6, and account for same-VLAN traffic that can bypass a gateway. Keep the controller off the worker network. Reassess before increasing capacity. Generation checks, seed binding, one-worker limits, zero standbys and destroy-only recycling still apply.

## Fixed DNS and time sources

The example sets both `proxmox.runner_dns` and `proxmox.runner_ntp`. Use only approved IPv4 literals, with one to three resolvers and one to four time servers. Omit both to retain DHCP DNS and the image time configuration. When set, the worker still uses DHCPv4, accepts IPv6 router advertisements and ignores DHCPv4 DNS and time options. Control IPv6 DNS advertisements and egress at the network boundary. NoCloud writes a complete Chrony configuration and restarts Chrony. Only the supplied peers are used, over UDP 123 without NTS. Confirm the active sources, DNS over UDP and TCP 53, synchronized time and external policy before delivery.

## Lifecycle

After the clone configuration settles, the controller reads back the final MAC and publishes three nonsecret files named runner-VMID-{user,network,meta}.yaml while stopped. These remain until replaced on slot reuse. The hostname is runner-VMID. Network v2 uses DHCPv4 with MAC identifier, no forced rename and the configured resolver policy. Metadata gets a fresh iid-UUID per start. Custom snippets override generated data, so the controller checks the actual file contents and cicustom references. The generated metadata dump cannot establish this identity.

The startup budget is 90 seconds from the start request including any reboots. The controller polls the fixed runner-ready --json command every second while starting or the agent is unavailable. It accepts only the pinned generation and instance, then binds the ready boot UUID. The pool reserves that worker before the scaler rechecks the report and assignment. After mint and registration binding, a final check precedes the single delivery attempt. Each recheck has a 30-second context. An unavailable storage mount can block filesystem calls independently of HTTP timeouts.

Failure retires the worker and attempts cleanup of any bound registration. A crash loses the in-memory lease. Startup blocks on incomplete inventory or any occupied slot in the reserved range, including stopped workers. The orphan sweep refuses to destroy untracked guests in this mode. Failed admission goes to disposal even if boot_max_attempts is one. Reconcile work and registrations independently, then remove only confirmed disposable resources before restarting. Check for orphan disks, untagged clones and lingering registrations. Prevent simultaneous controllers or other writers.

Run `go test -race ./...` and `go test -race -tags=e2e ./test/e2e -run 'TestLinuxReadiness|TestGuestDeliveryFailureRetiresWorker'`. The simulators use temporary local files and loopback services. They cannot establish PVE version compatibility, network policy, real registration, job completion or crash cleanup.

### Supervised qualification and recovery

Use one controller, one allocation, one concurrent job, no standby workers and a dedicated VMID range. Check inventory with an account that sees the whole range. Verify the disk listing includes the template base before trusting an empty worker disk list. The cluster resource view can lag a clone. Confirm pool, node and final NIC from independent evidence before treating placement as proven.

1. Pin the reviewed manual smoke workflow and its commit. Check for unrelated demand before starting. Run five times in sequence. Compare MAC, instance ID and boot ID across runs. A harmless guest-local marker must be absent on each fresh disk. Correlate job and worker identities. Check the registration, VM and volumes after each run.
2. Queue two copies of the same workflow. Check the first destroy task completed before the next clone. Workflow serialization alone cannot prove the allocation cap. Also run the delayed-delete and delayed-task simulations with spare capacity.
3. Cancel while a guest is starting. Observe removal and check registrations independently. A stopped controller is a separate interruption case. Do not infer cancellation cleanup from manual disposal.
4. Stop while idle and restart with empty inventory. With an inherited slot, expect readiness to stay unavailable. Reconcile ownership, outstanding work, registrations and disk inventory before removing any resources. If evidence conflicts, leave the guest intact and stop the test.

On graceful shutdown the single-use manager waits for in-flight operations, then tries to retire verified idle workers within the remaining drain budget. Assignment, missing boot identity, uncertain ownership or a deadline can still require manual reconciliation. After stopping, check for retained seeds and match their content and instance ID before any manual removal. Never remove the storage marker or a shared template.

Run `go test -race -tags=e2e -timeout=10m ./test/e2e -run 'TestLinuxReadiness|TestLinuxRecovery|TestWorkerAllocationCeiling'` without short mode for the full 90-second readiness test. Terminal job events and inherited busy workers in these tests are simulated. They do not exercise a live job timeout or a process crash during live work.
