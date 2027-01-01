# Trusted disposable worker controller

The controller is a trusted single-instance management process. Treat every worker as compromised from its first packet. Native infrastructure controls enforce traffic. Use a qualified access path and an administrator-managed shared group. The controller owns only its disposable guest configuration. Guest reports are operational diagnostics.

## Implementation boundary

The [isolated package](../internal/isolated) is an offline integration target. The existing general executable rejects `runner_isolation: isolated`. Neither the legacy external pilot mode nor a permissive firewall fallback is an approved deployment path. No production transport, release binary or registration client is connected.

Build a separate minimal entry point after review. Link only the dedicated lifecycle, fixed clients and required configuration. Exclude general VM provisioning, arbitrary QGA or shell operations, the remote admin API, legacy pool adoption, rollback, warm capacity and the aggregate-demand scaler. The hosted check guards the isolated package dependency graph. Repeat that check on the actual release artifact and independently verify source, pinned inputs, binary digest and image manifest before deployment.

The controller should have access only to approved template clones, worker pool mutations, private storage, its qualified attachment, per-worker firewall objects, the nonsecret seed directory, routing diagnostics and the selected runner scope. No shared-policy write privilege. Allow only one operator-managed controller at a time. A controller defect or compromise can exercise its native permissions. A controller outage can strand running workers. These are accepted operational risks.

## Configuration proposal

The following illustrates the deployment mapping. It is not an executable configuration. Values are synthetic. Select placement capacity only after node qualification. Pin the template, image, expected hardware shape and network profile for each placement. Preserve a common address range and VMID offset across all nodes.

```yaml
runner_isolation: isolated
allocation:
  running_limit: 1
  allocated_limit: 1
  cleanup_parallelism: 1
  lifetime_seconds: 900
  vmids: [3010, 3019]
  ipv4_hosts: [10, 19]
  vmid_offset: 3000
  subnet: 192.0.2.0/24
  gateway: 192.0.2.1
placements:
  - node: example-node
    capacity: 1
    qualified: false
    template: 900
    resource_pool: example-workers
    snippets: example-seeds
    attachment: example-access
    access_tag: 123
    firewall_group: example-policy
    ndp: null
    image_sha256: null
    policy_sha256: null
network:
  router_interface: example0
  route_origin: https://gateway.example
  prefix_max_age_seconds: 30
  dns: [192.0.2.2, 192.0.2.3]
  ntp: [192.0.2.4]
  lookup: check.example
admission:
  mode: inert
  startup_seconds: 90
```

Missing qualification, NDP selection or hashes must block deployment. Live use also needs explicit authorization, controlled egress, a proxy, trust bundle digest and approved HTTPS checks. Never put credentials in this profile. The route client performs one validated HTTPS diagnostics read, disables redirects, bounds the response and retains no routing table. Its tentative parser needs real sanitized schema confirmation. A fresh matching advertisement observation and rollover semantics must be supplied by the approved network design. Do not hardcode a delegated prefix.

## Operation

1. Start drained. Read the entire dedicated inventory and administrative setting. An explicit local release must establish known state and complete, empty inventory. A deployment that cannot determine the prior drain state stays drained. Startup never writes, adopts or destroys an existing worker.
2. Serialize reservation decisions. Use fresh allocation generation, instance, MAC, global and link-local EUI-64 addresses, runner name and seed references. Every row counts against total and placement capacity. Reserve running capacity conservatively before cloning and retain it until verified cleanup. No standby or recycling.
3. Verify the approved stopped, disconnected template. Issue only the fixed linked clone, verify placement and generation, bind seeds and one tagged VirtIO NIC, and apply the fixed guest firewall to an empty configuration. Reject inherited rules, changed group policy and any extra source. The adapter must verify template shape and actual stored and pending configuration. Never use a successful write as proof of effective enforcement.
4. Boot disconnected and recheck ownership, policy, prefix and port before and after connection. Require qualified native protection across transitions. Keep guest readiness within 90 seconds from start including reboot. Correlate the guest build generation with the approved image. Derive the allocation generation from controller state and the expected NoCloud instance. Never trust guest claims to identify a deletion target.
5. Inert workers cannot register. The job interface is exercised only by tests. The repository scale-set listener supplies aggregate demand and cannot authorize an individual assignment. Do not enable a registration adapter until a job policy has been approved. Require single-use issuance and delivery, no provider retries after uncertainty, no secret persistence and no resumption after interruption.
6. While running, check the worker on a bounded interval and terminate at completion, cancellation, deadline or invalidation. Drain stops new reservations and pending starts, sets desired capacity to zero and requests bounded cleanup. Verify ownership from trusted inventory, stop the worker, initiate revocation, await tasks, check for unknown tasks, verify ownership again, destroy owned resources and check absence. GitHub failures must leave local containment operational and the unresolved slot quarantined.
7. During manual recovery disable the old controller first. Reconcile every reserved VMID, IP, worker, task, private volume, snippet set and registration. Require positive ownership evidence before intervention. Preserve unresolved resources. Recheck the inventory after administrator cleanup, resolve the drain setting and explicitly release. Never carry an enabled flag or unfinished delivery across restarts.

The single-process registry is deliberately volatile. No distributed lease service, independent watchdog, recovery daemon or controller journal volume is required. Protected deployment configuration and full inventory visibility remain integration prerequisites. The operator must prevent concurrent controllers.

## Hosted validation

The branch-specific workflow tests only synthetic inputs. It runs the isolated tests with the race detector, vet, a dependency check, formatting and an image consumer check pinned by commit. It renders temporary network files without connecting the guest. Six and ten worker tests exercise logical capacity, never physical sizing. Verify native packet policy, ACLs, actual boot behavior and release artifacts separately before deployment.
