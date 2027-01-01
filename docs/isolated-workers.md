# Disconnected worker admission contract

This is an offline integration target. The normal controller rejects `runner_isolation: isolated`. No production adapter is installed. Never select the earlier external pilot mode as a substitute. The contract package and synthetic authority can be exercised independently of the existing pool and scaler.

## Configuration proposal

The following is a design sketch for a separate, strictly decoded profile. It cannot start a controller. Reject unknown fields, missing approvals, and inconsistent ranges. Use the actual image digest from verified provenance and a canonical digest covering group contents, gateway policy, attachment, selected mode and dependencies. Do not store credentials in YAML.

```yaml
runner_isolation: isolated
allocation:
  node: example-node
  resource_pool: example-workers
  running_limit: 1
  allocated_limit: 1
  standby: 0
  recycle: destroy
  vmids: [3010, 3019]
  ipv4_hosts: [10, 19]
  vmid_offset: 3000
  subnet: 192.0.2.0/24
  gateway: 192.0.2.1
  journal_dir: /var/lib/controller/isolated
network:
  attachment: example-access
  access_tag: 123
  router_interface: example0
  route_origin: https://gateway.example
  prefix_max_age_seconds: 30
  advertisement_authority: required
  address_generation: eui64
  dns: [192.0.2.2, 192.0.2.3]
  ntp: [192.0.2.4]
  lookup: check.example
  firewall_group: example-policy
  ndp: null
admission:
  mode: inert
  startup_seconds: 90
  authority: required
  assignment_guard: required
  policy_sha256: null
  image_sha256: null
  proxy: null
  trust_bundle_sha256: null
  https_checks: []
```

Null NDP and missing digests deliberately reject admission. The real profile also requires a dedicated snippet storage ID. Only static /24, a single access tag, exact host sources, no trunks, no HA, no migration, no autostart and no standby are in scope. Apply CPU, memory, disk and linked-clone shape as independently checked template constraints. No public IPv6 prefix is configuration. Fetch only the routing diagnostic over validated HTTPS with a separate service identity. The candidate parser expects an array with numeric destinations, netif, inet6, U and link#N. Verify the installed version's sanitized schema before enabling. Reject ambiguity, multipath and stale metadata. Only prefix, observation time and revision survive. Independent router advertisement freshness and a policy revision watch are mandatory.

## Authority boundary

1. Require authoritative vacancy including external residue. Reserve the global permit and slot together under one directory lock in a private durable directory. Each record includes a random generation, node, VMID, fresh MAC, IPs, instance, runner name, policy and profile hashes. All non-released states occupy the permit. The directory must survive controller replacement. Never initialize an empty replacement volume as permission to allocate.
2. For every mutation send the generation, expected phase, request identity, binding and policy hash to a trusted authority. The generation plus phase is the operation key. The authority must reject stale or duplicate operations at execution, including queued calls. Persist intent before submission and the returned task before awaiting completion. An uncertain outcome enters containment and inventory reconciliation. Never replay mint or delivery. The prototype is a single-host journal with atomic replacement and file/directory sync. It cannot fence other hosts or enforce remote writes.
3. Clone an already disconnected, stopped template. Verify shape, placement, final MAC, private volumes, seed contents and references. Only plan firewall writes against an independently verified empty configuration. Verify exact positive sources including any generated entries. Reject negations, extra rules, aliases, ranges or unknown data before normalization. Require readback plus independent evidence of effective enforcement. Arm external expiry while stopped.
4. Boot disconnected. Before and immediately after link activation require the actual port, access tag, group revision, source binding, helper and default actions, first-packet and continuous transition proof, peer and gateway enforcement. Evidence must be authenticated, short-lived and bound to the generation and observation revision. Require per-mutation revalidation by the authority. A successful write or guest report is insufficient. Recheck on policy, prefix and lease events and on a bounded periodic timer. The adapter must expire access independently of controller availability.
5. Check operational readiness against the 90-second deadline measured from boot. An inert worker never mints. Live operation needs explicit egress and job authorization and an independently enforced restriction on every eligible assignment. Bind repository, workflow, immutable SHA, input digest, run, job and attempt. An in-memory broker must hold JIT bytes, journal only the runner name, registration ID, expiry and delivery intent, issue once and deliver once. Verify the actual assignment through GitHub independently. A post-start audit cannot authorize execution.
6. On drift, expiry, failure or restart, fence and isolate the identified generation, stop it, initiate revocation, drain local tasks and expiry actions, remove proven resources, await tasks and reconcile both inventories. Revocation initiation is a nonblocking request to a durable adapter. Keep local cleanup independent of GitHub. Independent absence evidence must cover VM, disks, seeds, ports, firewall, host connection tracking, gateway states, neighbors, tasks, expiry actions, registrations and local records. Quarantine uncertainty. Keep fencing through final atomic release. Never rewrite a running source list during rollover.

The package supplies one-shot operations, monitor checks and interfaces. A trusted event supervisor, persistent external fencing, authenticated evidence transport, provider adapters, a JIT broker and a job eligibility mechanism are still required. A mock assertion is never sufficient in production.
