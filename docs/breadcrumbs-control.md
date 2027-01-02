# Linux runtime control for breadcrumbs (EGRESS-379)

Proposed for review before implementation. Scope: an already installed client.
Installation, boot policy, configuration, updates and enrollment stay administrative.

## Authority

The user CLI accepts `status --json`, `on --json` and `off --json`. Status never
elevates. For a change, request StartUnit on exactly `egress-on.service` or
`egress-off.service` through the system manager. These root-owned oneshot units
run fixed absolute executable paths with literal internal operations. Neither
unit accepts a template instance, caller environment, file, interface or command.
Use a fixed system PATH, root-owned configuration, private temporary directory
and no shell. Reject extra arguments and refuse direct unprivileged execution
of internal operations. The client never invokes sudo or installs a policy.

Ship the policy with the root installer. Require the systemd manage-units action,
verb `start`, either exact unit, an active local session and membership in a
dedicated administrator-managed egress control group. Deny other subjects for
these control units. Do not grant general service management, unit-file changes,
restart, environment changes or direct access to WireGuard. If the action details
are missing, do not grant access. Disable interactive authorization in the CLI.
Report denial separately from missing installation or timeout. No fallback to
another privilege mechanism. Administrators remain able to manage the host.

## State transitions

Serialize operations with a root-owned runtime lock. Recheck actual state under
the lock. Duplicate requests are idempotent; conflicting transitions return busy.
Do not call platform.Enable or Disable: they change boot policy, and Disable
also affects the update timer and ignores some stop failures.

Before starting, record the current resolver backend, per-link DNS settings and
route ownership in a root-only transaction journal. Refuse a conflicting tunnel
or an unsupported resolver before changing anything. Start only the configured
client resources. Retain the original snapshot across duplicate starts. On stop,
stop the supervisor first, remove only tunnel and routing state acquired by this
transaction, and restore the prior DNS settings where egress still owns them.
Reconcile disappeared or replaced links with NetworkManager instead of applying
stale state to a reused interface index. Preserve unrelated VPNs and changes by
other owners. Verify stop and restoration, including after partial startup. On
failure keep recovery state, report incomplete cleanup and permit retry. Never
claim a successful off transition based only on the supervisor exiting.

## Read-only status

Combine systemd installation, boot enablement and runtime state with an atomic
root-published, world-readable snapshot under a root-only-writable directory in
`/run`. Bind the snapshot to the current service invocation and expire stale
observations. Do not trust the temporary install readiness marker. Export only
schema version, installed, enabled at boot, runtime state, full/split/DNS-only
mode, direct/relay path, health and DNS ownership. Unknown values are explicit.
No keys, endpoints, raw logs, unit arguments or resolver contents. Distinguish
starting (including relay negotiation), healthy, degraded, failed and stopped.
Bound waits and expose pending startup rather than declaring immediate failure.

## Verification before rollout

Use isolated systemd and polkit fixtures. Check group members and nonmembers,
inactive and remote sessions, wrong verbs, lookalike units, missing details,
extra arguments and denied calls. Confirm no other unit becomes controllable.
Exercise concurrent requests, relay startup, stale snapshots, partial failures,
crash recovery, existing third-party routes, DNS overrides and link replacement.
Compare DNS, routes, boot enablement and timer state before on and after off.
Ensure unprivileged status works without either breadcrumbs daemon or breadd.
