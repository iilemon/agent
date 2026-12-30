# Docker discovery and control on Linux

Discovery and control are separate capabilities. A compatible dashboard must
negotiate each connection. An older peer keeps the normal monitoring and task
paths. No discovery flag on the dashboard is required for a compatible peer.
Hiding containers in a UI does **not** turn collection off.

| Local selection, in precedence order | Result |
| --- | --- |
| `NDM_DOCKER_PROXY` is set, including an empty value | Only this local Unix path can be used. An empty value disables discovery. No fallback, no control. |
| `NDM_DOCKER_SOCKET` is set | Use this explicit local Unix path. Existing installations remain read-only unless control is separately enabled. An empty value disables discovery. |
| Neither is set | Offer discovery if the Linux default socket exists. Never advertise control through this selection. |

## Least privilege

Build the optional proxy separately from the agent release, from this source
tree on Linux with the Go toolchain specified by go.mod.

```sh
go build -mod=readonly -trimpath -o ./docker-proxy ./cmd/docker-proxy
go test -mod=readonly ./pkg/dockerdiscovery
```

Use a dedicated proxy account that alone can access the engine. The account's
primary group can be a dedicated read group. Give the agent membership in that
read group only. Keep the agent out of the engine group and remove all other
access to the raw socket, including any bind mounts. A read-only filesystem
mount of an engine socket does not prevent writes via its API.

Create a private directory owned by the proxy account and the read group,
mode 0750, in a trusted directory tree. Start with an unused absolute socket
path. Example arguments for an isolated lab with pre-provisioned paths follow.

```sh
./docker-proxy -upstream /run/lab-engine/engine.sock -listen /run/lab-view/read.sock -group
```

Set only `NDM_DOCKER_PROXY=/run/lab-view/read.sock` on the agent. Omit
`-group` for an owner-only socket. With `-group`, verify mode 0660 and
the actual group on the socket. Any allowed client can see all projected
containers on that engine. Do not share a socket between mutually untrusted
tenants. The proxy itself holds engine-level privileges. It constructs fixed
list, filtered container-event and single-ID start-time GET requests. It
returns a filtered inventory (including network metadata), event evidence
and Unix seconds, never full Inspect documents. It does not forward client
headers or arbitrary Docker requests. A proxy without start-time support may
leave uptime unknown. An invalid lifecycle stream invalidates cached times.

## Upgrade and local consent

Upgrade with control unset. Keep old explicit socket configurations unchanged
for application-level read-only use. A direct agent process still has the
OS privileges of the raw socket. Prefer the proxy for an enforced boundary.
`DisableCommandExecute` prevents management without disabling discovery.

Control requires **all** of the following at the same time.

* Linux, no proxy variable, an explicit absolute `NDM_DOCKER_SOCKET`, and
  exactly `NDM_DOCKER_CONTROL=1` on the agent.
* Command execution permitted locally, current discovery and delta
  negotiation, a control-capable dashboard, and server-side administrator
  authorization. An old peer cannot enable management.
* A new preview and confirmation for the exact object and operation. A
  delete also requires the container name and an exited object. No forced
  removal, volume removal or generic command forwarding is provided.

Apply environment changes by restarting the agent after resolving in-flight
requests. To revoke control remove the opt-in and reconnect. Old plans are
not reusable. Do not interrupt recovery to switch versions.

### Compose files

File edits additionally require a dedicated absolute `NDM_COMPOSE_ROOT`
and `NDM_COMPOSE_SINGLE_WRITER=1`. Leave that flag **unset** if any other
writer, deployment tool or synchronizer can change the tree. It is an
operator assertion of exclusive ownership. Directory flock only coordinates
cooperating processes. Atomic rename is not a conditional update against
an arbitrary writer. Use a local filesystem supporting flock and atomic
same-directory rename under trusted parents. The agent user must own the
root, project directory and single regular `<project>/compose.yaml`. Neither
directory may be group- or world-writable. The file must be mode 0600,
unlinked elsewhere, at most 64 KiB and free of symlinks. Only the supported
simple single-file service subset can be edited. The file can be reformatted.
The agent never runs Compose or updates a stack. File changes and the engine
are not an atomic transaction. No persistent backup or crash journal is made.

### Verification and recovery

Allow for a 7-second request limit, up to 5 seconds of read-only stop
verification and up to 12 seconds of health verification. After confirmation
checks the forward work window is 24 seconds within a 36-second total
budget. An existing outer deadline can shorten these windows. A longer
health start period can leave an operation unresolved. Stops request graceful
exit only. The engine may still be stopping after an HTTP timeout.

* `done` reports confirmed completion. `reverted` reports a verified return
  to the previous state. `refused` and `conflict` require checking eligibility
  or requesting a new preview.
* On `uncertain`, a timeout or a missing response, **do not resubmit**.
  Suspend other writers. Compare the original full ID, current name and ID,
  any retained `ndm-<first 24 old ID characters>` object, running state,
  health, pinned image, loopback bindings or actual resource limits against
  the preview and the project file. Preserve both objects and any volumes
  until the intended state is confirmed. An ambiguous result may leave the
  proposed file in place. Restore consistency under exclusive local control
  before making a fresh plan or rolling back binaries.
* Before downgrading, revoke the local opt-in, resolve outstanding outcomes
  and restore the matching agent configuration. Do not assume a historic
  branch name or previous version honors the current opt-in. Use the isolated
  read proxy and deny command execution to retain an enforced read boundary.
