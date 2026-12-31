# Docker discovery and control on Linux

Collection requires `nezha-docker-discovery=1`, `nezha-docker-delta=2` and `nezha-docker-keys=1`
on each connection. Missing, duplicate or unsupported capabilities leave the
native monitoring and task streams unchanged. Control is negotiated separately.
With events available, inventory is reconciled every five minutes. If the event
stream fails the agent polls every 30 seconds until it reconnects. Hiding
containers in a UI does **not** turn collection off.

| Local selection, in precedence order | Result |
| --- | --- |
| `NDM_DOCKER_PROXY` is set, including an empty value | Only this local Unix path can be used. An empty value disables discovery. No fallback, no control. |
| `NDM_DOCKER_SOCKET` is set | Use this local Unix path. An empty value disables discovery and control. |
| Neither is set | Use the Linux default socket if present. |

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

## Management

On Linux a compatible Agent and Dashboard negotiate management automatically
when the agent can use the default or configured local Docker socket and
commands are allowed. This grants no new OS permissions. For read-only access
use the isolated proxy or set `DisableCommandExecute`. A direct agent retains
the OS privileges of its socket.

Control requires **all** of the following at the same time.

* Linux, no proxy variable and an absolute local engine socket.
* Verified TLS or a literal loopback dashboard connection. Insecure TLS
  disables control. Keep any reverse proxy and local transport trusted.
* Command execution permitted locally, current discovery and delta
  negotiation, a control-capable dashboard, and server-side administrator
  authorization.
* A new preview and confirmation for the exact object and operation. A
  delete also requires the container name and an exited object. No forced
  removal, volume removal or generic command forwarding is provided.

Apply environment changes by restarting the agent after resolving in-flight
requests. Old plans are not reusable. Do not interrupt recovery to switch versions.

### Compose files

Discovery sends only a Compose flag. Start, stop, restart and delete use
the individual Engine ID and never need a project or CLI. A subsequent
Compose run may recreate a deleted container.

A command-enabled administrator with access to the server can request the
original YAML, including **all secrets**, without additional configuration.
Use only with trusted administrators, engine, project authors, plugins, local
.env and dependencies. Labels alone cannot establish ownership. Optionally
restrict access to one local tree with `NDM_COMPOSE_ROOT`. If set, this must
be a clean absolute directory other than `/`. An empty or invalid value denies
access. The limit applies to the project file. Compose can resolve external
references and grant host privileges.

* One UTF-8 .yml or .yaml file up to 64 KiB in its labeled working directory.
  Custom `-p` and `-f`, spaces, nested paths and static container names work.
  Ambiguous paths, multiple files, remote sources and links are unsupported.
* Agent-owned directory and single-link regular file without shared writes.
  Reading permits a read-only directory, file or filesystem. Single-file
  bind mounts remain unsupported. Editing requires a writable directory and
  file (0600, 0640 or 0644).
  Ancestors must belong to root or the agent, without shared writes except
  root-owned sticky parents. Requires openat2 and a local filesystem such as
  ext4, XFS, tmpfs, overlay, Btrfs or F2FS. No ACLs or extended attributes.
* Reading requires a unique local project and service instance with matching
  image and name, even when stopped or unhealthy. A conflicting Compose hash
  blocks access. If the CLI cannot resolve the hash, the file must identify
  the service, image and container name without interpolation, and the engine
  image ID must match the Compose label.
* Preview and confirmation require a healthy running instance, a matching
  `config --hash`, Docker at `/usr/bin/docker` or `/usr/local/bin/docker` and a
  system Compose plugin. The CLI runs in a restricted environment. Validate
  the proposed file with `config -q` and compare resolved models in memory.
  Only the target service can change. Keep its name, image, single instance
  and persistent volume identities for recovery. Builds and providers are
  unsupported. The agent writes the submitted text and runs
  `up -d --no-deps --no-build --pull never -- SERVICE`. This may recreate
  the selected container and discard its writable layer.

Exclude other writers. Advisory locks and a file revision cannot make the
Engine and atomic file replacement transactional. Replacement preserves
owner, group and mode. The original is kept in memory for verified recovery
during this operation only. Maintain an independent backup before editing.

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
