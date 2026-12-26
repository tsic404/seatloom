# Seatloom operations

Covers build, packaging, install/upgrade, readiness, capability gating and
diagnostics. Every command below was run on the development host described in
`docs/support-matrix.md` unless it is marked 待证.

## Build

```sh
cargo build --workspace
cargo test --workspace
cargo run -p seatloom-protocol --bin seatloom-conformance -- conformance
bash scripts/smoke.sh
```

CI (`.github/workflows/ci.yml`) runs formatting, clippy with `-D warnings`, the
tests, the conformance fixtures, the smoke test, `bash packaging/tests.sh` and
a line-coverage gate of 80%. The packaging gate builds clean artifacts,
verifies reproducibility, install/upgrade/downgrade refusal and runs the
same-UID endpoint/view probe inside a user+mount namespace. If the runner
cannot create those namespaces, the script reports `BLOCKED` and exits
non-zero; it never skips the probe silently.

## Package

```sh
bash packaging/build.sh
```

Inputs:

| Variable | Meaning |
|---|---|
| `SEATLOOM_RELEASE_VERSION` | release version recorded in the package identity; defaults to the workspace version |
| `SOURCE_DATE_EPOCH` | tarball timestamp; defaults to the commit time |
| `OUT_DIR` | output directory; defaults to `dist/` |
| `PROFILE` | `release` (default) or `dev` |
| `CARGO_TARGET_DIR` | standard cargo target directory |

The script refuses a dirty tree: the embedded commit must identify exactly the
bytes that were built. It remaps the source root, strips symbols, sorts tar
members and fixes owner/mtime, so two clean builds of the same commit and
version produce the same sha256.

Artifact layout:

```text
seatloom-<version>-<target>.tar.gz
seatloom-<version>-<target>.tar.gz.sha256
  bin/seatloomd
  bin/seatloom-example-producer
  bin/seatloom-support
  share/doc/seatloom/{README.md,docs/*.md}
  share/seatloom/package.env        # shell-readable identity
  share/seatloom/package.json       # machine-readable identity
  share/seatloom/support-matrix.json
  share/seatloom/MANIFEST.sha256
```

## Install and upgrade

```sh
# install (checks the sidecar checksum, the binary identity and readiness)
sudo bash packaging/install.sh dist/seatloom-0.1.0-x86_64-unknown-linux-gnu.tar.gz \
    --prefix /usr/local

# unprivileged verification into a temporary prefix
bash packaging/install.sh dist/seatloom-0.1.0-x86_64-unknown-linux-gnu.tar.gz \
    --prefix "$PWD/prefix"
```

The installer keeps every version under `<prefix>/lib/seatloom/<version>-<target>` and points
`<prefix>/lib/seatloom/current` at the selected one; binaries in `<prefix>/bin`
are symlinks into `current`. The previous version stays on disk.

- **Upgrade**: install a newer archive over the existing prefix. The installer
  records `PREVIOUS_VERSION` in `<prefix>/share/seatloom/installed.env`.
- **Downgrade**: refused with exit code 3 unless `--allow-downgrade` is passed.
  A rollback is an intentional downgrade: pass the flag and the previously
  installed archive.
- **Readiness**: after installing, the script starts the *installed* daemon
  with `--backend headless --session none --input none`, waits for its ready
  file, queries the installed `seatloom-support` over the control socket and
  fails unless `buffer.v1` is announced. `--no-check` skips that probe.
  Headless proves process, socket, protocol and identity readiness only; it is
  not physical output evidence.

Identity checks:

```sh
seatloomd --package-identity            # {"name":"seatloomd","version":...,"commit":...}
cat /usr/local/share/seatloom/package.env
seatloom-support                        # matrix + package identity
```

## Run

```sh
seatloomd \
    --producer-socket /run/seatloom/runtime/producer.sock \
    --control-socket /run/seatloom/runtime/control.sock \
    --output primary=1920x1080 \
    --ready-file /run/seatloom/runtime/ready \
    --backend auto --session auto --input auto
```

`--backend drm` never falls back to headless; `auto` falls back with a warning
when no device stack is available. The ready file contains `ready` plus the
input state. The log line `capability tiers announced: …` is the effective
announcement: it lists `buffer.v1` alone unless input routing is effective, in
which case `input.v1` follows. The control-plane `SupportInfo` reports the same
effective set, and `input.v1` is never announced by the static table alone.

## Display manager and Greeter

`seatloomd --display-manager` is the formal boot/VT login entry (C-R6 /
C-R6-P). It is started by `seatloomd.service` under the package's dedicated
non-root service account and reads all deployment values from a protected
deployment config (`--deployment-config`). It presents the built-in trusted
Greeter per Seat, authenticates through PAM, starts a per-Seat narrow
`session-anchor` and returns to the Greeter on logout. The daemon never treats
a successful authentication or a spawned process as a desktop: the Seat moves
to `preparing` and reaches `desktop` only after the session compositor becomes
the active producer and its first frame is actually presented.

### Protected deployment config

The protected C-R6-P deployment values are release-owned, not application ABI,
and never selectable by a runtime requester. `seatloomd` embeds no default for
them: a missing, invalid or unprotected value fails closed as `unconfigured`
and no Seat is exposed. The file must be a regular JSON file, owned by root or
the service UID, with no group/other permission bit (mode `0600` or stricter).
The path is opened `O_NOFOLLOW` and the file type, size, mode and owner are
verified with `fstat` on the same descriptor that is parsed, so a path swap
cannot substitute another file. Required keys:

| Key | Meaning |
|---|---|
| `generation` | deployment generation label |
| `anchor_executable` | absolute path of the narrow anchor entry (may be the same binary) |
| `anchor_entry` | fixed anchor entry; this build accepts `session-anchor` |
| `user_session_entry` | absolute fixed human-login session entry; re-read from this protected config at submission and PAM handoff and required to match `--session-command` |
| `seat_unit_template` | static per-seat template instance pattern `<prefix>@%i.service` (`%s` alias); `SystemSeat` is escaped with `systemd-escape` and must round-trip |
| `service_account`, `service_uid` | dedicated non-root account and its numeric UID (resolved locally, never defaulted) |
| `greeter_pam_service`, `user_pam_service` | separate device-session and human-login PAM service literals |
| `user_pam_runtime_view` | C-71-B1 immutable human-login PAM runtime view for the config generation: `library`, effective `service_policy`, recursively `included_policies` and referenced `modules`, each with an absolute path and `sha256`; a missing or mismatched file fails the acceptance proof. The authority instance retains the verified library, policy, includes and modules in sealed anonymous descriptors and exposes the effective policy under the declared service name through a process-local path redirect, so PAM keeps the declared `PAM_SERVICE` identity while same-UID peers cannot replace the view |
| `greeter_pam_stack_verified` | `true` only when the greeter stack has paired `pam_systemd` registration and teardown |
| `channel_path`, `channel_mode` | protected local anchor channel path and mode (owner rw, closed to other users) |
| `systemd_version_min`, `logind_version_min` | supported platform versions |
| `take_control_timeout_ms`, `session_start_timeout_ms`, `login_accept_timeout_ms` | manager/logind call, anchor session-start and login-acceptance bounds |
| `seats` | accepted logical seats: `logical_seat`, `system_seat` (logind name), `card` |
| `release_tier`, `avatar_authority`, `avatar_formats`, `avatar_max_bytes`, `avatar_max_pixels` | release tier and avatar profile bounds |

This narrowed entry does not enable VT allocation. A deployment config that
still carries `vt_allocation`, `vt_timeout_ms`, `pause_timeout_ms` or a
per-seat `vt` is rejected as `unconfigured` instead of silently ignoring the
request.

### Managed device sessions and anchors

Configured Seats are candidates only: `seatloomd` connects to the current
logind owner and requires `ListSeats` to list the configured `system_seat`
before it starts an anchor instance or opens a device session for that Seat.
A missing or unknown seat is refused without disturbing seats that were
already proven. An authority-bound lifecycle subscription stays alive even
with zero proven Seats: it re-reads the current Seat directory after every
subscribe or resubscribe, adopts a listed configured Seat that is not running
under a fresh monotonic routing id, and accepts `SeatNew`/`SeatRemoved` only
from the current logind owner and manager object after checking the current
authority. An authority-confirmed removal withdraws the public route at
acceptance and starts one 500 ms missing-proof budget. Every Seat in the
confirmed batch has its route withdrawn and its observable isolation verdict
recorded before stop-scanout, session release or worker joins begin. The
Engine is quarantined as soon as its lock is available; if the lock stays
contended, the lock-free effect latch sealed at acceptance is the observable
isolation verdict, so blocked cleanup of one Seat cannot postpone another.
Every producer socket `sendmsg`, trusted-input push, readiness transition and
DRM atomic commit takes the same per-Seat write-port gate after preparation and
before the irreversible write, so a seal that acquires the gate first publishes
nothing. A DRM commit releases the write-port gate immediately after
`drmModeAtomicCommit`; `wait_flip` and plane evidence run afterwards as the
completion receipt, and missing evidence isolates the output without recycling
its framebuffers or tickets. A write that won the gate before the seal remains
in the old ledger and does not extend the shared isolation budget. Retirement
closes the write-port gate without waiting: a free gate is recorded as
write-port closed (`fail-closed` proven), while an occupied gate is recorded as
write-port unknown and quarantined, keeps its generation, device and tickets,
and leaves cleanup and same-domain candidates unsettled.
Retired Seats keep their sealed Engine, closed session, anchor and unsettled
trusted record; a later candidate sharing a still-unsettled or quarantined
control domain starts isolated, and a same-name Seat gets a new generation
rather than reusing the old ledger. Seat removal itself never requests
closing the live login or terminates user processes.

Each proven Seat subscribes to its own authority-bound logind event stream. A
cooperative pause seals the effect latch before any wait, stops scanout and
answers `PauseDeviceComplete` once within the signal's single deadline; a
`force`, `gone`, owner change or stream loss isolates the Seat instead. A
`ResumeDevice` installs only a newly proven device fd, and a proven resume
commits the new generation's safe surface while the temporary pause latch is
still set before reopening the gate. A permanent force seal refuses that frame
and keeps the gate closed; a failed or unproven pause leaves the Seat isolated.

Each proven Seat also opens trusted input devices through its controlled
logind Session (`TakeDevice`) and a managed libinput opener. A cooperative
input `PauseDevice` suspends the old open instance and answers
`PauseDeviceComplete` once within the signal deadline; `force` or `gone`
withdraws readiness and gets no cooperative answer. `ResumeDevice` only
queues the replacement fd, and the opener activates it only after re-proving
authority and the returned device identity. Events captured from an older
open instance are rejected per `device_id`, so stale input can neither be
delivered nor restore readiness.

#### Per-seat supervision unit

The release installs one static `.service` template
(`packaging/seatloom-session-anchor@.service`); Seatloom never creates
transient units. `seat_unit_template` is the complete instance-name pattern
`<prefix>@%i.service` (the `%s` spelling is accepted as an alias). The runtime
maps each `SystemSeat` by substituting the template placeholders and then
applying the target systemd version's default `systemd-escape <seat>` string
escape; the result must be a valid unit instance that `systemd-escape
--unescape` restores to the original Seat. A missing template, an invalid
result, a template that is not statically installed, a fragment whose owner,
mode or fixed-entry text is untrusted, or an effective unit that resolves to
another fragment or carries drop-ins refuses the Seat. The installed fragment
is opened once with `O_NOFOLLOW`, verified and parsed from that same
descriptor; `GetUnitFileState`, `ListUnitFiles`, unit properties and
`ListUnits` must agree.

`seatloomd` serializes each Seat's start: it confirms the template unit is
loaded and the full instance is inactive with no queued job, commits the
pre-start trusted record, and calls `StartUnit(<instance>, "fail")`. It never
uses `replace`, `replace-irreversibly` or `isolate`, and it never calls
`StopUnit`, because a stable-unit-name stop cannot be bound atomically to a
checked `InvocationID`. The template declares:

- `Requisite=seatloomd.service` and `After=seatloomd.service`, so a direct
  start fails when the service is not active instead of pulling it up;
- `StopPropagatedFrom=seatloomd.service` for stop propagation only, never
  start or restart propagation;
- the dedicated non-root `seatloom` execution identity, a fixed
  `--session-bootstrap --deployment-config <path> --unit-instance %N`
  `ExecStart`, `KillMode=control-group` and `CollectMode=inactive-or-failed`.

`BindsTo=`, `PartOf=`, `Restart=`, `WantedBy=`, `Wants=`, `Requires=` and
aliases are forbidden; no other unit may pull the instance in. A service stop
or restart delivers a stop request that enters the template's bounded drain
hook: it asks the anchor to close its paired PAM session, waits the configured
session-start timeout, and only then signals an identity that still matches
the recorded instance. Any unprovable group receives zero signals, keeps the
record and stays isolated.

The narrow bootstrap runs in the template's control group, holds the actual
anchor's pidfd, and hands off over the protected channel. The anchor runs
PAM, becomes the Session creator and leader, and holds the paired PAM close
handle. Two process-identity groups are recorded separately and must both
match before any stop signal: the narrow bootstrap (`InvocationID`, manager
`MainPID`, its start time and pidfd) and the anchor (`InvocationID`, anchor
PID, its start time, pidfd, and logind `Leader`/Session association). After
the bootstrap's channel to `seatloomd` disconnects it may only finish its own
Session; it may not create or register another.

After `StartUnit` returns, `seatloomd` reads back the manager's `Version`,
unit `InvocationID`, `MainPID` and start time and commits them to the trusted
record. The narrow bootstrap reports the same `InvocationID` from systemd's
`INVOCATION_ID`; the record permits PAM only after the read-back succeeded,
the current unit instance still matches immediately before release, and both
pidfds match. The anchor then connects to the protected channel, resolves the
deployment account, applies the trusted greeter environment (`XDG_SEAT` and
`XDG_SESSION_CLASS=greeter`; this narrowed entry allocates no VT and sets no
`XDG_VTNR`/`XDG_TTY`), opens the dedicated greeter PAM device session with
the service account as `PAM_USER`, and reports the created Session ID with a
live pidfd and process start time. A PAM success that did not register a
logind Session is a failure.

#### Trusted startup records and restart reconciliation

The packaged tmpfiles entry creates `/run/seatloom` (root, `0755`),
`/run/seatloom/managed-sessions` (dedicated service UID, `0700`) and
`/run/seatloom/runtime` (dedicated service UID, `0700`, for the producer,
control, ready and protected channel endpoints) on the
`/run` tmpfs; `seatloomd.service` has no `RuntimeDirectory=seatloom`, so the
directory survives a service stop/start and does not survive a reboot. Each
Seat has one final record named by its full template instance, owned by the
service UID with mode `0600`. `seatloomd` is the only writer; the bootstrap
and anchor never inherit the record file or directory handles, and the
template hides `/run/seatloom/managed-sessions` from its mount view with
`InaccessiblePaths=` even though it shares the service UID. Records hold no
credentials, device fds or reusable registration grants.

Every commit creates a `0600` regular file exclusively in the same directory,
writes the complete canonical encoding with a SHA-256 digest, `fsync`s the
file, atomically replaces the final record and `fsync`s the directory before
the corresponding action continues. Reads do not follow symlinks. The reader
checks the parent path, directory and file type, owner and permissions,
record version, digest, stage fields and Seat mapping; a crash leftover
temporary file is never replayed and is removed only after the directory is
validated. Incomplete, unknown-version, wrong-boot or untrusted final records
are not used for cleanup and keep the affected Seat isolated.

The four commit barriers, each written before the action it enables:

1. **Before `StartUnit`**: format version, kernel boot ID, service generation,
   Seat probe generation, `SystemSeat`, expected UID, full unit instance and
   the prior inactive/no-job read-back (no invocation ID yet).
2. **After `StartUnit`, before PAM release**: manager `InvocationID`, bootstrap
   `MainPID`/start time, anchor PID/start time, system bus ID, current unique
   logind owner and the two matching pidfds. If the `StartUnit` reply is
   unknown, only a unique live instance from this allowed start path may be
   adopted under the same rules; multiple calls, no matching instance or an
   undetermined `InvocationID` never releases PAM and becomes isolated.
3. **Before registration**: logind `Id`, object path, `User`, `Seat`, `Class`,
   `Leader`, `Scope` and `TimestampMonotonic`, obtained by reverse lookup from
   the live anchor and required to match the recorded anchor identity.
4. **Before `TakeControl(false)`**: the control connection's unique bus name
   and bus ID, marked `take_control_pending`; success, timeout, disconnect or a
   late receipt never removes the pending item until the generation settles.

On restart, after cutting the old runtime group and control connections and
sealing the Seat effect gate, `seatloomd` replays each final record against
the current kernel, systemd, system bus and logind authorities. Queries and
cleanup are pinned to the current bus ID and unique logind owner; a recorded
authority that no longer matches cannot justify cleanup. A unit must match
the same `InvocationID`; a process must match boot ID, PID and start time.
Signals go only through pidfds proven to belong to the recorded anchor or
bootstrap; there is no `StopUnit` by unit name and a replaced instance gets
zero signals. A record that stopped before the `TakeControl(false)` barrier
proves only that this attempt had no control request, device share, copy or
scanout; it does not alone establish `Exited`, which still requires the
manager and logind readbacks below. The three outcomes are:

- **Exited**: the manager confirms the full unit instance has no active
  instance or start/stop job, no recorded anchor PID/start time is live, the
  current logind explicitly confirms the old Session is absent (or the record
  proves PAM was never released), and no control request, device share, copy
  or old scanout remains for this attempt. Only the final record is deleted;
  no Session cleanup is sent. When the record stopped before `TakeControl`,
  the stage proof supplies the last clause; it still cannot bypass the
  manager, process and logind checks.
- **Released**: the record proves the old anchor/Session/control objects
  belong to this attempt and the unit, processes, Session and control request
  have each been settled; device shares and copies are settled; the endpoint
  authority confirmed the old scanout stopped, or an independent trusted
  rescue confirmed a safe replacement and read it back. A rescue confirmation
  is bound to the exact boot ID, unit instance, generation and invocation and
  is consumed only for the old-scanout obligation; it never settles control,
  device shares, copies, Sessions, units or processes. After a
  `TakeControl(false)` request there is normally no production readback for
  old shares, copies or scanout, so the seat falls to `Needs isolation` unless
  each obligation is independently proven.
- **Needs isolation**: everything else — a damaged record, an unknown start
  job or `InvocationID`, a live instance with unproven ownership, unreadable
  authority, a replaced object, failed cleanup/scanout confirmation or a
  lingering conflict. The record is retained, the effect gate stays closed,
  no unproven object is signalled or stopped by unit name, and no new
  instance of the same unit may start until independent rescue resolves it.

Records do not survive a kernel reboot. A first boot with no final record is
only an empty initial state when old jobs, live instances, Sessions, control
requests and unsettled scanout/device objects are all independently excluded;
a clean systemd/logind directory alone is not enough. This narrowed entry has
no production readback source for old control requests, device shares, copies
or scanout, so both a first boot with no final record and a seat that crashed
after `TakeControl(false)` stay isolated until the designated independent
rescue path proves the missing obligations. An isolated seat is not resumed
automatically. This fail-closed outcome is part of the contract, not a defect.

Only after all criteria for Exited or Released hold and no object remains
quarantined is the final record deleted and the directory synced; only then
may a new `InvocationID`, generation and authorization admit the Seat. A
restart or new record never overwrites an unsettled old one.

`seatloomd` then opens one independent logind connection per Seat. Before any
control it verifies the current unique logind owner, resolves the Session via
`GetSessionByPID` and `GetSession` to the same object, and checks
`Session.Id/User/Seat/Class/Leader/Active` and `Seat.ActiveSession` against the
anchor registration. It calls `TakeControl(false)` and only then requests
`TakeDevice(major,minor)` on the same connection, accepting the returned fd
only when its `fstat` device number matches the configured card and the GPU
parent/connector topology (`DeviceNode`). `force=true`, a mismatched card, a
rejected `TakeDevice` or a mismatched fd refuses that Seat without disturbing
healthy Seats. Seats that share one verified control domain (the same GPU
parent from sysfs, falling back to the verified `rdev`) are isolated together
because independent write/scanout scope is not proven; a different connector
list on the same GPU does not split the domain.

This narrowed entry establishes the device session and proves the initial
`TakeControl(false)`/`TakeDevice` grant; it does not install the per-Seat
logind event worker for cooperative `PauseDevice`, `ResumeDevice`,
`force`/`gone`, owner changes or seat removal, and it does not open a managed
input share. Those capabilities are carried by separate work and are refused
rather than half-enabled: `vt_allocation`/`vt_timeout_ms`/`pause_timeout_ms`
and per-seat `vt` values fail closed as `unconfigured`, and the managed entry
starts no per-Seat libinput source or input worker.

The managed ready file reports `ready`, `input=disabled`,
`greeter=unavailable`, `seats=N` and `managed-sessions=proven`. It does not
claim Greeter readiness: this narrowed entry has no trusted input production
path, so the Greeter surface stays closed until that fixture exists.

### Greeter, authentication and login

The built-in Greeter follows ADR-019 (no trusted system/seat labels) and
ADR-021 option A: there is no pre-login availability precheck and no
"checking" / "ready" message before submission. Account and password are
two steps (account → Next → password → Sign in) with Cancel and
Rescue always reachable; a single historical account may start on the
password step with the selector absent. On submit the daemon checks its
configured dependencies within the login-acceptance bound; an authentication
failure clears account and password, returns focus to the account field
and requires an active resubmit. Secrets move only from the trusted form into
the bound PAM challenge and are zeroized on failure, cancellation and timeout;
they never enter the environment, command line, diagnostics or trace.

Submission is accepted only while the presented form is bound to the current
challenge generation. The configured `login_accept_timeout_ms` starts at the
submission instant and does not move afterwards; a result that arrives after
the window, or after a generation change, withdraws the challenge and delivers
no secret.

The managed path uses the deployment's `user_pam_service` for human login and
`greeter_pam_service` for the anchor's device session (`--pam-service` is only
the non-managed path flag). Logout ends only the user instance, keeps the
device Session open and returns to the same Seat's Greeter without switching
VT.

### Run and install

Foreground run (the formal unit sources `/etc/seatloom/seatloomd.env`). A
LUWE deployment sets `SEATLOOM_SESSION_COMMAND` to its `luwe-session`:

```sh
export SEATLOOM_DEPLOYMENT_CONFIG=/etc/seatloom/deployment.json
export SEATLOOM_SESSION_COMMAND=/path/to/deployment/session-agent
sudo seatloomd \
    --display-manager \
    --deployment-config "$SEATLOOM_DEPLOYMENT_CONFIG" \
    --session-command "$SEATLOOM_SESSION_COMMAND" \
    --producer-socket /run/seatloom/runtime/producer.sock \
    --control-socket /run/seatloom/runtime/control.sock \
    --ready-file /run/seatloom/runtime/ready
```

Starting `--display-manager` without `--deployment-config` or
`--session-command` stops at startup with exit code 2 and a diagnostic naming
the missing configuration; it never substitutes a default. The legacy
`--seat`/`--backend`/`--session`/`--input`/`--pam-service`/`--seat-device`
flags still drive the non-managed logical-Seat path and are not a fallback for
the managed deployment.

Install the packaged unit, PAM stacks and a release-owned deployment config
(adjust the prefix if the package was installed elsewhere than `/usr/local`):

```sh
sudo install -Dm644 /usr/local/share/seatloom/seatloomd.env.example \
    /etc/seatloom/seatloomd.env
# Write /etc/seatloom/deployment.json with the release's protected values,
# owned by root or the service account and mode 0600.
sudo install -Dm644 /usr/local/share/seatloom/seatloomd.service \
    /etc/systemd/system/seatloomd.service
sudo install -Dm644 /usr/local/share/seatloom/seatloom-session-anchor@.service \
    /etc/systemd/system/seatloom-session-anchor@.service
sudo install -Dm644 /usr/local/share/seatloom/tmpfiles.d/seatloom.conf \
    /etc/tmpfiles.d/seatloom.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/seatloom.conf
# Install each PAM stack under the literal service name chosen by the release:
sudo install -Dm644 /usr/local/share/seatloom/pam.d/seatloom /etc/pam.d/<user_pam_service>
sudo install -Dm644 /usr/local/share/seatloom/pam.d/seatloom-greeter /etc/pam.d/<greeter_pam_service>
sudo systemctl daemon-reload
sudo systemctl enable --now seatloomd
```

`packaging/pam.d/seatloom` is the human login stack (pam_unix + paired
`pam_systemd`); `packaging/pam.d/seatloom-greeter` is the machine-session
stack (no password prompt, scoped to the service account, paired
`pam_systemd` registration and teardown). The literal PAM service names are
release values and must match the deployment config.

Both `seatloomd.service` and the per-seat template run as the dedicated
non-root `seatloom` account. `seatloomd` has only `CAP_SETUID` and
`CAP_SETGID` (to enter the authenticated user session); it does not join
generic device groups or take device nodes directly — devices arrive only via
the proven `TakeDevice` grant. `seatloomd.service` starts on `graphical.target`
and conflicts with the VT getty; it must not use `RuntimeDirectory=seatloom`
because the packaged tmpfiles entry owns `/run/seatloom` and
`/run/seatloom/managed-sessions` (see the trusted startup records section).
The runtime endpoints live in `/run/seatloom/runtime`, the only directory
writable by the non-root service UID; the record directory and its parent
stay outside it.
The control socket is root-owned through `--authority-uid
0`, so privileged recovery and test actions can use:

### Multi-Seat operation

The managed `--display-manager` path takes its Seat list from the `seats`
array of the deployment config; the flags below drive the non-managed
logical-Seat path and are not a managed fallback.

Logical Seats are owned and configured by Seatloom (C-45/C-85), not enumerated
from logind and not identified by Linux seat names. Pass the complete
deployment list with repeatable `--seat NAME` or
`SEATLOOM_SEATS=NAME,NAME`; there is no implicit `seat0` and no logind seat
directory scan. `--seat-name NAME` is only an optional allowlist filter over
the configured logical Seats and refuses names that do not intersect it.
Each logical Seat gets its own Engine, Greeter View/challenge, backend and
worker threads; IDs are opaque and assigned in configuration order.

A logical Seat with physical output must map its DRM card with
`--seat-device NAME=PATH` or `SEATLOOM_SEAT_DEVICES=NAME=PATH,...`; physical
multi-Seat deployments require a complete mapping and a missing mapping is
refused before any device is opened. `--session none` opens the assigned nodes
through the deployment's `seatloom` account/device permissions. `--session
auto|libseat` opens at most one host-wide libseat device-access chain for the
console; it does not create or identify logical Seats. When the host session
cannot open an assigned card the daemon uses the deployment device permissions
for that card. Two logical Seats mapped to the same underlying DRM card are
both isolated under C-89 instead of being presented as independent. The
non-managed logical-Seat path still defers Seat removal and retirement-query
semantics to TSI-5334; the managed `--display-manager` path checks logind
`ListSeats` at startup and subscribes to later `SeatNew`/`SeatRemoved` events
on the authority-bound lifecycle watcher described above.

With one Seat the producer socket is `--producer-socket`; with several, each
Seat uses `<producer-socket>.seat-<id>`. The single public control socket
requires every seat-scoped request to carry `seat_id` and `seat_generation`
(the local tools expose `--seat` and `--seat-generation`); unknown, removed
or stale-generation targets return `unavailable` with no state change. An
empty envelope on `seat_status` (no `seat_id`) returns a per-Seat `seats`
record list. VT handoff is not enabled in this build: `SeatVtYield`,
`SeatVtResume` and `DisplayVtYield` return `unavailable` without changing the
Seat state rather than accepting caller-supplied proofs or fabricating a
kernel VT. Seat removal and retirement-query semantics remain deferred for the
non-managed path; the managed path retires on confirmed removal as described
above.
Credentials move only from the trusted
form into the bound PAM challenge; they are zeroized on failure, cancellation
and timeout and never enter the environment, command line, diagnostics or
trace.

The visible outcomes are:

- account step (selector, account, Next, Cancel, Rescue) → password step
  (selector, Sign in, Cancel, Rescue); an empty account disables Next;
- wrong credential → `LOGIN FAILED`, account and password cleared, focus
  back on the account field, must actively resubmit;
- missing dependency on submit → generic `LOGIN UNAVAILABLE`, empty form, no
  pre-login precheck or early ready message;
- cancel or expiry → `CANCELLED`/`LOGIN UNAVAILABLE`, a fresh challenge;
- accepted identity → `PREPARING DESKTOP`; failure or a 15 s preparation
  timeout returns to the Greeter;
- first producer frame → the Greeter is removed and the desktop may take input;
- session exit → logout returns to the Greeter on the same Seat, keeping the
  device Session open.

The control socket is root-owned through `--authority-uid 0`, so privileged
recovery and test actions can use:

```sh
sudo seatloom-support --control-socket /run/seatloom/runtime/control.sock --seat 1 --seat-generation 1 --status
sudo seatloom-support --control-socket /run/seatloom/runtime/control.sock --seat 1 --seat-generation 1 --lock
sudo seatloom-support --control-socket /run/seatloom/runtime/control.sock --seat 1 --seat-generation 1 --logout
```

`--lock` and `--logout` are display-manager commands: the manager seals input,
presents the lock/greeter safe surface and proves coverage before it asks the
lifecycle to complete the transition. Without a running display manager they
are queued and have no effect. While a display manager owns a Seat, other
low-level control requests (direct login/credential/domain grants, unlock,
VT yield/resume, hotplug, GPU reset, raw trusted-layer or input mutations)
return `managed` with zero effect on any Seat; `--lock`/`--logout` (and
`SeatLock`/`SeatLogout` only as upper-level requests) still enter the
display-manager state machine, which is the sole effect writer.

`seatloom-support --control-socket <path> --seat <id> --seat-generation <gen>
--status` reads the per-Seat state and evidence (`state`, `input_sealed`,
`quarantined_outputs`, `trace_events`); omitting `--seat` on `seat_status`
returns one record per Seat with `seat_id`, `seat_generation` and `state`.
`seatloom-support --control-socket <path> --json` returns the support report
with the Seat `state`, `device_generation`, output generations and refusal
counters. VT yield and resume requests return `unavailable` in this build;
there is no VT allocation in the managed deployment config.

Lock and unlock use a separate Seat-bound challenge from login; unlocking never
reuses the login attempt.
PAM start and session spawn are the real start boundary: a stop that wins the
start gate makes no call, and a call that already started may only finish and
be reclaimed. VT disable and resume are not enabled in this build and return
`unavailable`.

### Managed acceptance prerequisites

The unit tests in this repository cover this narrowed entry (effective-unit
binding, trusted-record reconciliation and PAM acceptance) on an isolated
D-Bus test bus with a controlled logind authority (T evidence). They do not
prove real PAM/logind, two physical device chains and screens, a declared VT
or an independent rescue path. Per-Seat trusted input shares are
enabled through the managed opener and managed retirement isolation runs on
the authority-bound lifecycle watcher; VT handoff is not enabled in this
entry and belongs to separate work. The listed D/U fixtures (real PAM/logind,
two physical devices and screens, a declared VT and an independent rescue path)
remain release prerequisites: without them the managed tier is not reported
ready and acceptance is not claimed.

## Capability gating

Closed tiers are refused, never silently enabled. Three surfaces exist:

```sh
# startup: an explicit enable request for a closed tier stops the daemon
seatloomd --enable-tier refresh.120
# seatloomd: capability refresh.120 refused: unverified and not announced;
# omit --enable-tier to run the proven buffer.v1 path (unlift: ...)

# local decision without a daemon
seatloom-support --tier scene.v1    # exit 1, prints status and unlift condition

# running daemon: refused, counted, daemon keeps its announced set
seatloom-support --control-socket /run/seatloom/runtime/control.sock --tier graph.v1
```

`--enable-tier buffer.v1` is accepted (already announced). A frozen-and-proven
tier that is not effective on this deployment is refused as `not_effective`:
`input.v1` without working input routing is refused by `--enable-tier`, by the
control-plane `EnableTier` request (counted) and by the static `--tier` query.
Unknown tier names are refused as `unknown`. Refusals are counted per tier and
appear in the runtime support report under `refused`, and the `tiers` detail
uses the same effective state as the top-level `announced` set
(`status`/`evidence` keep their table meaning).

Hotplug is a real capability change: when the last input device disappears (or
input routing starts), the engine updates the negotiated set for every active
producer that asked for `input.v1`, and sends that connection one
`CAPABILITIES_CHANGED` per authorized output carrying the new effective
`capabilities` list. The output-scoped `capability_generation` is deliberately
left alone: it guards formats, sync types, modes, budget and effects, none of
which move with input routing, and advancing it invalidated Buffer-only
producers' snapshots with no way to notify them. A `ACTIVATE_PRODUCER` that
arrived after the withdrawal and still requires `input.v1` is refused with
`unsupported` and counted instead of silently activating without the tier.

The libinput source reports no devices once its context cannot be dispatched.
`poll` distinguishes a retryable `EINTR` from a failing dispatch: a retryable
error keeps the observed count, a failed dispatch or poll withdraws the
cached open-device count so the daemon stops announcing `input.v1`, and a later
successful dispatch restores it. `pump_input` publishes the source's
device count on the failure path as well, so the control-plane `InputStatus`
and the ready file follow the real routing state.

## Diagnostics

- `TraceDump` (control socket) returns the bounded versioned trace. It records
  `trace_id`, `frame_id`, `output_id`, `output_generation`, `ticket_id`,
  `consumer_kind`, `reason_code`, `evidence_kind`, queue depth and deadlines.
  `FramePresented` is only recorded with `HardwareFlip` evidence.
- `SupportInfo` (control socket) returns the announced tiers, every closed tier
  with its unlift condition, per-output modes and refresh announcement, the
  seat state and the refusal counters. This is the authoritative "announced vs
  effective" view.
- Quarantine is explicit: an output with unproven scanout stop or unproven
  trusted coverage appears in `quarantined_outputs`; its tickets stay open.
- Redaction: no pixels, shader source, fd paths, credentials, window titles or
  other-Domain identifiers. Missing identifiers are `null`, never zero.

## VT yield and return

VT handoff is not enabled in this build. `SeatVtYield`, `SeatVtResume` and
`DisplayVtYield` return `{"status":"err","error":"unavailable"}` without
changing any Seat, and no VT allocation is accepted from the deployment
config. A platform session disable on the non-managed libseat path can still
quarantine the Seat and its outputs instead of reporting `paused`; returning
to the VT does not clear that state by itself.

`seat_status` shows `state: "quarantined"`, `input_sealed: true` and
`quarantined_outputs: [1]`; the `SupportInfo` report
(`seatloom-support --control-socket ... --json`) shows the same under `seat`,
together with `seat.device_generation` and each output's `output_id`,
`generation` and `capability_generation`. A producer submitting in this state
gets:

```text
Error { reason: Unavailable, detail: Some("output generation is quarantined"), request_complete: true }
```

`reprobe_output` remains available on the non-managed path. Read
`seat.device_generation`, `outputs[].output_id`, `outputs[].generation` and
`seat.quarantined_outputs` first:

```sh
seatloom-support --control-socket /run/seatloom/runtime/control.sock --json
```

A `reprobe_output` generation that is not newer than the output's current
generation returns `{"status":"err","error":"invalid"}`. The request releases
only the named output (`{"status":"ok","credential":null}`); repeat it for
each quarantined output using that output's current generation. On the
managed `--display-manager` path, `reprobe_output` is a low-level request and
returns `managed` with zero effect.

Presentation recovery is an acceptance check per output, not the success of a
control request:

- After each `reprobe_output`, read `seat_status` and the `SupportInfo`
  report. Confirm the requested output is gone from `quarantined_outputs` and
  its `outputs[].generation` is the requested new generation. For example,
  `primary` (`output_id: 1`) moving from generation 1 to 2 leaves `secondary`
  (`output_id: 2`) listed at generation 1 until its own request succeeds.
- A successful `reprobe_output` does not guarantee presentation. Submissions
  carrying the old output or capability generation are refused as
  `Unavailable` (`generation stale`), and an in-flight old-generation flip is
  discarded. Have the producer or client compositor re-query the current
  outputs and capabilities (or reconnect) and submit a new first frame for
  each recovered output.
- In `TraceDump`, require `frame_presented` for the same `output_id` and the
  new `output_generation` (`result: "presented"`, `transition:
  "flip_confirmed"`; the DRM backend records `evidence_kind: "hardware_flip"`).
  A headless run is a control-plane check, not physical display evidence.
- Record recovery as incomplete if any output remains in
  `quarantined_outputs` or an output has no new-generation `frame_presented`
  event. The Seat `state` can remain `quarantined` in this build;
  presentation recovery is judged by these per-output checks, not by `state`.

Diagnostic fields to read:

- `seat_status`: `state`, `input_sealed`, `quarantined_outputs`,
  `trace_events`.
- `SupportInfo`: `seat.state`, `seat.device_generation`, `seat.input_sealed`,
  `seat.quarantined_outputs`, `outputs[].output_id`, `outputs[].generation`.
- `TraceDump`: `output_quarantined` (`output_id`, `output_generation`,
  `transition: "quarantined"`, `result: "quarantined"`), the refused
  `seat_state` (`transition: "quarantined"`, `result: "rejected"`),
  `output_reprobed` (`output_id`, `output_generation`,
  `transition: "authorized"`, `result: "ok"`), and `frame_presented`
  (`output_id`, `output_generation`, `result: "presented"`,
  `evidence_kind: "hardware_flip"` on DRM). These lifecycle events leave
  `reason_code` `null`; use `event_name`, `transition`, `result` and the
  output generation.

## Measurement report

`seatloom-core` computes a deterministic presentation report over the
diagnostic trace (`measure::report_from_trace`). It groups frames by
trace/frame id, requires a hardware-flip event for every presented frame,
counts discarded and missing-presentation frames, groups path counters, and
computes P50/P95/P99 with a fixed nearest-rank rule. Missing presentation or
flip evidence makes the report `pending` instead of counting as a pass.

An output may be configured with a refresh window (`refresh_min_mhz` /
`refresh_max_mhz`) as timing information for producers. That is not an
announcement: every `refresh.*` tier stays closed, the support report keeps
`refresh_announced = false`, and a producer that wants a rate has to negotiate
the matching tier and measure it. The reference producer therefore refuses
`--refresh-hz` with `reason=unmeasured_refresh` and continues on Buffer even
when the configured window contains the requested rate. A window whose minimum
exceeds its maximum is rejected at startup.

`MeasurementReport::can_announce(mhz)` is true only when the evidence is
proven, the sample set was recorded at that rate, and the rate has a proven
capability tier. Since no refresh tier is proven today, every rate returns
false: a 60 Hz sample set cannot announce 120 or 240 Hz, and a report recorded
at one rate is not reused for another. The T side of the performance criterion
is covered by `crates/seatloom-core/tests/measure.rs`; the D side needs the
official package on a permanent device and remains 待证.

## Physical evidence and known limits

### Verified in this build

`bash packaging/tests.sh` (run in CI and locally) produced:

```text
== reproducible build (0.1.0)
reproducible: <sha256 of the artifact; printed by the script>
archive root mode: drwxr-xr-x
== per-seat template and trusted record tmpfiles
runtime endpoint probe (user namespace): same service UID binds the packaged endpoints, keeps the root parent unwritable, and cannot see trusted records in the anchor view
== install 0.1.0
installed: seatloom 0.1.0 (<commit>) at <prefix>/lib/seatloom/0.1.0-x86_64-unknown-linux-gnu
readiness: ok (installed daemon announced buffer.v1)
== upgrade 0.1.0 -> 0.2.0
upgraded: 0.1.0 -> 0.2.0 (previous tree kept for rollback)
readiness: ok (installed daemon announced buffer.v1)
== downgrade 0.2.0 -> 0.1.0 is refused
downgrade refused with exit 3
== capability gate refuses a closed tier
closed tier refused with exit 2
packaging-tests: ok
```

The artifact hash is a property of this commit and version; the script
prints it and it changes when either changes. It is not recorded here because
the docs are part of the artifact. The upgrade step used a release-version bump of the same
commit, which is what a release version is: an input, not a code change.

`docs/support-matrix.md` records what is 待证: no physical flip, vblank or
refresh evidence was collected on this host, so every `refresh.*` tier, the
multi-Seat tier and cross-GPU stay closed. `scripts/kms-demo.sh` and
`cargo run -p seatloom-core --example drm_kms_probe` need DRM master; run them
on a dedicated device, not on a workstation display in use. A 60 Hz result
never lifts a higher refresh tier, and a simulated or headless result is not
physical evidence.

### Managed display-manager evidence gaps (待证)

The managed `--display-manager` path has code and T-level coverage of the
retained narrowed entry on an isolated D-Bus test bus with a controlled
logind authority (see `crates/seatloomd/tests/logind_bus.rs` and
`crates/seatloomd/tests/systemd_bus.rs`). It does **not** have the D/U
fixtures below on this host, so C-R6 is not reported ready and acceptance is
not claimed:

- real PAM stacks and a real logind D-Bus authority registering the greeter
  device Session (the literal `greeter_pam_service` and `user_pam_service`
  names come from the release deployment config);
- two physical device chains and two physical screens for a real two-Seat
  run, including a real shared-DRAM negative case and an alias (`st_rdev`)
  negative case;
- a release-declared VT allocation with a real console `VT_GETSTATE` and real
  foreground VT number for the VT-positive case, and a real `VTNr=0`
  additional-Seat negative case (VT handoff is not enabled in this narrowed
  entry);
- a release-designated independent rescue entry that does not depend on
  Seatloom or the old desktop processes;
- real physical input devices and a real logind `PauseDevice`/`ResumeDevice`
  authority for the managed input worker; the T evidence uses a controlled bus
  and scripted source, so end-to-end trusted input is not reported ready yet.
