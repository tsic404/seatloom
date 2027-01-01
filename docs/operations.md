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
  bin/seatloom-domain-host
  bin/seatloom-example-producer
  bin/seatloom-support
  bin/seatloom-anchor-start
  bin/seatloom-account-authority
  share/doc/seatloom/{README.md,docs/*.md}
  share/seatloom/package.env        # shell-readable identity
  share/seatloom/package.json       # machine-readable identity
  share/seatloom/deployment.json.example
  share/seatloom/seatloomd.env.example
  share/seatloom/seatloomd.service
  share/seatloom/seatloom-session-anchor@.service
  share/seatloom/seatloom-anchor-start.service
  share/seatloom/seatloom-anchor-start.socket
  share/seatloom/seatloom-account-authority.service
  share/seatloom/tmpfiles.d/seatloom.conf
  share/seatloom/pam.d/seatloom
  share/seatloom/pam.d/seatloom-greeter
  share/seatloom/support-matrix.json
  share/seatloom/MANIFEST.sha256
```

## Install and upgrade

```sh
# install (checks the sidecar checksum, the binary identity and readiness)
sudo bash packaging/install.sh dist/seatloom-0.1.0-x86_64-unknown-linux-gnu.tar.gz \
    --prefix /usr/local --session-command /path/to/luwe-session \
    --deployment-seat seat0=seat0=/dev/dri/card0

# unprivileged verification into a temporary prefix
SEATLOOM_SESSION_COMMAND=/path/to/luwe-session \
    bash packaging/install.sh dist/seatloom-0.1.0-x86_64-unknown-linux-gnu.tar.gz \
    --prefix "$PWD/prefix" --service-account "$(id -un)" --service-uid "$(id -u)" \
    --deployment-seat seat0=seat0=/dev/dri/card0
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
- **Deployment config**: the installer creates the packaged service account
  when running as root and writes an administrator-protected `deployment.json`
  (root-owned `0640` with service group read, or read-only `0400` for an
  unprivileged install) from locally verified binaries, `/etc/pam.d` stacks
  and their PAM runtime view digests. An explicit `--deployment-seat` is
  required; no Seat or card is guessed. An existing valid, administrator-
  protected config is preserved only when it agrees with the installed
  unit/env; conflicting or invalid config, or an unverified greeter stack,
  refuses the install without switching the active version. The installer also installs
  `seatloomd.service`, `seatloom-session-anchor@.service`,
  `seatloom-anchor-start.service`/`.socket`, `seatloom-account-authority.service`,
  the tmpfiles entry and `seatloomd.env`, and runs
  `seatloom-support --verify-deployment-config`.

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
and no Seat is exposed. The file must be a regular JSON file. A formal system
install writes it root-owned with group read for the service account (mode
`0640`); an unprivileged install writes it read-only to the service account
(mode `0400`). The running account must never be able to modify it. Trusted
owners are supplied externally by the verifier (root or the running service
UID); the `service_uid` declared inside the file never expands that list.
The path is opened `O_NOFOLLOW` and the file type, size, mode and owner are
verified with `fstat` on the same descriptor that is parsed, so a path swap
cannot substitute another file. Required keys:

| Key | Meaning |
|---|---|
| `generation` | deployment generation label |
| `anchor_executable` | absolute path of the narrow anchor entry (may be the same binary) |
| `anchor_entry` | fixed anchor entry; this build accepts `session-anchor` |
| `user_session_entry` | absolute fixed human-login session entry; re-read from this protected config at submission and PAM handoff and required to match `--session-command` |
| `domain_host_executable` | absolute path of the managed `seatloom-domain-host` executable the daemon launches |
| `render_worker_executable` | optional absolute path of the managed `seatloom-renderer` Worker executable the daemon launches for render probes; absent keeps render admission fail-closed |
| `render_worker_profiles` | optional absolute path of the deployment-supplied capability profile file; its rows are not shipped with the package |
| `domain_host_display_min`, `domain_host_display_max` | inclusive X11 display-number range allocated to managed domain hosts (`1..=65535`, maximum not below minimum) |
| `domain_host_attach_timeout_ms`, `domain_host_stop_timeout_ms` | bounds for the host attach proof and for supervised stop/exit proof |
| `seat_unit_template` | static per-seat template instance pattern `<prefix>@%i.service` (`%s` alias); `SystemSeat` is escaped with `systemd-escape` and must round-trip |
| `service_account`, `service_uid` | dedicated non-root account and its numeric UID (resolved locally, never defaulted) |
| `greeter_pam_service`, `user_pam_service` | separate device-session and human-login PAM service literals |
| `user_pam_runtime_view` | C-71-B1 immutable human-login PAM runtime view for the config generation: `library`, effective `service_policy`, recursively `included_policies` and referenced `modules`, each with an absolute path and `sha256`; a missing or mismatched file fails the acceptance proof. The authority instance retains the verified library, policy, includes and modules in sealed anonymous descriptors and exposes the effective policy under the declared service name through a process-local path redirect, so PAM keeps the declared `PAM_SERVICE` identity while same-UID peers cannot replace the view |
| `greeter_pam_runtime_view` | immutable device-session greeter PAM view for the same config generation (`library`, effective `service_policy`, no includes, and modules, each with absolute path and `sha256`). Verification requires the separately named greeter policy to stay inside the fixed passwordless allowlist: `pam_permit`, `pam_succeed_if` for the service account, `pam_unix` account only, and a required `session pam_systemd` line |
| `greeter_pam_stack_verified` | `true` only when the greeter view is present and passes the paired `pam_systemd`/passwordless verification above |
| `channel_path`, `channel_mode` | protected local anchor channel path and mode (owner rw, closed to other users) |
| `systemd_version_min`, `logind_version_min` | supported platform versions |
| `take_control_timeout_ms`, `session_start_timeout_ms`, `login_accept_timeout_ms` | manager/logind call, anchor session-start and login-acceptance bounds |
| `seats` | accepted logical seats: `logical_seat`, `system_seat` (logind name), `card`, optional `vt` (1..63 real VT association; omit for a no-VT seat) |
| `release_tier`, `avatar_authority`, `avatar_formats`, `avatar_max_bytes`, `avatar_max_pixels` | release tier and avatar profile bounds |

This narrowed entry does not enable external VT yield/resume handoff: a
deployment config that carries `vt_allocation`, `vt_timeout_ms` or
`pause_timeout_ms` is rejected as `unconfigured` instead of silently ignoring
the request. A per-seat `vt` (1..63) is the release-declared VT association
for that Seat's greeter device Session; it is accepted from the protected
config, is never invented for a seat without one, and is migrated on install
for legacy `seat0` configs to the real active console VT. An absent sysfs
entry keeps no VT; unreadable, malformed or out-of-range sysfs content fails
the migration closed. The
installer accepts `--deployment-seat LOGICAL=SYSTEM=CARD[@VT]`.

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
pre-start trusted record, and sends the fixed per-seat start request to the
packaged root-owned `seatloom-anchor-start` broker. The broker accepts only the
configured anchor instance, rejects any other operation/mode/verb/unit request,
and calls `StartUnit(<instance>, "fail")`; the service account has no direct
`manage-units` grant. It never uses `replace`, `replace-irreversibly` or
`isolate`, and it never calls `StopUnit`, because a stable-unit-name stop
cannot be bound atomically to a checked `InvocationID`. The template declares:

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
`XDG_SESSION_CLASS=greeter`, plus `XDG_VTNR` and `XDG_TTY=/dev/ttyN` only when
the Seat has a declared `vt`; a no-VT Seat sets neither and invents no VT),
opens the dedicated greeter PAM device session with the service account as
`PAM_USER`, and reports the created Session ID with a live pidfd and process
start time. The design (`managed-device-sessions.md` :33, :35) authorizes
elevated PAM only for the machine-session lifecycle. The anchor unit carries
only `CAP_SETUID`; the greeter stack executes from the sealed verified
runtime view under the fixed module/argument allowlist, `pam_start_confdir`
runs at the service UID, and only the single `pam_open_session` dispatch runs
under euid 0 before the service UID is restored immediately. The real UID
stays the service account throughout and no general privilege is granted. A
PAM success that did not register a logind Session is a failure.

#### Trusted startup records and restart reconciliation

The packaged tmpfiles entry creates `/run/seatloom` (root, `0755`),
`/run/seatloom/managed-sessions` (dedicated service UID, `0700`) and
`/run/seatloom/runtime` (dedicated service UID, `0755`, for the producer,
control, ready and protected channel endpoints) on the
`/run` tmpfs; `seatloomd.service` has no `RuntimeDirectory=seatloom`, so the
directory survives a service stop/start and does not survive a reboot. Each
Seat also keeps its trusted config records and persistent account history under
`/var/lib/seatloom` (root-owned `0755`, written privately by the service UID).
The root-run `seatloom-account-authority.service` owns the private account fact
and admin sockets in `/run/seatloom/runtime` and the persistent authority
generation; its declaration file `account-authority.json` sits next to the
deployment config. The facts socket accepts only connections from the declared
login authority UID and executable (`login_authority_uid`,
`login_authority_executable`) and verifies each message against the kernel
peer credentials and a pidfd. The M-5 client verifies the same declaration and
kernel peer credentials; because the non-root daemon cannot read the root
authority's `/proc/<pid>/exe`, it uses the root-owned declaration plus the
peer's kernel credentials and pidfd instead of failing on that read. Channel
and ticket failures are written to the daemon's stderr so a missing authority
connection is visible rather than silently dropping history facts. The admin
socket accepts only connections from `admin_uid` whose process belongs to an
active local administrator logind session. Each
Seat has one final record named by its full template instance, owned by the
service UID with mode `0600`. `seatloomd` is the only writer; the bootstrap
and anchor never inherit the record file or directory handles, and the
template hides `/run/seatloom/managed-sessions` and
`/run/seatloom/rescue-consumed` from its mount view with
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
a clean systemd/logind directory alone is not enough. Production has no
readback source for old control requests, device shares, copies or scanout, so
both a first boot with no final record and a seat that crashed after
`TakeControl(false)` stay isolated until the designated independent rescue
path proves the missing obligations. An isolated seat is not resumed
automatically. This fail-closed outcome is part of the contract, not a defect.

The packaged `seatloomd --rescue-empty-seat` entry is that independent rescue
path for an empty initial state. It runs as root without a running Seatloom
service, reads the current systemd unit/job state, the current logind owner
and Sessions, the process table for Seatloom processes and open DRM card or
control-domain descriptors, and the kernel CRTC/plane/connector state without
taking DRM master. Every KMS readback uses the same opened and identity-checked
card descriptor; incomplete enumeration or a missing required CRTC/connector
property is an error, never an empty scanout. It writes a root-owned,
non-writable, boot-, bus-authority- and generation-bound proof under
`/run/seatloom/rescue/` and reads it back before reporting success; any live
unit, residual Session, Seatloom process, open card descriptor or active
scanout refuses the proof. The next managed start revalidates the current
systemd/logind authority, unit/job/Session state, process/card holders and
KMS readback before consuming the proof once for the exact configured instance
by recording a nonce-bound marker under `/run/seatloom/rescue-consumed/`; the
root proof itself is never modified or removed by the daemon. The anchor
template hides that consumption ledger from its mount view. A missing, stale,
replayed or mismatched proof leaves the seat isolated.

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

Every proven Seat also installs its per-Seat logind event worker for
cooperative `PauseDevice`, `ResumeDevice`, `force`/`gone`, owner changes and
seat removal, opens managed input shares through the controlled Session's
`TakeDevice`, and runs a per-Seat libinput source and input worker. The
Greeter form opens only after live input shares and an actual secure
presentation on a qualified operating output are proven; while input is
unproven or the surface cannot be presented, the Seat stays unavailable and
publishes no form (C-R6). The VT-handoff keys
`vt_allocation`/`vt_timeout_ms`/`pause_timeout_ms` are still rejected as
`unconfigured` rather than half-enabled.

The managed ready file reports `ready`, `input=enabled|disabled`,
`greeter=ready|unavailable`, `seats=N` and `managed-sessions=proven`. The
input field is `enabled` only while at least one proven Seat holds live
managed input shares, and the greeter field is `ready` only while at least
one Seat has actually presented its trusted Greeter form. The file follows
the live per-Seat state and is refreshed when that state changes.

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
# Seatloom runs as the configured non-root service account; systemd sets this
# from User=seatloom, and the manual foreground start must not run as root.
sudo -u seatloom seatloomd \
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
(the installer creates the dedicated `seatloom` service account when run as
root and writes the protected config from local paths and the installed PAM
runtime view; adjust the prefix if the package was installed elsewhere than
`/usr/local`):

```sh
sudo bash packaging/install.sh dist/seatloom-0.1.0-x86_64-unknown-linux-gnu.tar.gz \
    --session-command /path/to/luwe-session --deployment-seat seat0=seat0=/dev/dri/card0
sudo seatloom-support --verify-deployment-config /etc/seatloom/deployment.json
sudo systemd-tmpfiles --create /etc/tmpfiles.d/seatloom.conf
```

The installer places `/etc/seatloom/deployment.json` (root-owned `0640`, group
read for the service account), the
protected `seatloomd.env`, both anchor units, the root-owned
`seatloom-anchor-start.service`/`.socket` broker units, the root-run
`seatloom-account-authority.service` unit, the tmpfiles entry and the two PAM
stacks. The broker socket is the only authorized start interface:
it has no caller-selectable mode, verb or arbitrary unit, and the installer
removes any obsolete `50-seatloom.rules` direct `manage-units` grant from an
older package. `packaging/deployment.json.example` documents the complete schema;
the generated file carries the actual absolute paths, service UID, seat list
and SHA-256 digests of the installed PAM library, effective policy, includes
and modules. An explicit `--deployment-seat` is required: the installer never
guesses a Seat or card. An existing valid, administrator-protected config is
preserved on upgrade when its session command and service identity agree with
the installed unit/env; a conflicting `--session-command`, invalid/unreadable
config, or unverified greeter stack refuses the install without switching the
active version or installed startup files. With a
custom `--prefix`, the installer keeps these files under that prefix unless
`--config-root /` is passed, so unprivileged verification never writes `/etc`.

For a first boot with no final trusted record, the designated rescue entry
must prove the empty initial state before the managed unit starts:

```sh
sudo systemctl stop seatloomd
sudo seatloomd --rescue-empty-seat --deployment-config /etc/seatloom/deployment.json
sudo systemctl start seatloomd
```

The rescue command exits non-zero and writes no proof when any old unit, job,
Session, Seatloom process, open DRM descriptor or scanout remains, and it
refuses to issue an empty-state proof while a final trusted record exists. The
following start consumes the proof once; a later start on the same boot cannot
reuse it. A start that already registered a record goes through record
reconciliation instead: it admits a new activation only when the old instance
is proven exited and released, and keeps the seat isolated while the record
remains unsettled. Starting the unit with no final record and no unconsumed
proof still fails closed with `no final record and the empty initial state is
not independently proven; keep isolated`.

`packaging/pam.d/seatloom` is the human login stack (pam_unix + paired
`pam_systemd`); `packaging/pam.d/seatloom-greeter` is the machine-session
stack (no password prompt, scoped to the service account, paired
`pam_systemd` registration and teardown, no session `pam_unix`). The literal PAM service names are
release values and must match the deployment config.

### Managed render Worker

The package installs `seatloom-renderer` next to `seatloomd` (for the default
prefix, `/usr/local/bin/seatloom-renderer`). Point `render_worker_executable`
in the protected deployment config at that path and set
`render_worker_profiles` to the deployment-owned capability profile file (for
example `/etc/seatloom/render-profiles.json`, mode `0600`, owned by root or the
service account). `packaging/deployment.json.example` carries both keys. The
profile rows themselves are deployment-side admission data and are not shipped
with the package: an absent file leaves admission fail-closed while the probe
still publishes the GPU/Worker snapshot.

On startup the managed entry spawns one Worker per admitted device and sends
one probe request line; the Worker answers with its GPU/Worker generation,
per-API capability proofs and an optional software proof. Hardware proofs are
only published when the backend actually initialized, imported the formats and
completed a cross-context native-fence handshake (GL/GLES via EGL/GBM) that
proves producer-to-renderer acquire and renderer-to-consumer release for each
advertised format; a tier whose probe did not pass stays closed and is named in
the Worker's diagnostics, never silently switched to another API. The CPU
software tier is always probed and
composes a real linear frame before reporting its proof. Automatic selection
prefers qualified hardware and falls back to the Domain's single software
instance only when no hardware candidate qualifies; explicit API requests
never switch APIs.

To verify the software tier on a host without a usable render node:

```sh
seatloom-renderer software --output /tmp/frame.rgba --width 320 --height 240
```

The command composes one frame, writes the raw linear pixels and prints the
proof summary (formats, sync types, checksum, sampled pixel).

Both `seatloomd.service` and the per-seat template run as the dedicated
non-root `seatloom` account. `seatloomd` has `CAP_SETUID`, `CAP_SETGID` and
`CAP_KILL`: SETUID/SETGID enter the authenticated user session as that user's
UID, and CAP_KILL ends that session's process group when it logs out; it does
not join generic device groups or take device nodes directly — devices arrive
only via the proven `TakeDevice` grant. The per-seat anchor unit has only
`CAP_SETUID` (`CapabilityBoundingSet=CAP_SETUID`) for its design-authorized
PAM lifecycle elevation, narrowed to `pam_open_session` over the sealed
verified greeter view and fixed module allowlist; it restores the service UID
immediately.
`seatloomd.service` starts on `graphical.target`
and conflicts with the VT getty; it must not use `RuntimeDirectory=seatloom`
because the packaged tmpfiles entry owns `/run/seatloom` and
`/run/seatloom/managed-sessions` (see the trusted startup records section).
The runtime endpoints live in `/run/seatloom/runtime`, the only directory
writable by the non-root service UID; the record directory and its parent
stay outside it. Only the service UID creates or replaces entries there; the
directory is traversable and the producer socket is connectable from local
user sessions (`0666`) because the user-domain compositor connects itself so
the daemon can bind its kernel peer credential to the launch proof (C-107).
Socket access is not authorization, and the control socket and ready marker
stay `0600`.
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
sudo seatloom-support --control-socket /run/seatloom/runtime/control.sock \
    --clear-account-history clear-req-1 --clear-account-history-seat <logical-seat-ref> \
    --clear-account-history-binding-generation <binding-generation>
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

The Greeter projection is limited to confirmed eligible accounts from the
trusted account authority (C-71-A/A1/A2/A3). A login attempt first opens an
opaque single-use ticket bound to the attempt, the account name and the
peer's kernel identity; the login authority redeems that ticket only after
PAM confirms a successful login, and only then does the account authority
mint or reuse the opaque account reference. Persistent account history is
written from that authority-issued fact, never from a self-reported account
name, and only after the first frame is proven and live input is open. Zero or
one eligible account hides the selector, and the first
trusted Greeter open transiently prefills a single account while its first
edit clears the selection and secret (AC-262). The trusted local control
plane clears one seat's history only through an authenticated administrator
session: `seatloom-support --clear-account-history` opens a one-shot
administrator session on the root-only account authority admin socket,
for a caller whose process is authenticated by logind as an active local
administrator session, then requests an `authorization_context` bound to the
session principal,
`request_ref`, target `logical_seat_ref`, `binding_generation` and a
monotonic deadline, then sends `ClearAccountHistory { request_ref,
logical_seat_ref, binding_generation, authorization_context }`. `seatloomd`
verifies that context once with the authority before touching history, so a
same-UID control client or admin-socket caller without an authenticated
administrator session is rejected with `unauthorized`. The operation is
idempotent per `request_ref`, rejects a
wrong binding with `stale_target` or an unknown seat with `unknown_target`,
and echoes only `result`, `request_ref`, `logical_seat_ref` and the
requested `binding_generation`. Established logins are not revoked by a
clear.

`seatloom-support --control-socket <path> --seat <id> --seat-generation <gen>
--status` reads the per-Seat state and evidence (`state`, `input_sealed`,
`quarantined_outputs`, `trace_events`); omitting `--seat` on `seat_status`
returns one record per Seat with `seat_id`, `seat_generation` and `state`.
`seatloom-support --control-socket <path> --json` returns the support report
with the Seat `state`, `device_generation`, output generations and refusal
counters. VT yield and resume requests return `unavailable` in this build;
the managed deployment config carries only the release-declared per-seat VT
association, not a handoff policy.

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

## Managed domain host

The control surface has three Unix-stream channels. The main
`--control-socket` carries the system supervisor role and accepts only the
configured authority UID. The companion `.host` and `.session` sockets carry
the attached host and the login's verified session; their kernel peer
credentials (PID, start time, UID) are bound to the ledger rather than
requiring the supervisor's UID, so an independently logged-in user may use its
bound host/session channel. Every channel remains fail-closed until the
protected startup configuration and peer identity checks pass. The managed
deployment and the multi-Seat startup path configure `seatloomd` itself as
the trusted supervisor (`trusted_supervisor`), and the daemon binds that
supervisor role in-process; an external process is admitted only when its
kernel peer identity matches the configured supervisor. `seatloomd` records
and verifies supervisor-reported host identities and can dispatch every
supervisor operation in-process over the multi-Seat control plane. Host
process launch and automatic rebuild are driven by `seatloomd` as the trusted
system supervisor using only protected deployment values: when a login is
granted it launches `seatloom-domain-host` from `domain_host_executable` in
the login UID's process domain, on an X11 display allocated from the
configured range, with a fresh Wayland socket under
`/run/user/<uid>/luwe/login-<login>-<generation>/domain-<domain>/wayland-<instance>`.
The child starts in its own session/process group, drops to the login UID/GID
and supplementary groups, and `seatloomd` verifies its kernel UID, start time,
own process group and pidfd before installing the real process identity into
the host ledger. The service account does not receive DAC override, so the
child's working directory stays `/` unless the service UID already equals the
login UID; only `XDG_RUNTIME_DIR` points at the login's runtime directory.
The session agent `seatloomd` starts for a login is likewise bound from its
real process identity: after the descriptor-3 handshake it becomes that
login's `SessionLauncher` over the `.session` channel, and the launcher passes
`SEATLOOM_SESSION_INSTANCE` and `SEATLOOM_SESSION_CONTROL_SOCKET` to the
session process. The session stays a process group leader in the daemon's
session so supervised applications can join its group without crossing
sessions. The session agent submits `PrepareLaunch` and `LaunchSupervised`;
the daemon spawns the application and confirms its kernel identity, so a
launch and its window facts are reachable on the formal `--display-manager`
path.
Under the formal service identity (`CAP_SETUID`/`CAP_SETGID`/`CAP_KILL`
ambient and bounding), the supervisor observes a foreign-UID host through the
held pidfd's poll notification and `/proc/<pid>/stat`; signal permission is
never exit evidence, and an `EPERM` on signal 0 or `pidfd_send_signal` is not
treated as exit evidence.
An explicit `POLLIN`/`POLLHUP` notification from the bound pidfd takes
priority; a live pidfd whose `/proc/<pid>/stat` entry is missing or
unreadable is `Unknown`, never `Exited`, and `POLLERR` alone is not an exit
notification. `prove_external_exit` opens the pidfd before accepting any
procfs result (an `ESRCH` from `pidfd_open` proves no live process holds that
PID), verifies `pidfd_process`, and never signals an unidentifiable process:
an `Unknown` observation neither reaches the signal path nor settles the host
as exited. Only a `Running` observation that also matches the recorded start
time and UID may be signalled.
Host creation quota is deducted before every launch,
including the first (`reserve_host`), so a failed launch still consumes the
login generation's allowance.

On a C-R9 host loss — an explicit `DomainHostLost`, host-channel EOF, or an
observed host process exit — the ledger seals the old generation first. The
supervision worker then proves the old process exited through the held pidfd
(signal-free poll/`/proc` observation, or, only where signalling permission
exists, bounded SIGTERM then SIGKILL within `domain_host_stop_timeout_ms`) or
closes the private host lane so the host retires itself; permission to signal
is never assumed. It removes the old Wayland/X11 sockets and authority file,
deducts
the same login generation's quota, and launches a replacement with a new host
generation, endpoint generations, object generations, display number and
Wayland socket. When the exit cannot be proven (for example a still-live
process whose procfs entry is invisible), the worker keeps tracking the old
host instead of dropping it and stays in trusted recovery; a later real exit
only cleans that old host's paths and does not trigger a rebuild.
A second loss in the same login generation, an unprovable exit, an exhausted
display range or a failed executable launch leaves the Domain in trusted
recovery (`not_ready`) until an explicit logout or new login; no old
implementation is started. `RetireDomain`/logout stops the supervised host
without rebuilding it, and another Domain keeps its own host process,
generation and endpoints across a sibling's loss and replacement.

Before creating a replacement, the Engine's C-R9 recovery gate requires the
current login/domain/seat attachment and unexpired authorization, then proves
each affected output's old scanout was actually stopped by backend stop
evidence (`crtc_active == false` for that output generation) or a trusted
surface replacement that was actually displayed. Those are separate from media
closure: scanout readers are quarantined by the stop proof, while copy,
capture and GPU readers must already be released. Hardware stop is only
attempted while the affected old output generation is still the current
generation and the lost submission still owns it; the Engine tracks the
current scanout owner per output, so a same-generation handover where another
domain's frame actually presented and owns the scanout settles the old
obligation without stopping that new owner's scanout. Once a newer
generation has replaced the output, the old obligation is settled from the
trusted old-generation record without touching the current scanout. The old
frames' storage is isolated without quarantining their open tickets, so a
real late completion settles only the old account and allows recovery after
scanout is proven, while never becoming reusable or producing a new receipt;
an unsettled media reader refuses host rebuild in trusted recovery.
Producer disconnect isolates storage the same way and keeps the old copy
obligation until it actually completes.
Submission obligations live in a persistent per-domain settlement ledger
keyed by the host recovery epoch and the actual `(output_id, output_generation)`
submission target: producer disconnect, a withheld flip (no old receipt) and
frame isolation never erase an obligation. Each host loss starts a new epoch,
so a late flip or completion of an old frame can never become a receipt or
reusable result for the replacement. Effects sealed before a Paused state is
published are refused (`EffectsSealed`), and the replacement installation
re-verifies the same attachment, authorization, device, pause and Renderer
generations captured with the proof; a seal, detach, revocation or generation
change after `prepare_host_recovery` refuses the install. The
replacement host ledger binds the Engine's current Renderer generation rather
than starting from a ledger-local `1`, so a Renderer replacement followed by a
Host loss still settles the replacement's full frame. After sealing the lost
generation, the Engine admits only the replacement host's current full frame
for that new host generation; ordinary input reopens only after that frame is
actually presented and recorded for the replacement generation, current
Renderer generation and hit revision. A stale launch read-back continues to
settle only the old generation with `stale_generation`.

Across the display-manager logout path and the host-channel EOF path, the one
cross-account lock order is Engine then Hosts. Logout and Host EOF may
interleave; both return boundedly, the old generation settles exactly once,
and an explicit retirement never triggers a rebuild. The formal
display-manager logout and preparation-failure/timeout paths close the settled
generation's private lane themselves (the same close path as `RetireDomain`),
rather than relying on a signal the constrained service cannot send or on a
response write.

The executable `seatloom-domain-host` creates the domain's real Wayland
listener at `--wayland-socket` and the X11 listener at
`/tmp/.X11-unix/X<N>` matching `--x11-display :N`, plus the in-process
`libxserver` ABI v2 instance whose creation result supplies the capability
mask. It creates both listeners and the authority file only after the private
host channel confirms this process is the installed current host, so a revoked
or sealed generation that never passes the install/binding fence opens no
listener. Before publishing `ready`, it creates the restricted
`/run/user/<uid>/luwe/login-<login>-<generation>/domain-<domain>/xauthority`
file (owner UID, mode 0600), probes a real Wayland
registry/compositor/surface frame/commit handshake and an authenticated X11
setup plus `XFIXES`/`DAMAGE` queries, and proves its private host channel
binding. Those probes only prove the listeners are reachable; they are not
application first-window evidence.

After publication the host admits a protocol peer only when the kernel peer
identity (PID, start time, UID) matches a supervisor-confirmed launch for the
current endpoint generation, and it closes every other connection. A
confirmed Wayland peer submits a validated buffer from a real `wl_shm` pool
whose descriptor arrived as `SCM_RIGHTS`, and the peer must take the stable
`xdg-shell` toplevel role (`xdg_wm_base` global, `xdg_surface`,
`xdg_toplevel`): the host sends a `configure` serial and the peer's
`ack_configure` for the current serial is required before its commits count.
The descriptor must be exactly a regular file that covers the declared pool
size and is actually readable and mappable by the compositor, and each
validated buffer keeps its own reference to the backing so destroying the
pool object does not release it. Short, non-regular, unreadable/unmappable or
truncated backing produces no window fact, and only a commit carrying a
validated buffer on an acknowledged toplevel role produces one, never an
empty commit, a role-less surface, an unacknowledged or stale configure, or
the self-probe. On the commit the host digests the committed buffer's pixels
(FNV-1a over the buffer plane) and carries that digest in the window fact, so
the first-window fact is tied to the actual committed pixels rather than the
commit event alone. The first commit allocates the window and view
references and later commits on the same surface advance the content revision
while the references stay stable. The host reports each window fact over the
private channel.

The daemon records each Host-reported window fact in the Engine. A frame
submitted for a managed launch may carry a Host window identity, but the
Engine accepts it only when the same Host generation, launch, window, view,
hit revision, content revision, geometry and pixel content digest are present
in that recorded fact; an identity the Host never reported, or pixels that
differ from the committed buffer the fact was produced from, is refused
rather than trusted from the renderer's labels. The Engine receipt carries the
identity of the Host record it bound the frame to and the layout generation
the frame actually flipped under. `presented` requires the host window fact
and the Engine presentation receipt to describe the same Host generation,
launch, endpoint, owner, window, view and Host hit revision, and the flipped
frame's content revision, geometry and pixel digest must match the host fact.
The C-R8 `layout_generation`
is the one-to-one token of that actual flipped layout; a non-zero token copied
from the presentation request that differs from the receipt is refused
without publishing first-window fields. Another window on the same domain and
producer with deliberately identical geometry and revisions therefore cannot
stand in for the first window.
`RecordInteractive` additionally requires the current ordinary input gate for
the same frame and presentation sequence. Once a launch is interactive, later
frames on the same window or on another window of the same confirmed peer
neither rewrite the settled first window nor stop the host.

The Renderer generation is bound into the launch credential when the
authority issues it, and activation validates the credential's bound
generation against the Domain's current generation instead of reading the
Domain map. An activation whose credential carries a zero or stale renderer
generation is refused before it takes the domain's sole producer slot, so the
legitimate current replacement can still be issued, activate and prove
recovery with a current full frame. The same current generation is passed
into every new host-generation reservation (`reserve_host_with_renderer` /
`start_host_with_renderer`), including supervised replacement hosts and
external `StartDomainHost`; the host record and its first-frame proof therefore
agree with the Engine after a Renderer replacement.

The host watches its private channel. An active retirement or explicit
`DomainHostLost` settles that generation; the daemon's channel EOF or a
channel closed by retirement or revocation follows the same generation
settlement, seals the Engine domain route and candidates, and closes the bound
host lane and protocol connections from the actually settled
`(domain, generation)` returned by the settlement, not from a pre-request
snapshot. For supervisor-driven retirement the host lane is closed before the
response write, so a blocked or lost response cannot keep the old binding
alive; a host lane that reported its own loss receives the response, then
closes regardless of whether that write succeeded. A stale loss report or a
retirement of another generation leaves the successor and unrelated domains
running. The host unlinks only the sockets and authority file it created; an
abnormal exit leaves path cleanup to the formal supervisor, which removes the
old paths before launching a replacement or retiring the Domain.
`xauthority_path` must be that restricted login-scope path; `address` for X11
is the matching `DISPLAY`.

**X11 first-window attribution uses the ABI v2 connection-origin entries.**
Design `tsic/lume-design@7df61e48` C-V2-ORIGIN-LAUNCH requires the host to
consume `xsv_adopt_application_ref_v2`, `xsv_client_ref_state_v2` and
`xsv_next_event_origin_v2`, and to return delivered `FRAME`/`BUFFER` leases
through `xsv_buffer_done_v2`. The host probes all four symbols at startup;
when any is missing it refuses origin attribution and keeps the old adopt
path, so no X11 window fact is published and X11 first-window evidence stays
fail-closed (`dispatched` is the furthest state); endpoint readiness and
`GetLaunch` semantics are unchanged. When present, an actual X11 connection
is adopted with `xsv_adopt_application_ref_v2` only after the kernel peer
matched the unique supervisor-confirmed launch for the current host
generation and endpoint, and the issued non-zero
`(instance_generation, connection_ref)` is paired with that launch. Zero
references, a second launch for the same reference, and missing or ambiguous
launch matches are refused. The host drains events with
`xsv_next_event_origin_v2` to `XSV_V2_AGAIN` and derives artifacts only from
`window_owner_ref` together with the same-instance Window key and Surface
generation: `FRAME`/`BUFFER` must name a visible surface owned by a paired
connection whose reference is still live (Setup completed) and whose launch
and endpoint are still current, with a strictly newer frame sequence and
validated pixels digested into the fact. `HIDE`/`DESTROY` consume the old
Window/Surface identity and cancel a pending artifact. On `XSV_V2_STALE` or a
revoked launch, the pairing and its surfaces are cleared immediately (pending
leases returned as dropped) without waiting for `DESTROY`; a late event or
lease for the old reference cannot produce a fact, and a reconnect starts
from a new adopt and independent pairing. Missing entries, zero references,
unproven Setup, missing or non-unique pairing, and mismatched
window/frame/generation produce no window fact, so the launch stays
`dispatched`. Two real connections in the same domain cannot prove each
other's window. Matching window and artifact only proves attribution:
`presented` still requires the system C-91 receipt and `interactive` the
same-generation input gate. Wayland window facts do not substitute for X11
ones.

The managed-domain operations:

- `StartDomainHost`, `PublishDomainEndpoints`, `DomainRendererLost`,
  `DomainHostLost`, `RetireDomain` — supervision, endpoint publication and
  generation changes. The reported host process identity is verified against
  `/proc` before a host generation is allocated, and a host exit advances the
  protocol connection epoch. `DomainHostLost` and `DomainRendererLost` carry
  the lost generation; stale reports cannot revoke a successor. Host
  creation quota (one initial plus one automatic rebuild per login
  generation) is deducted before every creation, including the first.
- `BindSessionRole`, `GetEndpoints` — the supervised session role binding and
  its protected endpoint view (`profile=luwe_managed`,
  `role=seatloom_domain`, both protocols). The view carries endpoint state,
  address, `xauthority_path` and `endpoint` ref; it does not carry X07 bridge
  state. Only a `ready` endpoint publishes an address; X11 also publishes
  `xauthority_path`, never a cookie. Endpoint refs are single-instance; a
  replaced or retired ref cannot be revived, and replacement invalidates old
  slots and presented first-window read-back with `stale_generation`.
- `GetBridgeStatus` — the protected supervisor-side X07 diagnostic. It is
  separate from `GetEndpoints` and reports bridge state, reason, capability
  and announcement flags. `x07=false` reports `disabled`; an enabled bridge
  without proven prerequisites reports `unavailable`; neither announces X07
  or `xi2_modern`. Only a `ready` bridge announces them.
- `LaunchSupervised` — the login session's protected launch handoff. The
  session submits the one-time `launch_slot` and the application request over
  the `.session` channel; `seatloomd` spawns the application as the login UID
  inside the session's supervised process group and confirms the kernel
  identity it read back itself. The session never supplies a PID.
- `PrepareLaunch`, `ConfirmLaunch`, `RecordPresented`, `RecordInteractive`,
  `GetLaunch` — launch registration with a 30-second one-time `launch_slot`,
  supervisor-confirmed process association, and staged read-back. `dispatched`
  is not a first window; `presented` needs the host window fact and Engine
  receipt to match the same Host launch/window/hit identity and the flipped
  frame's content revision, geometry and pixel digest, and `interactive` needs
  a current ordinary input gate for the same frame. Reusing a `launch_id` for
  a different registration returns `conflict`.
- `RevokeDomain` — the legacy authority-UID path retires the host and session
  ledgers through the same ordered invalidation as the supervisor path before
  revoking the engine domain; a real retirement failure is returned instead of
  reporting `Ok`.

`xsv_submit_host_input_v2` and `xsv_set_host_keymap_v2` are the contemporary
`libxserver` ABI v2 symbols. A missing symbol is reported as `unsupported`
with X07 `unavailable`, never as `ready` or `xi2_modern`; `xi2_modern` is bit
6 of the ABI v2 profile mask. `x07` is a host configuration flag, not an X
profile: an enabled production host reports `unavailable` because seat
authorization/revocation notifications, XIM, settings and file-grant sources
and the host bridge barrier are not wired on this branch. Runtime readiness,
formal X07 announcement, and the X05 profile are separate; only a ready
bridge with same-version two-layer evidence announces X07. The X07 bridge
owns pending-write ordering, revalidates before each bounded write, discards
queued writes at the revocation or owner-change instant and at the
total-timeout deadline, and settles each transfer once. The production target
sink stays fail-closed.

`luwe-session` migration (formal first version consuming C-R8/Q without
starting the old compositor, creating application sockets or issuing producer
grants) and the Shell output/panel-host wire transport (Shell C-218–220/C-222)
remain outside this branch. The host executable already constructs its single
`DomainHostRuntime` from the authenticated binding: confirmed Wayland and X11
lifecycle observations and removals update the same `DomainDesktop`, which
exposes the input routing and restricted C-R10 consumer entry for that live
model.
Runtime acceptance is applicable and stays pending until the official runnable
package and those prerequisites are available.

Traceability for maintenance:

- C-R8 endpoint publication and C-R8-Q queries: `crates/seatloom-domain-host/src/endpoint.rs`, `launch.rs`, `service.rs` → `crates/seatloom-domain-host/tests/service.rs` → control ops in `crates/seatloomd/src/domain.rs`.
- C-PD3 old-generation refusal and C-R9 host loss: `crates/seatloom-domain-host/src/host.rs` (`host_lost`, `renderer_lost`) → `crates/seatloom-domain-host/tests/service.rs` → `crates/seatloomd/tests/domain_host.rs`.
- X07 admission and task gate: `crates/seatloom-domain-host/src/bridge.rs`, `libxserver.rs` → their module unit tests.
- Host executable and real listeners: `crates/seatloomd/src/bin/seatloom-domain-host.rs`, `crates/seatloom-domain-host/src/wire.rs` → `crates/seatloomd/tests/domain_host_runtime.rs`.
- Domain window model, both protocol lifecycles and restricted consumers: `crates/seatloom-domain-host/src/domain/`, `crates/seatloom-domain-host/src/runtime.rs`, `crates/seatloom-domain-host/src/wire.rs`, `crates/seatloom-domain-host/src/x11_origin.rs` → their module unit tests (including the runtime projection/hit, removal and presentation tests) → `crates/seatloomd/tests/domain_host_runtime.rs`.
- Control-channel peer identity and kernel group proof: `crates/seatloomd/src/server.rs`, `domain.rs`, `crates/seatloom-domain-host/src/service.rs` → `crates/seatloomd/tests/domain_host.rs`.
- C-R9 supervised host launch and automatic rebuild: `crates/seatloomd/src/domain_supervision.rs`, `domain.rs`, `crates/seatloomd/src/deployment.rs`, `crates/seatloom-core/src/engine.rs` (`host_replacement_started`, `admit_host_recovery_frame`, `reopen_after_host_recovery`) → `crates/seatloomd/tests/domain_host_recovery.rs`, `crates/seatloomd/tests/domain_host_runtime.rs`, `crates/seatloom-core/tests/presentation_recovery.rs`.
- C-R9 recovery evidence and lock order: `crates/seatloom-core/src/engine.rs` (`prepare_host_recovery`, `HostRecoveryError`), `crates/seatloom-core/src/ledger.rs` (`isolate_frame`, `quarantine_scanout`), `crates/seatloomd/src/proc.rs` (`pidfd_observe`, `observe_process_instance`) → `crates/seatloom-core/tests/presentation_recovery.rs`, `crates/seatloomd/tests/domain_host_recovery.rs`, `crates/seatloomd/src/display_manager.rs` unit tests.
- C-R9 persistent settlement and install-time proof: `crates/seatloom-core/src/engine.rs` (`HostRecoveryProof`, `domain_settlements`, `host_epochs`, `confirm_host_recovery_install`), `crates/seatloomd/src/domain_supervision.rs` (`spawn_replacement`, `prove_external_exit`, `process_exited`, `before_install` unit test), `crates/seatloomd/src/effect.rs` (`revoke_domain_locked`), `crates/seatloomd/src/domain.rs` (`close_settled_lane`) → `crates/seatloom-core/tests/presentation_recovery.rs`, `crates/seatloomd/tests/domain_host_recovery.rs`, `crates/seatloomd/tests/domain_host_runtime.rs` (`renderer_replacement_then_host_loss_recovers_only_after_new_frame`).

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
changing any Seat; the deployment config supplies only the per-seat VT
association, not a handoff policy. A platform session disable on the
non-managed libseat path can still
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
- a release-declared per-seat VT association with a real console `VT_GETSTATE`
  and real foreground VT number for the VT-positive case, and a real `VTNr=0`
  additional-Seat negative case (VT handoff is not enabled in this narrowed
  entry);
- real-machine D/U for the packaged rescue entry and first-boot path (the
  root-only `seatloomd --rescue-empty-seat` implementation and its T-level
  proof/store tests exist, but a real-machine observation is still required);
- real physical input devices and a real logind `PauseDevice`/`ResumeDevice`
  authority for the managed input worker; the T evidence uses a controlled bus
  and scripted source, so end-to-end trusted input is not reported ready yet.
