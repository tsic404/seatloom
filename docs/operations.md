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
| `domain_host_executable` | absolute path of the managed `seatloom-domain-host` executable the daemon launches |
| `render_worker_executable` | optional absolute path of the managed `seatloom-renderer` Worker executable the daemon launches for render probes; absent keeps render admission fail-closed |
| `render_worker_profiles` | optional absolute path of the deployment-supplied capability profile file; its rows are not shipped with the package |
| `domain_host_display_min`, `domain_host_display_max` | inclusive X11 display-number range allocated to managed domain hosts (`1..=65535`, maximum not below minimum) |
| `domain_host_attach_timeout_ms`, `domain_host_stop_timeout_ms` | bounds for the host attach proof and for supervised stop/exit proof |
| `seat_unit_template` | static per-seat template instance pattern `<prefix>@%i.service` (`%s` alias); `SystemSeat` is escaped with `systemd-escape` and must round-trip |
| `service_account`, `service_uid` | dedicated non-root account and its numeric UID (resolved locally, never defaulted) |
| `greeter_pam_service`, `user_pam_service` | separate device-session and human-login PAM service literals |
| `greeter_pam_stack_verified` | `true` only when the greeter stack has paired `pam_systemd` registration and teardown |
| `channel_path`, `channel_mode` | protected local anchor channel path and mode (owner rw, closed to other users) |
| `rescue_signer`, `rescue_signer_uid` | release-declared signer identity and UID of the independent rescue entry |
| `rescue_entry_executable`, `rescue_service_unit` | absolute path of the installed rescue entry and the supervised maintainer service instance that must still be live when it delivers |
| `rescue_channel_path`, `rescue_channel_mode` | protected local rescue channel path (distinct from `channel_path`) and mode (owner rw, closed to other users) |
| `rescue_replay_window_ms` | release-declared first-delivery freshness window, at most `5000` ms |
| `rescue_evidence_key` | release-declared 64-hex HMAC key used by the rescue entry to issue `evidence_digest` and by `seatloomd` to verify it |
| `rescue_observation_key` | release-declared 64-hex HMAC key used by the trusted readback observer to sign an observation and by the rescue entry to verify it before issuing a confirmation |
| `systemd_version_min`, `logind_version_min` | supported platform versions |
| `take_control_timeout_ms`, `session_start_timeout_ms`, `login_accept_timeout_ms` | manager/logind call, anchor session-start and login-acceptance bounds |
| `seats` | accepted logical seats: `logical_seat`, `system_seat` (logind name), `card` |
| `release_tier`, `avatar_authority`, `avatar_formats`, `avatar_max_bytes`, `avatar_max_pixels` | release tier and avatar profile bounds |

This narrowed entry does not enable VT allocation, cooperative pause or
trusted input shares. A deployment config that still carries `vt_allocation`,
`vt_timeout_ms`, `pause_timeout_ms` or a per-seat `vt` is rejected as
`unconfigured` instead of silently ignoring the request.

### Managed device sessions and anchors

Configured Seats are candidates only: `seatloomd` connects to the current
logind owner and requires `ListSeats` to list the configured `system_seat`
before it starts an anchor instance or opens a device session for that Seat.
A missing or unknown seat is refused without disturbing seats that were
already proven. This narrowed entry reconciles seats at startup only; it does
not install the per-Seat logind event worker that would adopt a later
`SeatNew`; device-authority removal is accepted through the supervisor's
`seat_remove` control request, which seals the old Seat while keeping a live
Linux login, and leaves the old reference `unavailable` to ordinary queries.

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
`ListUnits` must agree when the manager returns a `ListUnits` row. A loaded,
inactive unit instance that the manager omits from `ListUnits` (as systemd 262
does for a template instance that was only loaded) is still an authoritative
readback: the unit properties report `LoadState=loaded` and an inactive state,
and the omission carries no job. A `ListUnits` query failure, missing or
mistyped properties, an active/queued property state without a row, or a row
that disagrees with the properties keeps the Seat refused.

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
directory survives a service stop/start and does not survive a reboot. It also
creates `/run/luwe` (root, `0755`) and `/run/luwe/shell-input`
(root:`seatloom`, `1770`) for the fixed protected input authority entry
`/run/luwe/shell-input/authority.sock`, which managed deployments bind by
default; the legacy local path binds an authority endpoint only when
`--input-authority-socket` is passed. Each Seat has one final record named by
its full template instance, owned by the service UID with mode `0600`.
`seatloomd` is the only writer; the bootstrap and anchor never inherit the
record file or directory handles, and the template hides
`/run/seatloom/managed-sessions` from its mount view with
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
  is bound to the exact boot ID, unit instance, service/seat-probe generation
  and invocation and is consumed only for the old-scanout obligation; it never
  settles control, device shares, copies, Sessions, units or processes. After a
  `TakeControl(false)` request the endpoint has no production readback for
  old scanout, so the seat falls to `Needs isolation` unless the old scanout
  is independently proven by a rescue confirmation, or unless device shares,
  copies and scanout are each independently excluded by the endpoint readback.
- **Needs isolation**: everything else — a damaged record, an unknown start
  job or `InvocationID`, a live instance with unproven ownership, unreadable
  authority, a replaced object, failed cleanup/scanout confirmation or a
  lingering conflict. The record is retained, the effect gate stays closed,
  no unproven object is signalled or stopped by unit name, and no new
  instance of the same unit may start until independent rescue resolves it.

Records do not survive a kernel reboot. A first boot with no final record is
only an empty initial state when the current systemd manager, logind owner,
kernel device/DRM endpoint and `/run/seatloom/managed-sessions/` directory are
read back and old start/stop jobs, live instances, Sessions, control requests,
device shares, copies and scanout are all independently excluded and the
reconciled record directory is empty; a clean systemd/logind directory alone is
not enough, and an empty record file is not an empty directory. A loaded,
inactive unit instance omitted from `ListUnits` is not unreadable authority:
the manager's unit properties still prove its activity state, and the missing
row means no queued start/stop job, whereas a `ListUnits` query failure or an
active/queued state remains unproven. `seatloomd`
reads each obligation fail-closed: unreadable systemd/logind authority, an
active or absent DRM readback, any service-owned open descriptor on the card,
or a remaining final record or temporary in the record directory keeps the
seat isolated. Scanout is read from the kernel-authored read-only
`/sys/class/drm/cardN-*` connector `enabled` state, since the service is
non-root and never opens device nodes; every connector must be readable and
`disabled` to prove idle, while an active, malformed, missing or absent
connector state is unproven. Scanout identity is resolved from the configured
device's actual `st_rdev` through `/sys/dev/char`, never from the configured
path basename, so a symlink alias cannot select another card. A final record
for another configured seat is allowed when it is attributed to that seat's
own unit and has a provably different DRM control domain, whether it is a
current-generation peer record or an older located residue retained for that
seat's isolation; a record for this unit, an unknown owner, same-domain
residue, a temporary or an unresolvable domain keeps the candidate isolated.
An isolated seat is not resumed automatically. This fail-closed
outcome is part of the contract, not a defect.

The independent rescue entry is a supervised maintainer service command
(`seatloom-rescue`) that authenticates through the protected local channel
with its release-declared signer identity, kernel peer credentials and live
service instance, verifies a signed `RescueObservation` supplied with
`--observation` against `rescue_observation_key` and the confirmation's exact
old scan, issues one `RescueConfirmation` package (recomputing and signing
`evidence_digest` with the protected `rescue_evidence_key`) and returns a
synchronous receipt on the same channel. The package carries the core fields
`boot_id`, `unit_instance`, `invocation_id`, `service_generation`,
`seat_probe_generation`, `outcome` (`stopped` or `safe_replacement`) and
`readback`, and the signed outer fields `schema_version`, `system_seat`,
`affected_scan_refs`, `affected_control_refs`, `evidence_digest`,
`issued_at_monotonic_ns` and `signer`; every string is non-empty except a
null `invocation_id`, and the reference arrays are never null. Freshness is
checked once after signer, peer, generation, field and boot checks using the
seatloomd-recorded authentication timestamp: a future timestamp is rejected as
`invalid_request`, and a timestamp beyond the configured
`rescue_replay_window_ms` (at most `5000` ms) is rejected as
`window_expired` without writing any seen marker. The scan and control
references are canonical `scan-v1:`/`control-v1:` strings derived from the
retained startup record (boot, seat, unit, invocation, old service generation,
probe generation, control client and bus). The observation digest covers the
observer identity, both canonical references, outcome, readback, schema and
observation time under `rescue_observation_key`; issuance refuses a wrong
source, a non-canonical or inconsistent reference, or a readback for another
old scan before any digest is issued, and `evidence_digest` is an
HMAC-SHA256 over those references, the readback and the confirmation's
current-generation fields using `rescue_evidence_key`. The gate rejects
evidence bound to a different scan or record as `invalid_request` and an
invalid or foreign-key issuance as `unauthorized` before writing any seen
marker or consuming the confirmation; only a confirmation signed by the
declared issuance boundary for the exact retained old scan can reach
consumption, and it still proves only the scanout obligation. Only a timestamp inside the
window writes the irreversible in-memory seen marker before consumption; a
channel that drops after that point reports the local `disconnected_unconsumed`
result, and any later resubmission of the same confirmation is rejected with
`replay`. Restarting `seatloomd` clears the seen/consumed markers and
invalidates old confirmations. A consumed receipt records `released` or
`quarantined` reconciliation state but proves only the listed old scanout
stopped or was safely replaced.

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

The managed ready file is UTF-8 with LF-separated lines and exactly seven
lines in this order: `ready`, `schema-version=<uint16>`,
`service-generation=<uint64>`, `input=<enabled|disabled>`,
`greeter=<available|unavailable>`, `seats=<JSON string array>` and
`managed-sessions=<uint64>`. `seats` is the array of current managed seat
names; a zero-seat state writes `seats=[]` together with the numeric
`managed-sessions=0`, never an omitted key, `null` or `proven`. `seatloomd`
writes it through a temporary file in the same protected runtime directory.
Before any candidate Seat admission (logind checks, startup record commit,
`StartUnit`, login), it hard-links the previous confirmed document as a backup,
writes a protected single-line provisional marker naming that backup (or
`none`), fsyncs the directory, renames the temp file to the final path and
fsyncs the directory again. While a provisional marker exists, formal readback
never accepts the final path: it serves the named previous healthy document, or
`not_ready` when no previous document existed. A real final-write failure
(hard link, marker, rename or directory fsync) therefore refuses the affected
Seat before any new-generation registration, `StartUnit` or login exists, and
healthy Seats keep their previous ready document unchanged. After the new
Session is established and the Seat runtime is added to the supervisor, the
daemon confirms the document by retiring the marker and then the backup; only
then does the final path become the formally read document. If admission or
activation fails afterwards, rollback restores the previous document (or
removes the final path when none existed) and retires the marker; if that
restore fails, the marker is retained so formal readback still serves the
previous healthy document even when the rejected candidate bytes remain at the
final path and can no longer be unlinked, truncated or had their mode changed.
If the previous document was restored but retiring the marker fails, the backup
is kept with the marker so formal readback still resolves the healthy restored
document instead of a marker pointing at a deleted backup.
Healthy Seats stay running, and the current daemon retries the pending
publication so the same generation reads back the true active-seat count after
the protected directory is repaired. A legal zero-seat
startup publishes a current-generation
`seats=[]`/`managed-sessions=0` document, which is not evidence that old residue
was cleared or that login is ready; a real write failure still refuses readiness.
The
`service-generation` must equal the current service generation, so a reader
rejects an old-generation file. `seatloom-support --ready-file` reads and
validates the file (owner, mode, file type, grammar, key order, enum, types,
generation and zero-seat consistency) and exits non-zero with `not_ready`
when any check fails. It does not claim Greeter readiness: this narrowed
entry has no trusted input production path, so Greeter stays `unavailable`
until that fixture exists.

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
non-managed logical-Seat path accepts device-authority or authorized logical
removal through the targeted `seat_remove` request: the gate seals and every
Domain authorization revokes immediately, the old reference becomes
`unavailable` to queries and batches, and the removal record stays in the
diagnostic trace. Crossing the 500 ms safety budget without a safe replacement
or stop-scan proof quarantines the affected resources; `seat_removal_proof`
records writer closure evidence and reclaims only once every obligation is
met. Stop-scan proof comes only from the daemon's own display-writer
`stop_scanout` receipt and safe-replacement proof only from runtime
writer/plane receipts; caller-supplied fields never prove either. A
re-confirmed same-name Seat gets a new reference and generation and
never inherits old authorization. The removal accounting is persisted in
`seat-state.json` next to the runtime control socket (0600, written
atomically): a service restart re-admits a Seat whose previous life was
removed under a fresh opaque reference and newer generation, keeps it
quarantined while the old obligations are unsettled, and rejects every old
reference; an unreadable or corrupt state file refuses startup instead of
forgetting old accounting. The removal intent is written before the Seat is
sealed, so a failed write answers an error rather than `accepted`, a crash or
a failed follow-up write still rotates the reference on restart, and the same
record lands on a retry once the disk recovers. Ledger writes run off the
Engine locks and the watchdog queues them in the background, so a slow or
failing disk never delays the 500 ms safety deadline or the display-writer
stop handoff. A later generation's settled record never lifts an earlier
generation's unsettled quarantine: the admission derives isolation from all
unsettled removal records. The managed `--display-manager` path checks
logind `ListSeats` at startup as described above and does not subscribe to
later `SeatNew`/`SeatRemoved` events in this narrowed entry.

With one Seat the producer socket is `--producer-socket`; with several, each
Seat uses `<producer-socket>.seat-<id>`. The single public control socket
requires every seat-scoped request to carry `seat_id` and `seat_generation`
(the local tools expose `--seat` and `--seat-generation`); unknown, removed
or stale-generation targets return `unavailable` with no state change. An
empty envelope on `seat_status` (no `seat_id`) returns a per-Seat `seats`
record list. VT handoff is not enabled in this build: `SeatVtYield`,
`SeatVtResume` and `DisplayVtYield` return `unavailable` without changing the
Seat state rather than accepting caller-supplied proofs or fabricating a
kernel VT.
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
sudo seatloom-support --control-socket /run/seatloom/runtime/control.sock --trace
sudo seatloom-support --control-socket /run/seatloom/runtime/control.sock --seat 1 --seat-generation 1 --trace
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
`--trace` prints the restricted diagnostic document instead: untargeted it
lists each routed Seat's trace and every original removal record, and with
`--seat`/`--seat-generation` it reaches a removed reference's own record. It
is the operator-facing entrance to the same diagnostic as `TraceDump`.
Diagnostics larger than one control frame are returned in pages carrying
`next_cursor` (the next request passes it back as `cursor`); `--trace`
follows the cursors and prints one merged document, and paging never drops an
unsettled removal record.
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
or an independent rescue path. Cooperative pause/resume, per-Seat input
shares, retirement isolation and VT handoff are not enabled in this entry
and belong to separate work. The listed D/U fixtures remain release
prerequisites: without them the managed tier is not reported ready and
acceptance is not claimed.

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
Under the formal service identity (`CAP_SETUID`/`CAP_SETGID` ambient and
bounding, no `CAP_KILL`), the supervisor observes a foreign-UID host through
the held pidfd's poll notification and `/proc/<pid>/stat`, never by sending a
signal: an `EPERM` on signal 0 or `pidfd_send_signal` is not exit evidence.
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
- C-GM1–C-GM7 runtime GPU switch state machine, Host feedback, copy ladder, diagnostics and metering: `crates/seatloomd/src/gpu_switch.rs` → `crates/seatloomd/tests/gpu_switch.rs`.
- C-GM1–C-GM7 runtime GPU switch control entry: `crates/seatloomd/src/gpu_switch_control.rs`, `crates/seatloomd/src/control.rs` (`gpu_*` ops), `crates/seatloomd/src/server.rs` and `multi_seat.rs` dispatch → `crates/seatloomd/tests/gpu_switch_control.rs`.

`gpu_switch_begin`, `gpu_switch_advance` and `gpu_switch_status` drive the
switch rows and report their flags; `gpu_path_query` answers C-GM2 path costs;
`gpu_copy_plan`, `gpu_copy_enqueue`, `gpu_copy_complete`,
`gpu_copy_issue_ticket`, `gpu_copy_settle_ticket`, `gpu_copy_fail` and
`gpu_copy_status` expose the C-GM5-A copy ladder; `gpu_meter_begin`,
`gpu_meter_record_copy`, `gpu_meter_observe_movement`,
`gpu_meter_request_update`, `gpu_meter_observe_frame` and `gpu_meter_query`
cover C-GM7 metering. Success responses are
`{"status":"gpu_switch","json":"..."}`; refusals are
`{"status":"err","error":"..."}`. `gpu_switch_begin` and `gpu_copy_enqueue`
validate source/target GPU ids and `gpu_generation`, and the ready hardware
Worker `executor_generation`, against live GPU authority observed under the
managed render plane lock, which is held across validation and admission so a
Worker or GPU failure reported before admission cannot issue a ticket. A
missing authority refuses with `unavailable`, unknown devices or executors
with `unknown_gpu` or `unknown_executor`, stale generations with
`stale_generation` or `stale_executor_generation`, and malformed relay
endpoints with `invalid_relay_endpoint`. Each admitted copy reports the
daemon-issued task `executor` separately from its `worker_generation`
provenance, so one healthy Worker can run independent tasks while a task replay is refused by
its copy-read ticket or write-ready edge. A relay second segment also requires
its source-to-relay proof segment's source GPU generation and Worker
generation to remain current; a late old proof cannot authorize a new relay
read ticket. Late completion of an old-generation
segment may settle only its original copy-read ticket; issuing a new target
read, scan or capture ticket, or reporting `target_may_sample_or_scan`, is
refused with `stale_generation` while the target GPU generation is not current.
A `source_to_relay` segment has no target GPU and refuses target read, scan and
capture tickets with `invalid_ticket_kind`; only a direct or relay-to-target
segment may issue them.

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
- Removal records are visible through this restricted diagnostic only (C-87-
  R5): an untargeted `trace_dump` returns a `seatloom.diagnostic.v1`
  document with each routed Seat's trace and every original removal record
  (source, discovery instance, phase, last proven stage, closure flags and
  the unmet obligations), and a targeted `trace_dump` on a removed reference
  returns its trace and record. A document larger than one 64 KiB control
  frame is split into bounded pages linked by `next_cursor`; `last_proven_stage`
  and `unmet` follow the live read-ticket ledger, so settled read tickets are
  not reported as an obligation and an in-flight one keeps `obligations_met`
  unproven. Ordinary `seat_status` and batch queries keep returning
  `unavailable` for removed, unknown and stale references. The
  `seatloom-support --trace` command is the same authorized entrance and
  follows the cursors into one document.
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
- the formal release ownership and install location of the independent rescue
  entry (its code and configuration interface are delivered as
  `seatloom-rescue` and the `rescue_*` deployment keys; the release
  maintainer confirms where the supervised service installs it);
- the deferred cooperative pause/resume and per-Seat trusted-input production
  paths, which this narrowed entry does not enable; there is no managed input
  worker in this build, so the Greeter surface is not reported ready.
