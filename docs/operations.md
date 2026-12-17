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
tests, the conformance fixtures, the smoke test and a line-coverage gate of 80%.

The packaging gate (`packaging/tests.sh`: reproducibility, install, upgrade and
downgrade refusal) is **required as a CI job and is not wired yet**. The
automation identity cannot push a workflow change:

    remote: refusing to allow a GitHub App to create or update workflow
    `.github/workflows/ci.yml` without `workflows` permission

The `package` job is pending restoration of the Workflows write permission for
the workspace GitHub App `app/multica-tsic404` by the workspace owner. Once
restored, add the job (checkout, Rust toolchain, rust-cache,
`run: bash packaging/tests.sh`), rerun CI, and update this section and the
README. Until then run `bash packaging/tests.sh` before tagging; that is a
local check, not the missing CI gate.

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
    --producer-socket /run/seatloom/producer.sock \
    --control-socket /run/seatloom/control.sock \
    --output primary=1920x1080 \
    --ready-file /run/seatloom/ready \
    --backend auto --session auto --input auto
```

`--backend drm` never falls back to headless; `auto` falls back with a warning
when no device stack is available. The ready file contains `ready` plus the
input state. The log line `capability tiers announced: …` is the effective
announcement: it lists `buffer.v1` alone unless input routing is effective, in
which case `input.v1` follows. The control-plane `SupportInfo` reports the same
effective set, and `input.v1` is never announced by the static table alone.

## Display manager and Greeter

`seatloomd --display-manager` is the boot/VT login entry. It presents the
built-in trusted Greeter on the first output that fits the operation card,
authenticates through PAM, launches one session agent and returns to the
Greeter on logout. The daemon never treats a successful authentication or a
spawned process as a desktop: the Seat moves to `preparing` and reaches
`desktop` only after the session compositor becomes the active producer and
its first frame is actually presented.

Prerequisites on the host:

- A dedicated `seatloom` account in `video`, `render` and `input`, able to
  open the deployment-assigned DRM and input devices (and optionally one host
  device session through libseat for the console). Logical Seats are not
  logind Seat identities.
- `/etc/pam.d/seatloom` from `packaging/pam.d/seatloom` (or an equivalent
  service that authenticates and accounts through the system login authority).
- A session supervisor configured by the deployment through
  `--session-command`. seatloom has no built-in session path and no default;
  for a LUWE deployment this is the `luwe-session` installed and owned by
  LUWE. Starting `--display-manager` without a configured session supervisor
  exits with a diagnostic instead of falling back. The supervisor receives
  `SEATLOOM_SEAT`, `SEATLOOM_SEAT_GENERATION`, `SEATLOOM_LOGIN_INSTANCE`,
  `SEATLOOM_LOGIN_GENERATION`, `SEATLOOM_DOMAIN` and
  `SEATLOOM_PAM_SERVICE`. It starts the user compositor, writes that child's
  decimal PID and a newline to file descriptor 3 (`SEATLOOM_CREDENTIAL_FD`),
  then reads the one-time producer credential from the same descriptor. The
  daemon verifies a live child process in the login session with the login UID
  and binds the credential to that process instance. The supervisor passes the
  credential to the compositor, which obtains readiness through the normal
  producer handshake; the daemon waits for that producer's first frame.

Foreground run (use a free VT; `--backend drm` never falls back). Set the
session supervisor path for your deployment; a LUWE deployment uses the
`luwe-session` path installed by LUWE:

```sh
export SEATLOOM_SESSION_COMMAND=/path/to/deployment/session-agent
sudo seatloomd \
    --display-manager \
    --backend drm --session libseat --input libinput --seat seat0 \
    --pam-service seatloom \
    --session-command "$SEATLOOM_SESSION_COMMAND" \
    --producer-socket /run/seatloom/producer.sock \
    --control-socket /run/seatloom/control.sock \
    --ready-file /run/seatloom/ready
```

The ready file reports `input=…` and `greeter=ready` (or `greeter=unavailable`
when input, PAM, the configured session supervisor or a fitting operating
screen is missing). Without a trusted surface the Greeter does not accept
credentials. A missing input backend, PAM service or session configuration
leaves the Seat in `checking`; a missing operating screen shows
`DISPLAY TOO SMALL` on the safe surface. Starting with `--display-manager`
but without `--session-command` stops at startup with exit code 2 and a
diagnostic naming the missing configuration; it never substitutes a path.

### Multi-Seat operation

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
both isolated under C-89 instead of being presented as independent. Logical
Seat removal and retirement-query semantics remain deferred to TSI-5334.

With one Seat the producer socket is `--producer-socket`; with several, each
Seat uses `<producer-socket>.seat-<id>`. The single public control socket
requires every seat-scoped request to carry `seat_id` and `seat_generation`
(the local tools expose `--seat` and `--seat-generation`); unknown, removed
or stale-generation targets return `unavailable` with no state change. An
empty envelope on `seat_status` (no `seat_id`) returns a per-Seat `seats`
record list. Only a logical Seat whose physical DRM backend was granted by the
host device session (with live platform enable evidence) may receive
`SeatVtYield` / `SeatVtResume`; the proof is rechecked at the control commit
point and invalidated immediately by loss of the platform grant or isolation.
Additional logical Seats without that evidence are refused rather than given a
fake kernel VT. Seat removal and retirement-query semantics are deferred to the
architecture decision tracked by TSI-5334.
Credentials move only from the trusted
form into the bound PAM challenge; they are zeroized on failure, cancellation
and timeout and never enter the environment, command line, diagnostics or
trace.

The visible outcomes are:

- wrong credential → `LOGIN FAILED`, the credential field is cleared and the account is kept;
- cancel or expiry → `CANCELLED`/`LOGIN UNAVAILABLE`, a fresh challenge;
- accepted identity → `PREPARING DESKTOP`; failure or a 15 s preparation
  timeout returns to the Greeter;
- first producer frame → the Greeter is removed and the desktop may take input;
- session exit → logout returns to the Greeter.

Install the packaged unit and PAM file for systemd (adjust the prefix if the
package was installed somewhere other than `/usr/local`):

```sh
sudo install -Dm644 /usr/local/share/seatloom/seatloomd.env.example \
    /etc/seatloom/seatloomd.env
# edit /etc/seatloom/seatloomd.env and set SEATLOOM_SESSION_COMMAND
sudo install -Dm644 /usr/local/share/seatloom/seatloomd.service \
    /etc/systemd/system/seatloomd.service
sudo install -Dm644 /usr/local/share/seatloom/pam.d/seatloom /etc/pam.d/seatloom
sudo systemctl daemon-reload
sudo systemctl enable --now seatloomd
```

The packaged unit sources `/etc/seatloom/seatloomd.env` and passes its
configured session supervisor to `seatloomd`; the unit does not embed a
specific session product path.

The unit runs as the dedicated `seatloom` account with the device-session,
VT and session-entry capabilities; it starts on `graphical.target` and
conflicts with the VT getty. The control socket is root-owned through
`--authority-uid 0`, so privileged recovery and test actions can use:

```sh
sudo seatloom-support --control-socket /run/seatloom/control.sock --seat 1 --seat-generation 1 --status
sudo seatloom-support --control-socket /run/seatloom/control.sock --seat 1 --seat-generation 1 --lock
sudo seatloom-support --control-socket /run/seatloom/control.sock --seat 1 --seat-generation 1 --logout
```

`--lock` and `--logout` are display-manager commands: the manager seals input,
presents the lock/greeter safe surface and proves coverage before it asks the
lifecycle to complete the transition. Without a running display manager they
are queued and have no effect; the lower-level `SeatLock`/`SeatLogout` control
requests are refused while a display manager owns the Seat, because it is the
only effect writer, and remain available to a session authority that supplies
its own proofs only when no display manager runs.
Lock and unlock use a separate Seat-bound challenge from login; unlocking never
reuses the login attempt.
PAM start and session spawn are the real start boundary: a stop that wins the
start gate makes no call, and a call that already started may only finish and
be reclaimed. A VT disable is acknowledged only after the Seat is sealed and
the backend proves stopped scanout; an unprovable stop isolates the Seat
instead of reporting it paused, and reports the stop evidence with the
acknowledgement.
VT resume re-probes the device generation in the same commit that presents the
safe surface and publishes the Greeter or recovery, so one resume event is
enough even when the old target is no longer valid.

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
seatloom-support --control-socket /run/seatloom/control.sock --tier graph.v1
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

Switching the VT away from the Seat (for example `chvt 2`) sends libseat a
session-disable event. If the scanout stop or session disable fails,
`seatloomd` quarantines the Seat and every output instead of reporting
`paused`:

```text
seatloomd: session disable: backend protocol failed: scanout stop commit failed (-13)
seatloomd: session transition incomplete; keeping the Seat isolated (device_generation=1)
```

Returning to the VT (`chvt 1`) does not clear this state. `seat_status` shows
`state: "quarantined"`, `input_sealed: true` and `quarantined_outputs: [1]`;
the `SupportInfo` report (`seatloom-support --control-socket ... --json`)
shows the same under `seat`, together with `seat.device_generation` and each
output's `output_id`, `generation` and `capability_generation`. A producer
submitting in this state gets:

```text
Error { reason: Unavailable, detail: Some("output generation is quarantined"), request_complete: true }
```

Recovery is explicit and happens on the control socket. A request is one
frame: a 4-byte little-endian length followed by UTF-8 JSON, accepted only
from the daemon's authority UID. `seatloom-support` reads the support report
but has no subcommand for the recovery requests; send them with the session
manager's control client.

1. Before sending `device_reprobed: true` or releasing an output, have the
   authorized session/device management path confirm that the seat session
   and its VT are active for this Seat again and that the device was
   returned and re-verified. With libseat the VT return arrives as a
   session-enable event: `seatloomd` reopens the DRM device and re-probes
   its KMS resources, modes and planes for every configured output; a
   reopen or probe failure logs `seatloomd: session enable: ...` in the
   daemon log and leaves the Seat isolated. The two control requests do not
   prove hardware recovery: `seat_vt_resume` passes `device_reprobed` to the
   lifecycle as the caller's assertion, and `reprobe_output` only advances
   the named output's generation and releases its write gate. If session
   enable failed or device/output recovery cannot be confirmed, keep the
   Seat and outputs quarantined: do not send `device_reprobed: true` and do
   not call `reprobe_output`. Stay isolated and use the deployment's
   trusted recovery path (C-87/C-89): the system recovery page or Seat
   system console when a safe surface can be proven, otherwise the
   independently verified local Linux console or management entry; leave
   `quarantined` only after device authority, login authority and
   presentation are re-verified.

2. Read `seat.device_generation`, `outputs[].output_id`,
   `outputs[].generation` and `seat.quarantined_outputs`:

   ```sh
   seatloom-support --control-socket /run/seatloom/control.sock --json
   ```

3. Send `seat_vt_resume` with `device_reprobed: true` and a strictly newer
   device generation, then send `reprobe_output` for each output still listed
   in `quarantined_outputs`, using that output's own strictly newer
   generation:

   ```text
   {"op":"seat_vt_resume","device_reprobed":true,"new_device_generation":2,"target":"recovering"}
   {"op":"reprobe_output","output_id":1,"generation":2}
   {"op":"reprobe_output","output_id":2,"generation":2}
   ```

`target` must be `greeter`, `locked` or `recovering`; another value returns
`{"status":"err","error":"invalid"}`. When the Seat is `paused`,
`device_reprobed: false` or a `new_device_generation` that is not newer moves
it to `quarantined` and quarantines the outputs. A `reprobe_output`
generation that is not newer than the output's current generation returns
`{"status":"err","error":"invalid"}`.

The lifecycle accepts `seat_vt_resume` only from `paused`. On the failed
session-disable path above the Seat is already `quarantined`, so the call
returns its current state without clearing any output: the trace records
`seat_state` with `transition: "quarantined"`, `result: "rejected"`, and the
same outputs remain in `quarantined_outputs`. If the Seat was `paused` and
`seat_vt_resume` succeeds, the engine advances every output generation
itself; read `outputs[].generation` again before deciding which outputs still
need `reprobe_output`. A single `reprobe_output` releases only the named
output (`{"status":"ok","credential":null}`); with multiple quarantined
outputs, repeat it for each one using that output's current generation. The
response to `seat_vt_resume` is a lifecycle step summary, not a status
snapshot: its `quarantined_outputs` and `trace_events` fields are not live
values, so confirm with `seat_status` or `SupportInfo`.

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

`bash packaging/tests.sh` (run locally; the CI job is pending the workflow
permission above) produced:

```text
== reproducible build (0.1.0)
reproducible: <sha256 of the artifact; printed by the script>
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
