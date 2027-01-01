# seatloom

Seatloom is the single system compositor for a Linux machine. It manages
devices and seats, composes and scans out frames, controls displays, and
enforces Scope-based access. Wayland and X11 applications reach the same
resources and access rules through separate adapters.

## Where it sits

- One Seatloom instance per machine. It owns the physical inputs, outputs, and
  seats; applications, the shell, portals, and session agents do not.
- Hosts the trusted login (Greeter) and the lock screen. Successful
  authentication is a login authority decision, not proof that a desktop is
  ready.
- Hosts the system-side login and session entry: each graphical login gets a
  session agent, which registers its endpoint and starts the shell on the
  endpoints and scopes Seatloom provides.
- Provides the protocol-facing side for Wayland clients and, through its X11
  adapter, for X11 clients. The X11 adapter loads
  [libxserver](https://github.com/tsic404/libxserver) as a shared library;
  `libxserver` handles X11 connections, resources, software drawing, and X11
  input for one X screen and seat, and is not a second system compositor.

Two people can use one machine with separate keyboards and screens. One can
change seats or move a session to a remote connection while the other keeps
receiving their own input and picture.

## Design intent

- Keep resources (Device/Seat, Render, Display, Domain/Scope) and their
  authority decisions protocol-neutral; adapters map local protocol objects onto
  them and cannot add permission.
- Deliver input and frames only to the audience that was approved, and withdraw
  a delivered effect before another audience can receive it.
- Show expected device allocation, actual allocation, and the evidence
  separately, so a failed or partial assignment can be diagnosed by stage.
- Verify color, variable refresh, damage, and scanout per physical output.

## What it will not do

- Be a desktop distribution, an application launch bus, a filesystem
  authorization layer, a media encoder, an input method, a screen reader, or a
  power daemon; each has its own owner.
- Protect data from someone who already holds the kernel, a trusted backend, or
  host-administrator rights, or undo data already delivered to an external
  audience.
- Promise that every X11 extension, Wayland interface, toolkit, GPU, and
  monitor combination works; a virtual or nested presentation is not evidence
  that the same content reached a physical screen.

## Architecture

The repository is a Rust Cargo workspace containing the producer protocol
endpoint, the control-plane engine, the compositor SDK, a minimal third-party
Buffer-only producer, and the protocol conformance fixtures.

The authoritative design lives in the project design repository
(`tsic/lume-design`, private; ask a maintainer for access) under `seatloom/`:
`design/domain-producer.md`, `design/system-seat.md`, `design/contracts.md`,
`design/producer-protocol.md`, `design/compositor-sdk.md`,
`design/end-to-end-baseline.md`, and the acceptance criteria in
`verification/compositor-integration.md` and
`verification/end-to-end-baseline.md`.

The control socket drives system-side operations: Seat status, lock, unlock,
logout, hotplug, GPU reset, compositor/control-plane loss, trusted UI layers,
output quarantine/re-probe, input routing and trace dump, alongside login
grants, credential issuance and revocation. VT yield/resume requests are
refused as `unavailable` in this build. Trusted display
is not a control confirmation: the engine marks a trusted layer displayed only
from a flip whose layer set and commit sequence match the frame's approved
composition. Frame submissions must carry their own color space, transfer
function and transform; the protocol does not default them from the output
configuration.

## Capability tiers and support entry

Only a tier that is frozen in the merged design *and* proven by evidence is
announced, and only while it is effective: today that is `buffer.v1`, with
`input.v1` joining it only while input routing is effective (a deployment that
opened no input device announces `buffer.v1` alone). Every other tier — Scene,
Graph, Shader (`C-101`–`C-106`, draft/candidate), DRI3/GLX, cross-GPU, guest
window export, the 60/120/144/240 Hz refresh tiers and multi-Seat — stays closed
and is refused with the condition that would lift it:

```sh
seatloom-support                       # announced and closed tiers
seatloom-support --tier refresh.120    # refused, exit 1, prints the unlift condition
seatloomd --enable-tier graph.v1       # refused, the daemon does not start with it
```

A producer that lists a closed tier as *optional* keeps the Buffer path (the
defined fallback); one that requires it receives `UNSUPPORTED` and the
connection closes. The same holds for `input.v1` while input routing is not
effective: it is not announced, an optional request falls back to Buffer, and a
required one is refused. Losing the last input device withdraws the capability
and notifies connected producers with `CAPABILITIES_CHANGED`; restoring routing
re-announces it. A presentation mode without a proven tier is rejected at
configuration time, so no deployment can advertise a candidate mode. A refresh
window (`refresh_min_mhz`/`refresh_max_mhz`) is accepted as the C-90 timing
information passed to producers, but it announces nothing: the `refresh.*`
tiers stay closed, the support report keeps `refresh_announced = false`, and a
producer may claim a frame time only for a `refresh.<rate>` tier it negotiated,
so an unproven window is refused at the producer entry and Buffer is used.
The gate table is `crates/seatloom-core/src/capability.rs`; the recorded
evidence and 待证 items are in `docs/support-matrix.md`. SDK integration and
error mapping are in `docs/sdk.md`.

## System output backend and device entry

The daemon can run the real DRM/KMS output path, loaded at runtime so hosts
without development headers still build:

- `--backend auto|drm|headless` selects the output path. `drm` opens
  `/dev/dri/card0` (override with `--drm-device`), probes connectors, CRTCs
  and primary/overlay planes, imports producer DMA-BUFs or allocates dumb
  scanout buffers, and performs atomic commits for direct scanout, plane
  composition and full-system composition. `auto` tries DRM and only falls
  back to the explicit headless stand-in with a warning when no real device
  stack is available; `drm` fails instead of silently substituting headless.
- `--composition-mode direct|plane|full` requests the presentation paths for
  every configured output. `direct` prefers direct scanout when the frame and
  output satisfy its conditions, and redraws known-uncommitted failures
  through full-system composition when the output probe verifies that path;
  `plane` allows trusted overlays and falls back to full-system composition
  when a layer cannot be represented by a plane; `full` composes the producer
  frame and trusted surfaces into one CPU buffer before scanout. The DRM
  probe clears composition capabilities the output cannot present (for
  example a primary plane that cannot scan out the XRGB8888 target), while
  qualified direct scanout stays available; session reopen re-probes the
  device and applies the refreshed capabilities to the new output generation
  without bypassing the configured mode's path restrictions.
- The backend retains matching flip/vblank evidence (`FlipCompletion`,
  `VblankStamp`), post-commit kernel plane state (`PlaneState`), and a
  stop-scanout operation that proves the CRTC and every plane are inactive
  (`ScanoutStopEvidence`). A commit whose flip event does not arrive is
  reported as `Uncertain`; its output generation is quarantined so later
  frames cannot reach the backend or replace retained resources until an
  explicit re-probe, never presented or reused. A `--session` host device
  chain is optional for logical Seats; managed device sessions are registered
  per logical Seat by deployment configuration and a per-Seat anchor, and the
  daemon proves logind's `TakeControl`/`TakeDevice` authority for that Seat's
  device instead of relying on a host-wide session; cooperative pause/resume
  runs through a per-Seat logind authority event worker, trusted input is
  opened through `TakeDevice` by a per-Seat input worker, while external VT
  yield/resume handoff and retirement isolation remain disabled.
- `--session auto|libseat|none` optionally loads one host-wide `libseat`
  device-access chain at runtime for the physical console (Logical Seats are
  owned by Seatloom and are not logind/libseat Seat identities). The session
  thread acknowledges disable only after the daemon stops scanout and opens
  DRM/input devices through `libseat_open_device`; when no host session or the
  session cannot open an assigned card, the deployment device permissions open
  it directly. Disable suspends the console Seat; enable reopens the DRM
  device, advances device/output generations and resumes into recovery.
- `--input auto|libinput|none` loads `libinput`/`libudev` at runtime, assigns
  the configured seat name, opens devices through the libseat session when
  present, and routes keyboard/pointer/touch events through the same Seat,
  route-generation and trusted-challenge gates as control-plane input. A
  loaded libinput context alone does not make input available: `auto`
  publishes `input=disabled` (and `InputStatus{enabled:false}`) unless at
  least one device was actually opened, and the control status follows later
  hotplug/unplug. Explicit `--input libinput` exits when no device is usable
  instead of silently degrading.
- The system compositor (`render`) performs bounded CPU composition of a
  full output frame and system-owned trusted surfaces for full-system and
  fallback paths; trusted surfaces are generated by Seatloom and never read
  producer pixels.

The real KMS evidence path has a runnable probe for each presentation path:

```sh
cargo run -p seatloom-core --example drm_kms_probe -- /dev/dri/card0 1024x768 direct
cargo run -p seatloom-core --example drm_kms_probe -- /dev/dri/card0 1024x768 plane
cargo run -p seatloom-core --example drm_kms_probe -- /dev/dri/card0 1024x768 full
```

`direct` imports a producer-sized `udmabuf` DMA-BUF and commits the primary
plane; `plane` commits the producer buffer plus a system-owned trusted overlay
plane; `full` composes the producer buffer and trusted surface into one dumb
buffer before scanout. Each mode prints the matching flip/vblank, kernel plane
state and scanout-stop evidence. `direct` and `plane` use `/dev/udmabuf` to
turn a memfd into a producer DMA-BUF when no real producer buffer is attached;
deployments with a real DMA-BUF producer do not need `udmabuf`. The probe needs
DRM master access (root or the seat session) and is not a substitute for the
daemon's trusted-UI and producer paths.

The in-process `HeadlessBackend` is a deterministic stand-in for protocol
tests and the smoke script; it advertises no refresh timing range or VRR
capability. Physical display evidence belongs to deployment acceptance, not
this repository document.


## Display manager and Greeter

`seatloomd --display-manager` is the formal boot/VT login entry (C-R6/C-R6-P).
It is started by `seatloomd.service` under the package's dedicated non-root
service account and reads all deployment values from a protected deployment
config (`--deployment-config`). For each accepted Seat it starts a static
per-seat systemd template instance running the narrow bootstrap and
`session-anchor`, records trusted startup evidence under
`/run/seatloom/managed-sessions/`, registers a managed logind device session
on the target SystemSeat, proves `TakeControl(false)` and `TakeDevice` through
an independent per-Seat logind connection, and runs the built-in trusted
Greeter. It authenticates through the human-login PAM service, starts the
deployment session supervisor and returns to the Greeter on logout. The
desktop opens only after the session compositor becomes the active producer and
its first frame is actually presented; authentication and process launch are
not readiness. The entry runs cooperative pause/resume and per-Seat trusted
input production through each Seat's logind authority event and input
workers, and opens the trusted Greeter only after live input shares and a
real secure presentation are proven; the managed ready file reports the
resulting live input and Greeter state. VT handoff remains disabled. Real
PAM/logind and physical-input D/U evidence is still required before
deployment readiness is claimed.

The C-R6-P protected deployment values (anchor entry and path, per-seat unit
naming, service account and UID, greeter and user PAM service literals,
fixed human-login session entry, protected channel, supported systemd/logind
versions and timeouts) are release-owned. `seatloomd` has no
default for them: a missing, invalid or unprotected value fails closed as
`unconfigured` and no Seat is exposed; the VT-handoff keys `vt_allocation`,
`vt_timeout_ms` and `pause_timeout_ms` are rejected as `unconfigured`. A
release-declared per-seat `vt` (1..63) associates that Seat's greeter device
Session with the real VT; a Seat without `vt` sets no `XDG_VTNR`/`XDG_TTY` and
invents no VT. Legacy configs without `vt` are migrated on install to the
real active console VT when readable; an absent sysfs entry keeps no VT, and
unreadable, malformed or out-of-range sysfs content fails the migration
closed. The session supervisor comes from
`--session-command` and must match `user_session_entry` in the protected
config; seatloom has no built-in session path and no default. Starting the
display manager without either flag fails with a startup diagnostic (exit 2)
and never substitutes a path. A LUWE deployment configures its own
`luwe-session` path; seatloom does not require or install LUWE:

```sh
export SEATLOOM_DEPLOYMENT_CONFIG=/etc/seatloom/deployment.json
export SEATLOOM_SESSION_COMMAND=/path/to/deployment/session-agent
sudo seatloomd --rescue-empty-seat \
    --deployment-config "$SEATLOOM_DEPLOYMENT_CONFIG"
sudo -u seatloom seatloomd --display-manager \
    --deployment-config "$SEATLOOM_DEPLOYMENT_CONFIG" \
    --session-command "$SEATLOOM_SESSION_COMMAND" \
    --producer-socket /run/seatloom/runtime/producer.sock \
    --control-socket /run/seatloom/runtime/control.sock \
    --ready-file /run/seatloom/runtime/ready
```

The session supervisor starts the compositor child, writes that child's decimal
PID and a newline to descriptor 3 (`SEATLOOM_CREDENTIAL_FD`), then reads the
one-time producer credential from the same descriptor. The daemon verifies the
PID is a live child in the login session with the login UID and binds the
credential to that process instance; the supervisor passes it to the
compositor for its producer handshake. The credential never appears in argv,
the environment, logs, diagnostics or trace.

`packaging/seatloomd.service`, `packaging/seatloom-session-anchor@.service`,
`packaging/seatloom-anchor-start.service`, `packaging/seatloom-anchor-start.socket`,
`packaging/seatloom-account-authority.service`,
`packaging/tmpfiles.d/seatloom.conf`, `packaging/seatloomd.env.example`,
`packaging/deployment.json.example`, the socket-activated privileged anchor-start
broker and both PAM stacks
(`packaging/pam.d/seatloom` for human login, `packaging/pam.d/seatloom-greeter`
for the anchor's device session) are included in the official artifact. The
installer generates the protected `/etc/seatloom/deployment.json` from the
installed paths and PAM runtime view and installs the units and PAM stacks;
`seatloom-support --verify-deployment-config` checks an existing config.
`seatloomd --rescue-empty-seat` is the root-only first-boot proof entry: it
verifies there is no old unit/job, Session, Seatloom process, open card
descriptor or scanout and writes a boot-bound, nonce-keyed proof under
`/run/seatloom/rescue/` bound to the current systemd/logind bus authority.
The next managed start revalidates the current authority/device facts before
recording its one-time use under `/run/seatloom/rescue-consumed/` without
changing the root proof; the anchor template hides that ledger from its mount
view. Without that proof, a first managed start still fails closed.
`docs/operations.md` has the systemd install, the deployment-config schema, the
managed device-session/anchor flow, expected Greeter outcomes, session contract
and privileged `seatloom-support --status`, `--lock` and `--logout` recovery
commands. All Seats are explicit logical Seats: the managed path takes them
from the deployment config and checks the current logind `ListSeats` at
startup (there is no implicit `seat0`; this narrowed entry does not subscribe
to later `SeatNew`/`SeatRemoved` events); the non-managed path takes the
complete list from `--seat`/`SEATLOOM_SEATS`,
`--seat-name` only filters configured logical Seats, and every seat-scoped
control request carries `seat_id` and `seat_generation`.

## Build and test

Requires a stable Rust toolchain (rustfmt and clippy are part of CI).

```sh
cargo build --workspace
cargo test --workspace
cargo run -p seatloom-protocol --bin seatloom-conformance -- conformance
bash scripts/smoke.sh
```

CI (`.github/workflows/ci.yml`) runs formatting, clippy with
`-D warnings`, the full test suite, the conformance fixtures, the smoke test,
`packaging/tests.sh`, and a line-coverage gate of at least 80%. The packaging
gate covers reproducibility, install, upgrade and downgrade refusal plus the
same-UID endpoint/view probe inside a user and mount namespace; an environment
that cannot provide the namespaces reports `BLOCKED` and fails rather than
skipping the probe.

Packaging, installation and version verification live in `packaging/`:

```sh
bash packaging/build.sh          # reproducible artifact in dist/
SEATLOOM_SESSION_COMMAND=/path/to/luwe-session \
    bash packaging/install.sh dist/seatloom-*.tar.gz --prefix /usr/local \
    --deployment-seat seat0=seat0=/dev/dri/card0@2
seatloom-support                 # support matrix + package identity
seatloom-support --verify-deployment-config /etc/seatloom/deployment.json
sudo seatloomd --rescue-empty-seat \
    --deployment-config /etc/seatloom/deployment.json
```

`packaging/tests.sh` proves that two clean builds of the same commit and
version are byte-identical, then installs, upgrades and refuses a downgrade.
See `docs/operations.md` for the full flow.

## Running the demo

Start the daemon with a headless `primary` output, then run the minimal
producer. The supervisor grants a login, starts the producer child, and
delivers a one-time credential on the child's protected stdin
channel; the child connects, imports a buffer, submits one full frame, and
walks the accepted/presented/reusable events before retiring and disconnecting.

```sh
cargo build --workspace
tmp=$(mktemp -d)
target/debug/seatloomd \
    --backend headless \
    --producer-socket "$tmp/producer.sock" \
    --control-socket "$tmp/control.sock" \
    --output primary=1920x1080 \
    --ready-file "$tmp/ready" &
until [[ -f "$tmp/ready" ]]; do sleep 0.05; done
target/debug/seatloom-example-producer \
    --control-socket "$tmp/control.sock" \
    --producer-socket "$tmp/producer.sock" \
    --width 1920 --height 1080
```

The demo pins `--backend headless` so it is deterministic on machines that do
have a DRM device; `auto` would select real KMS and change the experiment.
The producer registers an anonymous temporary file (`tempfile::tempfile()`),
not a memfd and not a DMA-BUF, so it can only be presented through system
composition.

### Running the demo on real KMS

Pick a card and a mode that the target connector reports. The kernel exposes
the connector modes through sysfs; the first line is the preferred mode:

```sh
for modes in /sys/class/drm/card*-*/modes; do
    printf '%s: ' "$modes"
    head -n 1 "$modes"
done
```

A connector with an empty `modes` file is unconnected or has no usable mode.
`drm_kms_probe` does not enumerate modes: it verifies one selected
geometry/mode with a real atomic commit and prints the connector, CRTC,
flip/vblank and plane state:

```sh
cargo run -p seatloom-core --example drm_kms_probe -- /dev/dri/card0 1920x1080 full
```

Use the same `WIDTHxHEIGHT` for the daemon output and the producer; the helper
script passes one geometry to both. The card path, `full|plane` and
`1920x1080` below are examples.

The demo producer's anonymous temporary file is not a DMA-BUF, so direct
scanout cannot import it; the default `direct` mode falls back to
full-system composition for the same snapshot. Explicit `--composition-mode
full` or `plane` also works; submit two frames.

In the `--session none` default the daemon opens the DRM node itself. Startup
and first-frame failures are different paths:

- Node or seat open failure, or a probe failure (client-capability request,
  resource/connector probe, mode-blob creation, or too few usable outputs):
  startup fails, the daemon exits, and `seatloomd: DRM backend unavailable: ...`
  is in the log.
- Probe succeeds but the card has no free DRM master because another
  compositor holds it: startup can still succeed. `ready` and the
  `backend=drm` log line are written, and only the first frame's atomic commit
  fails. Linux DRM requires `DRM_MASTER` for `ATOMIC` commits, while reads
  such as connector/resource probing can succeed without it.

So `backend=drm` and the ready file prove only that the DRM probe path was
selected and reached this point — not that this daemon owns DRM master, and not
that a frame was presented. To check a card yourself, `fuser -v /dev/dri/card0`
shows whether another compositor still has the node open; the first-frame
symptom is that the producer receives `DISCARDED`/`Rejected` (never
`Presented`) and the frame-discard trace carries `reason_code=unavailable`.

For `--session none`, run as root (or an account that already holds the seat's
DRM master and node access). With `seatd`/logind, run the daemon inside the
user's seat instead by setting `KMS_DEMO_SESSION=libseat`; that user needs
access to the seat and, for `seatd`, membership of the `seat` group, and
libseat grants master through the seat — no root and no manually acquired
master. `--backend drm` never falls back to headless.

`scripts/kms-demo.sh` keeps its own temporary sockets and ready file, runs the
producer only after this daemon is alive, its own ready file exists and the log
says `backend=drm` (`headless` there means the DRM path was not used), and
returns the producer's exit status unchanged instead of masking it with
teardown. On a failed startup gate it prints the daemon log and does not run
the producer. These gates and `backend=drm` validate the probe path only;
master ownership is decided by the first atomic commit, so the producer's
first-frame result is the check for it. `scripts/kms-demo-tests.sh` isolates
the missing-ready,
exited-after-gate, headless-backend and failed-producer cases:

```sh
cargo build --workspace
sudo bash scripts/kms-demo.sh /dev/dri/card0 full 1920x1080
# or as the logged-in seat user:
KMS_DEMO_SESSION=libseat bash scripts/kms-demo.sh /dev/dri/card0 full 1920x1080
```

`--composition-mode plane` also works (it falls back to system composition),
and the default `direct` mode presents the demo producer through the
full-system composition fallback. The script stops the daemon during teardown,
so a two-frame run makes no claim about the final scanout state. `--frames 1`
exits at the event timeout with `UnconfirmedReuse` because no completed
`BufferReusable` receipt arrived; the read ticket may settle on a later flip
while the session continues. Stopping scanout is a separate reader-control
action and does not itself deliver a reusable receipt. Producers that submit
a real DMA-BUF use direct scanout when the output and frame conditions allow.

## Client compositor example

`crates/seatloom-example-compositor` is a reference client compositor built on
`seatloom-sdk`. It is not the product compositor (`luwe-compositor`, a separate
repository): it exists to exercise the announced producer surface end to end.

```sh
target/debug/seatloom-example-compositor \
    --control-socket /run/seatloom/runtime/control.sock \
    --producer-socket /run/seatloom/runtime/producer.sock \
    --login 1 --domain 1 --seat 1 --frames 2
```

The supervisor grants the login, starts itself again in compositor mode and
delivers the one-time credential over the child's protected stdin (standing in
for the session manager). Compositor mode connects, enumerates every authorized
output, snapshots each output's capabilities, imports one full-frame Buffer per
output, submits it, prints the settlement sequence and retires the Buffer. It
also prints the tier decisions it made, so a refused or degraded path is
visible in the run itself.

Only the complete-Buffer path is announced. Scene, Render Graph and restricted
Shader tiers have no wire message, X11 DRI3/GLX, per-window guest export and
cross-GPU zero copy have no evidence on this surface, and an output that
advertises no measured refresh interval cannot carry a refresh claim. The
example refuses those with a stable reason, or falls back to the announced
Buffer path when the caller only preferred them, and never announces them
itself:

```text
compositor: tier=scene decision=fallback_to_buffer reason=not_announced
compositor: tier=x11_dri3 decision=refused reason=not_representable
compositor: refresh refused output=primary hz=60 reason=unmeasured_refresh
```

The `decision=` lines are the announced-surface probe: they report what the
example *would* do, before any frame exists. `--tier scene --fallback` turns
that decision into an attempt and prints the action it actually took, with the
request it created:

```text
compositor: tier=scene fallback=buffer reason=not_announced output=secondary request=6
```

Without `--fallback` a non-Buffer tier is required, so it is refused before any
import (`required=true decision=refused`).

Every `PRESENTED` line says what the example actually observed. A `PRESENTED`
event is a protocol receipt; the producer protocol does not carry backend
internals, so this client holds no KMS flip, vblank or plane evidence. The
backend label is an operator declaration (`--backend stand-in|drm`), and runs
against the headless/virtual backend are labelled as a stand-in:

```text
compositor: presented request=7 evidence=protocol receipt only; backend label=stand-in
(virtual/headless stand-in, not a physical output); no KMS/flip evidence is observed by this client
```

The integration tests drive a real daemon and assert the settlement order and
generation rules: `ACCEPTED` then `PRESENTED`/`DISCARDED` then one
`BUFFER_REUSABLE` per reader ticket, a request only reusable after its
completing receipt, `event_id` strictly increasing and delivered once,
multi-output snapshots, revocation that never reports reusable storage,
reconnect into a new epoch that rejects old identifiers, and a control-plane
loss that requires re-querying the output generation before presenting again.
Reconnect, revocation and control-plane recovery are driven by the tests rather
than the demo binary, because they need the daemon lifecycle.

## Repository layout

- `crates/seatloom-protocol` — record header, TLV encoding, message vocabulary,
  and the JSON contract fixtures under `conformance/`.
- `crates/seatloom-core` — control-plane engine: admission, one-time
  credentials, output views, buffer import, frame submission, ticket
  settlement and revocation; plus the presentation backend boundary and the
  system-side modules: `presentation` (per-output state machine and path
  selection), `ledger` (read-ticket ledger), `trusted_ui` and `write_gate`
  (trusted layers and end-point write gate), `input` (input authorization
  routing), `lifecycle` (Seat lifecycle recovery), `diagnostic` (versioned
  redacted trace), `system` (Seat coordinator), `render` (CPU system
  composition), `drm` (libdrm/KMS atomic backend and evidence), `session`
  (libseat VT/logind handoff) and `input_device` (libinput source).
- `crates/seatloom-domain-host` — managed LUWE domain host boundary: host
  generation and supervision state, per-login Wayland/X11 endpoint
  publication and real protocol listener wire handling, X07 bridge admission
  and task gate, and the C-R8/Q protected endpoint/launch association plane.
- `crates/seatloom-sdk` — producer client: request IDs, event delivery in
  queue or callback mode, FD handling and the 64 outstanding request limit.
- `crates/seatloomd` — the daemon: `SOCK_SEQPACKET` producer endpoint,
  protected `SOCK_STREAM` control channels (supervisor, host and session),
  process-identity proof checks, the
  `seatloomd`, `seatloom-domain-host`, `seatloom-support` and
  `seatloom-account-authority` binaries, the persistent per-seat account
  history and Greeter projection, the support entry (`support_info`,
  `package`), and the managed-domain control surface (`domain`).
- `crates/seatloom-example-producer` — minimal third-party Buffer-only
  producer (supervisor + child).
- `crates/seatloom-example-compositor` — reference client compositor on the
  SDK: announced-surface admission, settlement audit, multi-output frames,
  reconnect and revocation handling.
- `crates/seatloom-core/src/capability.rs` and `src/support.rs` — the
  capability gate table and the support report it feeds.
- `packaging/` — reproducible artifact, installer/upgrader and the packaging
  gate script.
- `docs/` — support matrix and evidence records, SDK integration guide,
  operations guide.

## Contributing

There is no published contribution guide or security policy beyond the design
repository; open an issue here for now. The workspace metadata declares
`MIT OR Apache-2.0`; no license text is checked in yet.
