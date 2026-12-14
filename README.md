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

## Status

**Stage 0 (Buffer 基础) implemented.** The repository is a Rust Cargo
workspace that carries the producer protocol endpoint, the control-plane
engine, the compositor SDK, a minimal third-party Buffer-only producer, and
the protocol conformance fixtures. The authoritative design is in the project
design repository (`tsic/lume-design`, private; ask a maintainer for access),
under `seatloom/`:

- `seatloom/design/domain-producer.md` (C-90/C-91/C-100), `system-seat.md`
  (C-85–C-89), `contracts.md` (C-92–C-99), `producer-protocol.md`
  (C-107–C-109, draft), `compositor-sdk.md`, and `end-to-end-baseline.md`
  define the stage-0 scope.
- `seatloom/verification/compositor-integration.md` (AC/TC-238, 242, 246) are
  the acceptance criteria exercised by the tests in this repository.
- **Protocol draft status:** the producer wire protocol follows C-107–C-109 as a
  fixed draft anchored at `tsic/lume-design@12f78c2d259b07933aaa653c95045e824461e465`.
  It is not publicly announced; after those clauses are formally merged, the
  implementation must be rechecked against the new version before any public
  compatibility claim.

Stage 0 delivers the control plane and the Buffer path. Presentation uses the
in-process headless backend: it produces `PRESENTED` / `BUFFER_REUSABLE`
events with presentation evidence, but it is not a physical KMS or scanout
observation. Real plane, flip and scanout evidence belongs to the later
presentation stage. The headless output advertises no refresh timing range
(0/0) and no VRR capability because stage 0 has no physical evidence for them.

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
and a line-coverage gate of at least 80%.

## Running the stage-0 demo

Start the daemon with a headless `primary` output, then run the minimal
producer. The supervisor grants a login, starts the producer child, and
delivers a one-time credential on the child's protected stdin
channel; the child connects, imports a buffer, submits one full frame, and
walks the accepted/presented/reusable events before retiring and disconnecting.

```sh
cargo build --workspace
tmp=$(mktemp -d)
target/debug/seatloomd \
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

## Repository layout

- `crates/seatloom-protocol` — record header, TLV encoding, message vocabulary,
  and the JSON contract fixtures under `conformance/`.
- `crates/seatloom-core` — control-plane engine: admission, one-time
  credentials, output views, buffer import, frame submission, ticket
  settlement and revocation; plus the presentation backend boundary.
- `crates/seatloom-sdk` — producer client: request IDs, event delivery in
  queue or callback mode, FD handling and the 64 outstanding request limit.
- `crates/seatloomd` — the daemon: `SOCK_SEQPACKET` producer endpoint,
  protected `SOCK_STREAM` control endpoint, and process-identity proof checks.
- `crates/seatloom-example-producer` — minimal third-party Buffer-only
  producer (supervisor + child).

## Contributing

There is no published contribution guide, release process, or security policy
beyond the design repository; open an issue here for now. No license has been
declared.
