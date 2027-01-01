# Seatloom support matrix

This file records what a Seatloom build may announce, what it keeps closed, and
the evidence each closed item needs before it can be announced. The gate itself
lives in `crates/seatloom-core/src/capability.rs`; the product entry that prints
this table is `seatloom-support` (static matrix) and the control-plane
`SupportInfo` request (runtime view).

Status vocabulary:

- **announced** — frozen in the merged design and proven by the evidence listed
  for this build. A producer may rely on it.
- **closed** — not announced. The tier is refused with
  `reason=unsupported`, and a producer or operator that asks for it receives the
  unlift condition below.
- **待证 (pending evidence)** — the clause may be frozen, but the physical or
  per-device evidence is missing. A pending tier is closed until that evidence
  exists; design text, simulated frames or a 60 Hz result never lift a higher
  tier.

## Announced capability tiers

| Tier | Status | Clause | Evidence |
|---|---|---|---|
| `buffer.v1` | announced | C-90, C-91, C-100 | Stage 0 protocol contract fixtures, daemon/SDK tests, example producer end to end |
| `input.v1` | announced while effective | C-85–C-89 | Authorized input routing tests (producer delivery and trusted challenge); withdrawn from the announced set when no input device opened |
| `render.v1` | announced while effective | C-R10-B, C-PD3-PD6 | Managed render control plane with the TSI-5673 software Worker proof and a validated device profile row; headless deployments without a managed render path announce `buffer.v1` alone. Hardware GL/GLES/Vulkan stay closed |

`buffer.v1` is the baseline public presentation capability. A third-party producer
needs nothing else to connect, import a buffer, submit a frame and settle
`PRESENTED` / `BUFFER_REUSABLE`. `input.v1` is announced only while input
routing is effective: a deployment that opened no input device announces
`buffer.v1` alone, an optional `input.v1` request falls back to Buffer, and a
required one is refused with `UNSUPPORTED`. Explicit enable requests follow the
same state (`not_effective` while routing is off), and connected producers
receive `CAPABILITIES_CHANGED` when the capability is withdrawn or restored;
that event carries the new effective set and leaves the output-scoped
capability generation unchanged, so Buffer-only producers on the same output
are unaffected. A required `input.v1` that becomes ineffective between
`WELCOME` and `ACTIVATE` is refused instead of silently activated.

## Closed capability tiers

| Tier | Spec status | Evidence | Clause | Unlift condition |
|---|---|---|---|---|
| `effect.v1` | frozen | 待证 | C-R10-E, M-R3-EFX, C-R10-P1–P6 | Pass same-version D/U effect evidence (built-in effect execution and package registration on a managed deployment) with Settings read-back |
| `scene.v1` | candidate | 待证 | C-101–C-106 | Freeze C-101–C-106 and pass the per-tier AC/TC-231/232 contract and hardware evidence for the announced tier |
| `graph.v1` | candidate | 待证 | C-101–C-106 | Freeze the graph rules and pass AC/TC-233/234 (authorization, budget, fallback) on the announced device combination |
| `shader.v1` | candidate | 待证 | C-104 | Freeze C-104 and pass AC/TC-234 isolated compile, revocation and budget evidence on the announced backend |
| `dri3` | candidate | 待证 | end-to-end baseline DRI3/GLX rows | Define DRM fd permission, modifiers, sync and revocation for DRI3 and pass AC/TC-236 on the announced device combination |
| `glx` | candidate | 待证 | end-to-end baseline DRI3/GLX rows | Define the GLX integration profile with `libxserver` and pass AC/TC-236 on the announced device combination |
| `cross-gpu` | unverified | 待证 | C-105, C-106 | Pass cross-device import/copy evidence with per-reader sync on the announced device pair, or keep rejecting the tier |
| `guest-window-export` | unverified | 待证 | end-to-end baseline VM/remote rows | Guest supplies explicit per-window surfaces, metadata and completion feedback, with input, clipboard and file transfer authorized separately |
| `refresh.60` | unverified | 待证 | C-65–C-70, C-99 | Collect physical flip/vblank and reader-ticket evidence for one real GPU/display/KMS combination at 60 Hz |
| `refresh.120` | unverified | 待证 | C-65–C-70, C-99 | Collect the same evidence at the native refresh rate of a real 120 Hz display chain; interpolated or simulated frames do not count |
| `refresh.144` | unverified | 待证 | C-65–C-70, C-99 | Collect the same evidence at the native refresh rate of a real 144 Hz display chain; interpolated or simulated frames do not count |
| `refresh.240` | unverified | 待证 | C-65–C-70, C-99 | Collect the same evidence at the native refresh rate of a real 240 Hz display chain, with readable flip/vblank timestamps |
| `multi-seat` | unverified | 待证 | end-to-end baseline lifecycle table | Run two independent Seats with separate devices and outputs and record reset/hotplug isolation evidence |

Report computation lives in `crates/seatloom-core/src/measure.rs`: percentiles
use a fixed nearest-rank rule, missing presentation or flip evidence is
classified `pending`, and `can_announce(rate)` additionally requires a proven
refresh tier. Since none is proven, no rate can be announced from any report.

An output configuration may declare a refresh window (the timing information
C-90 passes to producers). That window is not a tier promise: it does not make
any `refresh.*` tier announced, the support report keeps
`refresh_announced = false`, and a producer may only claim a frame time for a
`refresh.<rate>` tier it negotiated. Since every such tier is closed, the
reference producer refuses a `--refresh-hz` request with
`reason=unmeasured_refresh` even when the window contains the rate, and falls
back to the proven Buffer path. A configured window whose minimum exceeds its
maximum is invalid.

`Status=closed` applies to every row above regardless of clause maturity: a
candidate clause is not a promise, and a frozen clause without its own evidence
is not announced either.

## Evidence records

Each announced or closed item must be traceable to these facts. A row with a
missing value is 待证 and cannot be used for performance or isolation claims.

| Field | This development environment (2026-12-16) | Status |
|---|---|---|
| Device | Intel i915, PCI `8086:9BC5`, DRM node `/dev/dri/card0` | observed, not a qualified support tier |
| Kernel | `7.3.6-zen1-2-zen` (Arch Linux, x86_64) | observed |
| Driver | `i915` (in-tree) | observed |
| Mode | HDMI-A-2 reports `4096x2160`, `3840x2160` among its modes; refresh timings were not read back | 待证 |
| Refresh | no vblank/flip timestamps were collected; every `refresh.*` tier stays closed | 待证 |
| Seat topology | logical multi-Seat runtime is implemented and covered by deterministic tests; Seats are Seatloom-owned deployment configuration, not logind seat identities; this host probe configured one logical Seat and cannot open `card0` (`root:video`, 0660) without deployment device permissions | 待证 |
| Sync path | explicit sync-file acquire fence on the Buffer path (tested); no physical fence timing recorded | partially 待证 |
| Output paths | `direct`, `plane`, `full` selected by configuration and probe; host probe could not run without DRM master | 待证 for physical commit |
| Tool versions | `cargo 1.100.1`, `rustc 1.100.1` | observed |
| Input | `/dev/input/event*` readable through the `input` group; no seat session, so readiness is not claimed | 待证 |

Why the physical rows are 待证: taking DRM master on a live workstation display
would disturb the person using it, and the build user holds neither master nor
`video` group access. Physical flip, vblank and refresh evidence must therefore
come from a dedicated QA run on the announced device. Simulated, headless or
`KMS TEST_ONLY` results are explicitly not accepted as that evidence.

## Querying the matrix

```sh
# Static matrix for this build (no device opened)
seatloom-support

# Static view for a configured deployment, as JSON
seatloomd --support-info --backend drm --composition-mode full --output primary=4096x2160

# Runtime view of a running daemon (authoritative for announced + effective)
seatloom-support --json

# Attempt to enable a closed tier: refused with the unlift condition
seatloom-support --tier refresh.120
```

Environment variable `SEATLOOM_RELEASE_VERSION` / `SEATLOOM_GIT_COMMIT` at
build time set the package identity reported by these commands; the packaging
script sets both.
