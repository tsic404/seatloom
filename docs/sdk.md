# Seatloom SDK integration guide

`seatloom-sdk` is the producer-side client for the Seatloom wire protocol. It
owns only local connection state, request IDs, the event queue and file
descriptor copies; it never mints authorization, `PRESENTED` or
`BUFFER_REUSABLE`. The wire encoding is defined by
`crates/seatloom-protocol`; this guide describes the supported Buffer path and
the closed tiers around it.

## Integration flow

1. **Obtain the one-time credential.** The system service manager delivers a
   signed, single-use registration credential through its protected launch
   channel. It must not travel in environment variables, the command line or a
   path readable by another process of the same UID. The credential is bound to
   the login instance, process instance, Domain and Seat; it expires within 30
   seconds.
2. **Connect.** `Client::connect(ConnectOptions)` opens the `AF_UNIX`
   `SOCK_SEQPACKET` endpoint and consumes the credential in the first
   `ACTIVATE_PRODUCER`; the SDK erases its local copy. `Hello` negotiates
   `buffer.v1` (required) and optionally `input.v1`.
3. **Query.** `outputs()` returns the authorized output view with generations.
   `capabilities(output_id, output_generation)` returns formats, modifiers, sync
   types, presentation modes, budget, effects, the output-scoped capability
   generation and the capabilities this connection currently holds on that
   output. A stale output generation is `unavailable`; re-query after
   `OUTPUTS_CHANGED` or `CAPABILITIES_CHANGED`. `negotiated_capabilities()`
   returns the same effective set from the connection state, and is refreshed
   by every `CAPABILITIES` reply and `CAPABILITIES_CHANGED` event, so it is never
   a stale `WELCOME` snapshot.

   The connection-scoped set carries its own `negotiated_generation`, shared
   with `WELCOME`. The SDK applies a set only when that generation is not older
   than the cached one, so a `CAPABILITIES` reply snapshotted before a change
   cannot roll the set back when it arrives after the event. A reply that omits
   the set (a 1.0 peer sends neither field) means "no information": the SDK
   keeps the set it negotiated in `WELCOME` instead of treating the omission as
   an empty set. A capability event that arrives before `PRODUCER_ACTIVE` is
   buffered and delivered once the reader starts instead of failing the
   handshake, and `connect()` returns only after the cached set has been
   settled.
4. **Import.** `register_buffer(descriptor, fds)` registers a buffer for the
   connection. The system keeps its own fd copy; the caller may close local
   copies after the call returns.
5. **Submit.** `submit(SubmitBuffer)` submits one complete frame for one output.
   The call returning means `ACCEPTED` (protocol acceptance), never that the
   frame reached a display.
6. **Consume events.** `next_event(timeout)` (queue mode) or the callback mode
   delivers `ACCEPTED`, `PRESENTED | DISCARDED` and one `BUFFER_REUSABLE` per
   settled ticket. An async request is complete only when an event carries
   `request_complete = true`.
7. **Release and disconnect.** `release_buffer` retires the buffer and settles
   existing reader tickets. `disconnect()` sends `CLOSE` and returns only after
   `CLOSE_ACK`; `SL_BUSY` means requests or buffers are still outstanding.

`reconnect()` opens a new connection with a fresh credential, advances the
connection generation and requires fresh output and capability queries. Old
objects never become valid again.

## Capability tiers

| Tier | Requested as | Result |
|---|---|---|
| Buffer | `required: ["buffer.v1"]` | announced |
| Input events | `optional: ["input.v1"]` | announced only while the deployment has effective input routing; otherwise it is not enabled and Buffer continues |
| Scene, Graph, Shader | `required` | `UNSUPPORTED` and connection close |
| Scene, Graph, Shader | `optional` | not enabled; `buffer.v1` continues (fallback) |
| `dri3`, `glx`, `cross-gpu`, `guest-window-export` | any | `UNSUPPORTED` if required; ignored if optional |
| `refresh.60/120/144/240`, `multi-seat` | any | `UNSUPPORTED` if required; ignored if optional |

`CAPABILITIES` and `CAPABILITIES_CHANGED` carry the effective set and its
`negotiated_generation` as *optional* TLVs, so both wire versions keep talking:
a 1.0 decoder ignores them, and the current decoder treats a 1.0 payload as an
empty set with generation 0 (last-writer-wins). A configured output refresh
window is timing information; a producer may only claim a frame time for a
`refresh.<rate>` tier it actually negotiated, and those tiers stay closed until
physical evidence exists.
| Input events | `required: ["input.v1"]` while input routing is not effective | `UNSUPPORTED` and connection close; Buffer-only producers are unaffected |

An active producer that negotiated `input.v1` receives `CAPABILITIES_CHANGED`
for each authorized output when the effective input capability changes (last
device removed or routing restored). The event carries no request id and the
new effective `capabilities` list; `capability_generation` is the output-scoped
generation, which does **not** move with input routing because `input.v1` is a
connection-scoped tier and the output capability generation guards formats,
sync types, modes, budget and effects. A Buffer-only producer on the same output
is never notified and keeps submitting with its unchanged snapshot. Re-query
the output snapshot before relying on the previous capability state, and use the
event's `capabilities` to decide whether a negotiated tier is still in force.

A required capability that was announced at `WELCOME` but is no longer effective
by `ACTIVATE` (for example `input.v1` withdrawn between handshake and
activation) is refused with `unsupported`, counted as a refusal and closes the
connection, instead of silently activating with a downgraded set.

An unknown **required** capability is refused with `reason=unsupported` and the
connection closes; an unknown **optional** capability is ignored. This is the
designed fallback: a Buffer-only producer always works, and a producer that
wants a closed tier is told so instead of receiving a silent downgrade.

The same table is the product support matrix (`docs/support-matrix.md`); use
`seatloom-support` or the control-plane `SupportInfo` request to read it from a
deployment.

## Error mapping

`SdkError` maps wire reasons one-to-one; `Disconnected`, `Timeout` and `Io` are
local states.

| Wire reason | `SdkError` | Typical cause |
|---|---|---|
| `invalid` | `Invalid` | malformed message, bad descriptor, wrong state |
| `unsupported` | `Unsupported` | closed capability, unsupported format/mode |
| `unavailable` | `Unavailable` | stale generation, revoked producer, unauthorized output |
| `not_ready` | `NotReady` | acquire fence not signaled |
| `resync_required` | `ResyncRequired` | lost snapshot baseline; resend a full snapshot |
| `backpressure` | `Backpressure` | bounded request or frame queue is full |
| `budget_exceeded` | `BudgetExceeded` | per-tier work budget exhausted |
| `fence_timeout` | `FenceTimeout` | acquire fence expired |
| `device_lost` | `DeviceLost` | device generation was reset |
| `conflict` | `Conflict` | duplicate request ID or object in use |
| `busy` | `Busy` | disconnect with outstanding work |
| `compile_failed` | `CompileFailed` | closed shader tier only; never announced today |

`PRESENTED` requires physical flip evidence; `BUFFER_REUSABLE` requires every
reader ticket to have settled. A protocol acknowledgement, a Wayland
frame callback or an X11 Present complete is not physical evidence.

## Diagnostics and redaction

Diagnostic events are versioned, closed-schema JSON (`event_schema_version`,
`trace_id`, `frame_id`, `output_id`, `ticket_id`, `reason_code`,
`evidence_kind`, ...). They are readable through the control-plane `TraceDump`
request, and the daemon keeps a bounded ring with a dropped-event counter.

The schema forbids pixels, shader source, fd paths, credentials, window titles,
application arguments and identifiers outside the current Domain. Missing
object identifiers are explicit `null`, never zero. Trace IDs crossing processes
are random opaque values.

If a producer needs more detail than the stable error, it should read the
connection's own event stream; device paths and other Domains' objects are never
available to it.

## Minimal producer

`crates/seatloom-example-producer` is a complete Buffer-only producer: connect,
import one full frame, submit, walk accepted/presented/reusable, release and
disconnect. `scripts/smoke.sh` runs it against a headless daemon and is part of
CI; `scripts/kms-demo.sh` runs the same flow against a real KMS device.
