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

**Design only.** This repository contains no code, no build, no package, and no
release, so there is nothing to install or run yet. The authoritative design is
in the project design repository (`tsic/lume-design`, private; ask a maintainer
for access), under `seatloom/`:

- `README.md` — design entry and reading paths.
- `01-scope.md` — goals, non-goals, scope, forbidden behavior, and the staged
  order in which capabilities may open.
- `design/module-map.md`, `design/contracts.md`, and the `design/core.md`,
  `design/session.md`, `design/desktop.md`, `design/services.md` pages — module
  responsibilities and external contracts.
- `usage/greeter.md` and `usage/workstation.md` — login, workstation, device
  allocation, trusted confirmation, sharing, and troubleshooting scenarios.
- `verification/criteria.md`, `verification/module-verification.md`,
  `verification/contract-verification.md`, and `verification/uat.md` — the
  criteria and evidence needed to decide whether a build works.

## Contributing

There is no contribution guide, test suite, release process, or security
policy published yet; open an issue here for now. No license has been declared.
