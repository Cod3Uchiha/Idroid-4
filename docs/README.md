# iDows Documentation

## Documents

- [Architecture & layout](architecture.md) — how `ikernel`, the translator, firmware
  preparation (`fwprep`), and the panel/audio links work, plus the full repository layout.
- [Layered architecture](layers.md) — the layers that let iDroid run on hosts other than
  Android (substrate, `ikernel` core, device model, host links, host backend), what is
  replaceable in each, and the contracts between them:
  [substrate](contracts/substrate.md) (what `ikernel` requires of Linux),
  [platform interface](contracts/platform.md) (the split inside `ikernel`),
  [host links](contracts/links.md) and the [GPU pipeline](contracts/gpu.md).
- [Building](building.md) — what to install in WSL2 or on Linux, and how each part is built.
- [Development & debugging](development.md) — running programs and tests, `ikernel` CLI
  options, `tools/panel.py`, `fwprep data`/`cache` workflows, and common debugging pitfalls.
- [GPU engineering notes](gpu/README.md) — deep-dive investigations and Vulkan driver
  workarounds (for GPU architecture, build, tests, and benchmarks, see
  [gpu/README.md](../gpu/README.md)).

## Top-level project files

- [README.md](../README.md) — user-facing overview, demo, requirements, and quick start.
- [AGENTS.md](../AGENTS.md) — concise entry point and progressive-disclosure guide for
  coding agents.
- [CONTRIBUTING.md](../CONTRIBUTING.md) — license headers, DCO sign-off, and clean-room
  rules.
- [TRADEMARKS.md](../TRADEMARKS.md) — rules for using the iDroid name and logo.
