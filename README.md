# iDows

iDows is a fork of [iDroid](https://github.com/tiann/iDroid) that aims to run the user space of
an unmodified iOS firmware on **Windows** PCs with an x86-64 processor, inside WSL2. iDroid runs
it on arm64 Android phones, where the processor executes iOS code directly; here a just-in-time
translator turns that code into x86-64 code, and `ikernel`, a program standing in for Apple's
XNU kernel, answers its system calls.

> **Work in progress.** iOS boots to the Home Screen and opens an app, slowly, on x86-64 Linux; WSL2
> and Windows have not been tried. This repository contains no Apple software.

| Stage | What | State |
| --- | --- | --- |
| 0 | Measure whether translating the code is feasible ([spikes/jit](spikes/jit/README.md)) | done |
| 1 | `ikernel` as an x86-64 Linux program with the translator inside | done |
| 2 | The first iOS programs run | done |
| 3 | iOS boots to the Home Screen, drawn by the processor | works on a Linux machine; WSL2 to be tried |
| 4 | Translated code kept on disk, speed | next |
| 5 | A Windows program: screen, touch, pen, keyboard, sound | |
| 6 | Drawing by the graphics processor | |

The Android app, its website and its release tooling are not part of this fork; they are in
iDroid, and in this repository's history.

## Documentation

- [docs/building.md](docs/building.md), [docs/development.md](docs/development.md): building it in
  WSL2, running and testing it
- [docs/architecture.md](docs/architecture.md): how `ikernel` and the firmware preparation work
  (written for iDroid: what it says of the app is not here)
- [docs/layers.md](docs/layers.md), [docs/contracts/](docs/contracts/): the interfaces between
  the parts
- [gpu/README.md](gpu/README.md): hardware rendering on iDroid, kept for stage 6
- [CONTRIBUTING.md](CONTRIBUTING.md): license rules, sign-off and clean-room policy

## Legal

iDows and iDroid are independent projects, not affiliated with or endorsed by Apple, Google
or Microsoft.
iOS, iPhone, iPad, iPadOS, Mac, macOS, Apple Watch, watchOS, Apple TV and tvOS are trademarks
of Apple Inc.; Android is a trademark of Google LLC; Windows is a
trademark of Microsoft Corporation.

This repository contains no firmware and no code of Apple's. `kernel/gen/` holds names of
system calls and MIG routines taken from the tables in Apple's open-source XNU;
`gpu/bundle/compat/` declares a few calls and records as those sources give them, and names
one class of the firmware's IOGPU framework, for the link.

## License

Copyright (C) 2026 the iDroid authors (each commit's author, in the git history).

iDroid is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3
of the License, or (at your option) any later version ([LICENSE](LICENSE)). It is
distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the
implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. Each source file
names its license on its first line (`SPDX-License-Identifier`).

As section 7(e) of the GPL allows, the license grants no rights under trademark law to the
name "iDroid" or to the project's picture: a changed version takes a name and an icon of its
own ([TRADEMARKS.md](TRADEMARKS.md)).

Other people's work in the repository stays under its own license:

- `gpu/patches/` holds changes to `reims-vgpu` and `metal2vulkan`, which are their authors'
  under the GNU GPL (version 2 or later) or LGPL (version 3 or later); the patches, and
  `gpu/bundle/compat/` that the bundle's build uses, carry those licenses
  (`GPL-2.0-or-later OR LGPL-3.0-or-later`). They apply to the
  sources at the commits `gpu/sources.lock` pins.
- `tools/fwprep/aea/` is blacktop's, under the MIT license
  ([its LICENSE](tools/fwprep/aea/LICENSE)).

Contributions are under the license of the files they change, signed off under the
Developer Certificate of Origin: [CONTRIBUTING.md](CONTRIBUTING.md).
