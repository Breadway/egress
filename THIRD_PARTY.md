# Third-party components

## Fonts

`Varela Round` is used in two places:

* `bypass-server/assets/varela-round.ttf`
* `gui/frontend/static/fonts/VarelaRound-Regular.ttf`

Copyright 2023 The Varela Round Project Authors
(https://github.com/alefalefalef/Varela-Round-Hebrew/), with Reserved Font
Names 'Varela' and 'Varela Round'. Licensed under the SIL Open Font License,
Version 1.1. The licence text is shipped beside each font as
`VarelaRound-OFL.txt`.

## Embedded release binaries (not committed to this repository)

Delivery builds embed these pinned upstream binaries into the egress binary:

| Binary | Version | Licence | Licence text |
|---|---|---|---|
| `wstunnel` | 11.1.0, from https://github.com/erebe/wstunnel | BSD-3-Clause, Copyright (c) 2016-2024, Erèbe - Romain Gerard | `licenses/wstunnel-BSD-3-Clause.txt` |
| WireGuard for Windows MSI | 1.1.1, from https://download.wireguard.com/windows-client/ | MIT, Copyright (C) 2018-2026 WireGuard LLC | `licenses/wireguard-windows-MIT.txt` |

The binaries are fetched and checksum-verified by `build.sh` / `build.ps1`, not
stored in git.

## Go modules

* `golang.org/x/crypto` (BSD-3-Clause), used by the daemon and
  `bypass-server`.
* `golang.org/x/sys` (BSD-3-Clause), indirect dependency of the daemon.

The licence text is `licenses/golang-BSD-3-Clause.txt`. `dnscloak`,
`socksrelay` and `updateserver` use only the Go standard library.

## Frontend npm dependencies

`gui/frontend/package.json` depends on `@tauri-apps/api` and
`@tauri-apps/plugin-notification`; its build uses Svelte, SvelteKit, Vite,
TypeScript and related tooling. Their licences are MIT and Apache-2.0 and are
recorded in the release third-party notices generated from the lockfile.

## GUI Rust dependencies

`gui/src/Cargo.toml` depends on Tauri 2, `tauri-plugin-notification`,
`tauri-plugin-single-instance`, `serde` and `serde_json`, plus their
transitive crates pinned in the root `Cargo.lock`, under MIT and Apache-2.0
licences. Release third-party notices are generated from `Cargo.lock`.

## Artwork

`assets/egress.png`, `assets/egress.ico`, the icons under `gui/src/icons/` and
`gui/frontend/static/`, `design/gui-mockup.png` and the compiled resource files
`rsrc_windows_*.syso` are original egress artwork created for this project.
`rsrc_windows_*.syso` were compiled from `assets/egress.ico` with the `rsrc`
tool, which is not distributed.
