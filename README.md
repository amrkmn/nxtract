# NXtract

A pure-Rust desktop app and CLI for unpacking Nintendo Switch `.nsp`, `.nsz`, `.xci`, `.xcz`, and `.nup` files into RomFS and ExeFS — with zero external tool dependencies. Built in Rust with [GPUI Kit](https://gpui-kit.com) for Linux (`x86_64`, `aarch64`), macOS (`aarch64`), and Windows (`x86_64`, `aarch64`).

> This is an independent Rust rewrite inspired by [adombs/nsp-unpacker](https://github.com/adombs/nsp-unpacker). It is not affiliated with the original author.

## Setup

Download a build from [Releases](https://github.com/amrkmn/nxtract/releases):

- **Linux (`x86_64` & `aarch64`):** `.AppImage` or `.tar.gz`
- **macOS (`aarch64` / Apple Silicon):** `.tar.gz`
- **Windows (`x86_64` & `aarch64`):** `.zip`

No external `nstool` binary is required. For Switch packages (`.nsp`, `.nsz`, `.xci`, `.xcz`), supply your own `prod.keys` (auto-detected from `~/.switch/prod.keys`, emulator folders, or next to the binary). `.nup` archives require no keys at all.

## Usage

1. Check the **Keys** bar. The app detects `prod.keys` automatically, or you can set it in **Change tools**.
2. Add your `.nsp`, `.nsz`, `.xci`, `.xcz`, or `.nup` files with **Add files**, **Paste paths**, or drag-and-drop. You can mix `.nsp`, `.nsz`, `.xci`, and `.xcz` base games, updates, and DLC together. The newest update is merged automatically via BKTR, and DLC stays separate.
3. Hover any file row to see its full path.
4. Pick a new or empty **Output folder** and click **Extract**.
5. When done, click **Open folder** to view the files or **Copy log** to copy the log.

### Resuming interrupted runs

If a run is cancelled, fails, or you close the app, a `.nxtract-state.json` checkpoint (and any temporary `.ncz` working files) stays in the output folder. When you reopen the app, click **Resume** to skip finished steps or **Start new** to clear the session. Both temporary files are removed once extraction finishes.

### Config location

Settings (`prod.keys`, Light/Dark theme, and any unfinished session) are saved in `config.json`:
- **Linux:** `~/.config/nxtract/config.json`
- **macOS:** `~/Library/Application Support/nxtract/config.json`
- **Windows:** `%APPDATA%\nxtract\config.json`
- **Portable:** put a `config.json` next to the binary.

### Output layout

For one base game:

```text
output/
  exefs/                  # updated executable files (including main)
  romfs/                  # updated game files
  DLC/<title-id>/romfs/   # separate RomFS for each DLC
  extraction.json         # title IDs, versions, and output paths
```

Multiple base games go into `<title-id>/` folders. Extra program NCAs go under `programs/<index>/`, and multi-NCA DLCs go under `content-<index>/romfs/`. Entitlement-only DLCs are logged without stopping the run.

Notes:
- `.nsp` and `.xci` packages stream directly from their containers with multi-threaded RomFS extraction (zero intermediate NCA copies on disk).
- `.nsz` and `.xcz` payloads are decompressed in pure Rust (solid and block-compressed) with bounded parallel decompression.
- `.nup` extraction is pure Rust and requires no keys.
- Updates require their matching base game. DLCs can be unpacked alone.

## Building from source

Install Rust via `rustup`. On Linux, install the Vulkan, Wayland/X11, `xkbcommon`, and Fontconfig dev packages.

```bash
cargo test --workspace --lib
cargo build --release
```

The binary is built at `target/release/nxtract` (`target/release/nxtract.exe` on Windows).

### CLI (`nxtract-cli`)

A lightweight pure-Rust CLI crate (`nxtract-cli`, no GPUI dependency) supports headless extraction, container/asset inspection, and directory verification:

```bash
cargo run -p nxtract-cli -- detect
cargo run -p nxtract-cli -- inspect --keys /path/to/prod.keys game.xci
cargo run -p nxtract-cli -- extract base.nsp update.nsz -o ./out --keys /path/to/prod.keys
cargo run -p nxtract-cli -- extract --partition logo -o ./logo game.xci
cargo run -p nxtract-cli -- verify ./dir-a ./dir-b --ignore-meta
```

## Credits & License

Licensed under the [MIT License](LICENSE).

- Follows the original [adombs/nsp-unpacker](https://github.com/adombs/nsp-unpacker) by adombs.
- Format research informed by Switchbrew documentation and [NSTool](https://github.com/jakcron/nstool) by Jack (jakcron), MIT License ([licenses/NSTool-MIT.txt](licenses/NSTool-MIT.txt)).
- Bundles [Geist](https://vercel.com/font) and Geist Mono fonts, SIL Open Font License 1.1 ([licenses/Geist-OFL.txt](licenses/Geist-OFL.txt)).

This repo only contains the app source. No keys, tickets, or game files are included.
