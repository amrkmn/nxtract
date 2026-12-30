# NXtract

A pure-Rust desktop app and CLI for unpacking Nintendo Switch `.nsp`, `.nsz`, `.xci`, `.xcz`, `.nup`, and `.nx` files into RomFS and ExeFS, with no external tool dependencies. Built in Rust with [GPUI Kit](https://gpui-kit.com) for Linux (`x86_64`, `aarch64`), macOS (`aarch64`), and Windows (`x86_64`, `aarch64`).

> This is an independent Rust rewrite inspired by [adombs/nsp-unpacker](https://github.com/adombs/nsp-unpacker). It is not affiliated with the original author.

## Setup

Download a build from [Releases](https://github.com/amrkmn/nxtract/releases):

- **Linux (`x86_64` & `aarch64`):** `.AppImage` or `.tar.gz`
- **macOS (`aarch64` / Apple Silicon):** `.tar.gz`
- **Windows (`x86_64` & `aarch64`):** `.zip`

No external `nstool` binary is required. For Switch packages (`.nsp`, `.nsz`, `.xci`, `.xcz`), supply your own `prod.keys` (auto-detected from `~/.switch/prod.keys`, emulator folders, or next to the binary). `.nup` and `.nx` archives require no keys.

## Usage

NXtract ships two separate executables bundled together in each release:

- **Desktop GUI (`nxtract`):** Launch it from your desktop / file manager, or run `nxtract`.
- **CLI (`nxtract-cli`):** Headless command-line tool for `extract`, `inspect`, `detect`, `status`, `verify`, and `completions`.

### Desktop GUI

1. The app detects `prod.keys` automatically. To set it manually, click **Keys…**.
2. Add `.nsp`, `.nsz`, `.xci`, `.xcz`, `.nup`, or `.nx` files with **Add files**, **Paste paths**, or drag-and-drop. `.nsp`, `.nsz`, `.xci`, and `.xcz` base games, updates, and DLC can be mixed; the newest update is merged via BKTR, and DLC stays separate.
3. Hover any file row to see its full path.
4. Choose a new or empty **Output folder**, then click **Extract**.
5. When done, use **Open folder** or **Copy log**.

### CLI

`nxtract-cli` runs extraction, container/asset inspection, checkpoint status checks, directory verification, and shell completion generation without starting GPUI or requiring a display server:

```bash
nxtract-cli --help
nxtract-cli --version
nxtract-cli detect
nxtract-cli inspect --keys /path/to/prod.keys game.xci
nxtract-cli status ./out base.nsp update.nsz
nxtract-cli extract base.nsp update.nsz -o ./out --keys /path/to/prod.keys
nxtract-cli extract --partition logo -o ./logo game.xci
nxtract-cli verify ./dir-a ./dir-b --ignore-meta
nxtract-cli completions bash
```

#### Adding `nxtract-cli` to PATH

The desktop app bundles `nxtract-cli` and shows an inline **Add `nxtract-cli` to PATH?** prompt on launch when it isn't configured yet (and offers to update or repair outdated/broken installs):

- **Linux AppImage:** Copies `nxtract-cli` out of the AppImage mount to `~/.local/bin/nxtract-cli`, so you don't need to symlink the AppImage or keep it mounted for CLI use.
- **Linux / macOS `.tar.gz`:** Symlinks the bundled `nxtract-cli` into `~/.local/bin/nxtract-cli` (or run it directly from the extracted folder for headless use).
- **Windows:** Choose **Add `nxtract-cli` to PATH** in the installer, or use the prompt in the GUI.

### Resuming interrupted runs

If a run is cancelled, fails, or you close the app, a `.nxtract-state.json` checkpoint (and any temporary `.nca` working files) stays in the output folder. When you reopen the app, click **Resume** to skip finished steps or **Discard session** to clear the session. Both temporary files are removed once extraction finishes.

### Config location

Settings (`prod.keys`, Light/Dark theme, and any unfinished session) are saved in `config.json`:
- **Linux:** `~/.config/nxtract/config.json`
- **macOS:** `~/Library/Application Support/nxtract/config.json`
- **Windows:** `%APPDATA%\nxtract\config.json`
- **Portable:** put a `config.json` next to the binary.

### Output layout

#### Switch packages (`.nsp`, `.nsz`, `.xci`, `.xcz`)

For one base game:

```text
output/
  exefs/                  # updated executable files (including main)
  romfs/                  # updated game files
  DLC/<title-id>/romfs/   # separate RomFS for each DLC
  extraction.json         # title IDs, versions, and output paths
```

Multiple base games go into `<title-id>/` folders. Extra program NCAs go under `programs/<index>/`, and multi-NCA DLCs go under `content-<index>/romfs/`. Entitlement-only DLCs are logged without stopping the run. Using `nxtract-cli extract --partition <NAME>` writes raw partition entries to `output/<NAME>/`.

#### `.nup` and `.nx` archives

A single-package base `.nup` (or single base `.nx` snapshot) extracts directly into `output/`. Multi-package archives use separate folders (with no `extraction.json`):

```text
output/
  base/                          # launch base game
  updates/<version>/             # update files
  dlc/<title-id>/<version>/      # DLC files
  programs/<title-id>/           # additional programs (and their updates/<version>/)
```

When extracting multiple `.nup` or `.nx` files in one run, each archive goes into its own `output/<archive-stem>/` subfolder.

Notes:
- `.nsp` and `.xci` packages stream directly from their containers with multi-threaded RomFS extraction (zero intermediate NCA copies on disk).
- `.nsz` and `.xcz` payloads stream directly from their containers in pure Rust (solid and block-compressed) with bounded parallel decompression (no intermediate `.ncz` copy on disk).
- `.nup` and `.nx` require no keys. For `.nx` (NXFormat `0.2` and `0.3`), extracted tree snapshots (`exefs/`/`romfs/`) are unpacked directly; native decrypted NCA (`DNCA`) snapshots can be inspected with `nxtract-cli inspect`, while RomFS/ExeFS unpacking for `DNCA` snapshots is not yet supported.
- Updates require their matching base game. DLCs can be unpacked alone.

## Building from source

Install Rust via `rustup`. On Linux, install the Vulkan, Wayland/X11, `xkbcommon`, and Fontconfig dev packages.

```bash
cargo test --workspace
cargo build --release
```

This produces `target/release/nxtract` (GUI) and `target/release/nxtract-cli` (CLI), with `.exe` on Windows.

You can also run CLI commands directly through Cargo (use `--release` for full decompression speed):

```bash
cargo run --release -p nxtract-cli -- detect
cargo run --release -p nxtract-cli -- inspect --keys /path/to/prod.keys game.xci
cargo run --release -p nxtract-cli -- extract base.nsp update.nsz -o ./out --keys /path/to/prod.keys
```

## Credits & License

Licensed under the [MIT License](LICENSE).

- Follows the original [adombs/nsp-unpacker](https://github.com/adombs/nsp-unpacker) by adombs.
- Format research informed by Switchbrew documentation, [NSTool](https://github.com/jakcron/nstool) by Jack (jakcron), MIT License ([licenses/NSTool-MIT.txt](licenses/NSTool-MIT.txt)), and [NXFormat](https://github.com/fab918/nxformat) by fab918, MIT License ([licenses/NXFormat-MIT.txt](licenses/NXFormat-MIT.txt)).
- Bundles [Geist](https://vercel.com/font) and Geist Mono fonts, SIL Open Font License 1.1 ([licenses/Geist-OFL.txt](licenses/Geist-OFL.txt)).

This repo only contains the app source. No keys, tickets, or game files are included.
