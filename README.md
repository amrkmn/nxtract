# NXtract

A desktop app for unpacking Nintendo Switch `.nsp`, `.nsz`, `.xci`, `.xcz` (using [NSTool](https://github.com/jakcron/nstool), with built-in pure-Rust `.ncz` decompression) and `.nup` (pure Rust, no keys required) files into RomFS and ExeFS. Built in Rust with [GPUI Kit](https://gpui-kit.com) for Linux, macOS, and Windows.

> This is an independent Rust rewrite inspired by [adombs/nsp-unpacker](https://github.com/adombs/nsp-unpacker). It is not affiliated with the original author.

## Setup

Download a build from [Releases](https://github.com/amrkmn/nxtract/releases), and download [NSTool](https://github.com/jakcron/nstool/releases) separately.

- **Linux:** `.AppImage` or `.tar.gz`
- **macOS (Apple Silicon):** `.tar.gz`
- **Windows:** `.zip`

Place `nstool` (`nstool.exe` on Windows) next to the app or `.AppImage`, on your `PATH`, or pick it in **Change tools**. You also need your own `prod.keys`.

## Usage

1. Check the **Tools ready** bar. The app looks for `nstool` and `prod.keys` automatically, or you can set them in **Change tools**.
2. Add your `.nsp`, `.nsz`, `.xci`, `.xcz`, or `.nup` files with **Add files**, **Paste paths**, or drag-and-drop. You can mix `.nsp`, `.nsz`, `.xci`, and `.xcz` base games, updates, and DLC together. The newest update is applied automatically, and DLC stays separate.
3. Hover any file row to see its full path.
4. Pick a new or empty **Output folder** and click **Extract**.
5. When done, click **Open folder** to view the files or **Copy log** to copy the log.

### Resuming interrupted runs

If a run is cancelled, fails, or you close the app, working files and a `.nxtract-state.json` checkpoint stay in the output folder. When you reopen the app, you can click **Resume** to skip finished steps or **Start new** to clear the session. Both temporary files are removed once extraction finishes.

### Config location

Settings (`nstool`, `prod.keys`, Light/Dark theme, and any unfinished session) are saved in `config.json`:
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
- `.nsp`, `.nsz`, `.xci`, `.xcz`, and `.nup` files are supported. `.nsp`/`.nsz`/`.xci`/`.xcz` files can be mixed together in one run, while `.nup` files must be extracted separately.
- `.nsz` and `.xcz` NCZ payloads are decompressed in pure Rust (both solid and block-compressed) before extracting RomFS/ExeFS via `nstool`.
- `.nup` extraction is pure Rust and requires neither `nstool` nor `prod.keys`.
- Updates require their matching base game. DLCs can be unpacked alone.
- Keep enough free space for temporary NCAs and the final files.

## Building from source

Install Rust via `rustup`. On Linux, install the Vulkan, Wayland/X11, `xkbcommon`, and Fontconfig dev packages.

```bash
cargo test --workspace --lib
cargo build --release
```

The binary is built at `target/release/nxtract` (`target/release/nxtract.exe` on Windows).

### CLI (for headless extraction & testing)

A lightweight CLI crate (`nxtract-cli`, no GPUI dependency) is included for testing extractions and comparing output trees:

```bash
cargo run -p nxtract-cli -- detect
cargo run -p nxtract-cli -- inspect game.nup
cargo run -p nxtract-cli -- extract base.nsp update.nsz -o ./out --nstool /path/to/nstool --keys /path/to/prod.keys
cargo run -p nxtract-cli -- verify ./out-nstool ./out-native --ignore-meta
```

See [docs/plans/pure-rust-extraction.md](docs/plans/pure-rust-extraction.md) for the roadmap to remove the `nstool` dependency and expand format support.

## Credits & License

Licensed under the [MIT License](LICENSE).

- Follows the original [adombs/nsp-unpacker](https://github.com/adombs/nsp-unpacker) by adombs.
- Uses [NSTool](https://github.com/jakcron/nstool) by Jack (jakcron), MIT License ([licenses/NSTool-MIT.txt](licenses/NSTool-MIT.txt)).
- Bundles [Geist](https://vercel.com/font) and Geist Mono fonts, SIL Open Font License 1.1 ([licenses/Geist-OFL.txt](licenses/Geist-OFL.txt)).

This repo only contains the app source. No keys, tickets, or game files are included.
