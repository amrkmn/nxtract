# Changelog

## 0.3.0

- Added pure-Rust `.nx` archive inspection and extraction, including native decrypted NCA (DNCA) and BKTR extraction support, header fallback, tree detection, program path handling, and NXSM fixes.
- Hardened `.nx` parsing and streaming memory usage, and improved async GUI responsiveness.
- Added a byte-level progress bar and `--quiet` flag to `nxtract-cli verify`, and parallelized byte-for-byte verification while dropping the `sha2` dependency from `nxtract-cli`.
- Unified progress stages, log formatting, and GUI status synchronization across extraction backends.
- Simplified and deduplicated code across `nxtract-core`, `nxtract-cli`, and the GUI crate.
- Updated workspace dependencies (`dirs 7`, `gpui-kit 1.2`, `indicatif 0.18`, `aes 0.9`, `ctr 0.10`, `hmac 0.13`, `lz4_flex 1.0`, `rsa 0.10`, `sha2 0.11`, `zstd 0.14`) and adapted `cipher`/`hmac`/`rsa` API usage, resolving all 6 `forge audit` vulnerabilities (`rsa`, `zbus`, `zvariant`) and removing the `number_prefix` warning.
- Set `X-AppImage-Version` in the Linux AppImage desktop entry.

## 0.2.2

- Streamed `.ncz` decompression directly from `.nsz` and `.xcz` containers without writing intermediate `.ncz` files, reused `AES-128-CTR` ciphers per section, and switched `NCZBLOCK` decoding to bounded bulk zstd decompression with a streaming fallback for oversized blocks.
- Added byte-level progress reporting for `.nsz`/`.xcz` decompression in both the GUI and `nxtract-cli`, including upfront NCZ header peeking for monotonic totals, `(current/total)` job numbering, per-file `Base`/`Update`/`DLC` percentages, and indented start/finish logs.
- Added live in-file byte progress updates during `.nup` Raw and Zstd extraction.
- Tightened UI copy and button labels across Ready, Extracting, Finished, Footer, and dialog views (`Keys…`, `Discard session`, `Update`, `Repair link`, `Add files`).
- Updated `README.md` to reflect the separate `nxtract` and `nxtract-cli` binaries, built-in PATH setup (replacing obsolete AppImage symlink steps), `.nup` and `--partition` output layouts, and direct `.ncz` streaming.

## 0.2.1

- Added `nxtract-cli completions <shell>` to generate zero-dependency tab-completion scripts for Bash, Zsh, Fish, and PowerShell (`pwsh`), including space-safe Bash file and directory completion.
- Added automatic syncing and repair on startup for previously managed `nxtract-cli` installs, updating `managed_cli_path` in `config.json` when the target path changes.
- Added in-app **Update CLI** and **Repair** prompts on the Ready screen when an outdated or broken `nxtract-cli` install is detected on `PATH`, replacing the discovered binary or symlink in place.

## 0.2.0

- Split the headless CLI into a standalone `nxtract-cli` workspace crate and binary (`crates/nxtract-cli`) with a native Windows console subsystem, resolving Scoop shim and terminal exit/piping issues while keeping `nxtract` as a pure desktop GUI binary.
- Added a dismissible in-app notice bar on the Ready screen to add the bundled `nxtract-cli` to `PATH` across Windows (`HKCU\Environment\Path`), macOS (`/usr/local/bin` or `~/.local/bin`), and Linux (`~/.local/bin`, with AppImage copy support).
- Bundled `nxtract-cli` alongside `nxtract` in Windows `.zip`, macOS/Linux `.tar.gz`, and Linux `.AppImage` release packages.
- Added Windows Inno Setup installers (`nxtract-windows-x86_64-setup.exe` and `nxtract-windows-aarch64-setup.exe`) with an optional *"Add nxtract-cli to PATH"* task.

## 0.1.1

- Fixed NUP package metadata bounds validation to allow per-package TLV metadata stored between the TOC and `blob_offset`.
- Added `control.nacp` Format 1 DEFLATE-compressed title table decoding (`TitlesDataFormat` at `0x3215`) so newer game updates display readable titles instead of raw bytes.
- Unified Switch package (`.nsp`, `.nsz`, `.xci`, `.xcz`) extraction logs with the `.nup` log style, including container headers, title metadata summaries, per-file or 10% milestone progress, and final extracted totals.
- Added cross-platform headless and SSH CLI fallback so running bare `nxtract` over SSH or on Linux without `DISPLAY`/`WAYLAND_DISPLAY` prints CLI help instead of failing to launch the GUI.
- Made the GUI extraction log panel selectable using a read-only `Textarea` while preserving active selections and auto-scroll behavior.

## 0.1.0

- Removed the external `nstool` dependency in favor of pure-Rust extraction and inspection across Nintendo Switch formats (PFS0/HFS0, XCI, Ticket, CNMT, NCA2/NCA3, BKTR patching, RomFS, LZ4-compressed and sparse NCAs, NACP, CERT, NPDM, NSO0/NRO0, INI1/KIP1, NAX0, PK11/PK21, Save, and optional RSA personalized tickets).
- Unified the desktop GUI and headless CLI into a single `nxtract` binary (`extract`, `inspect`, `detect`, `status`, `verify`, `gui`) with an interactive `indicatif` progress bar for TTY terminals.
- Defaulted to multi-threaded native streaming extraction with `v3` checkpoints and structured streaming progress logs and GUI stage hooks.
- Added `linux-aarch64` and `windows-aarch64` build and release targets, standardized ARM64 artifact names to `aarch64`, and packaged Linux AppImage artifacts in the build workflow.
- Preferred the base game filename for auto-generated output folders and aligned CLI `--help` output formatting.

## 0.0.6

- Added `.nsz`, `.xci`, and `.xcz` container support with pure-Rust NCZ decompression (both solid zstd streams and `NCZBLOCK` random-access blocks) and key-generation hints when `prod.keys` is outdated.
- Renamed the core library workspace crate from `nx-extract` to `nxtract-core`.
- Hardened checkpoint resume: constrained `work_dir` to verified non-symlink `_nsp_work*` children of the output directory, upgraded the checkpoint schema to `v2` with sub-second mtime precision and bounded SHA-256 content sampling, and switched checkpoint writes to atomic temp-file replacement.
- Hardened NCZ decompression with block-count validation, bounded section/block allocations and per-block zstd decompression, and guaranteed partial `.nca` cleanup on all error paths.
- Fixed log wheel scrolling, capped extracting/output file list heights, cached UI resume-status checks, and handled unexpected worker disconnects cleanly.
- Split `src/main.rs` into focused UI modules (`components`, `dialogs`, `screens/`, `ui`, `worker`) and resolved all workspace Clippy and formatting issues.

## 0.0.5

- Renamed the application and repository from **NSP Unpacker** to **NXtract** with a new borderless **NX** icon and seamless config migration from legacy `nsp-unpacker/config.json`.
- Added native, pure-Rust `.nup` (NUP v1) container extraction with streaming Raw/Zstd decompression, TOC and per-file SHA-256 verification, TLV metadata display, directory validation, and cancellation rollback — requiring neither `nstool` nor `prod.keys`.
- Rejected mixed `.nsp` and `.nup` extraction batches with a clear error message.
- Split the core extraction engine (`config`, `extractor`, `nup`) into a dedicated `crates/nx-extract` workspace crate with zero GUI dependencies.
- Set the default output folder beside the source file (`<parent>/<file_stem>`) while preserving manual output selections.
- Replaced the log text box with a sticky-bottom scrollable log viewer (`ScrollHandle` + scrollbar), added milestone logging and throttled progress updates for large ROMs, and fixed RomFS stage bar detection for `.nup` extraction.
- Improved drag-and-drop to work across the entire window (including folders) with drag-over highlights and a drop overlay.
- Switched release archives to versionless `nxtract-<target>` filenames extracting to a clean `nxtract/` folder with versionless `latest` AppImage zsync updates.

## 0.0.4

- Enlarged the Linux and Windows app icon logo and aligned its colors with the app's slate and blue theme, with stroke-optimized small Windows ICO frames.
- Updated the README and changelog documentation for v0.0.1 through v0.0.3.

## 0.0.3

- Embedded a multi-resolution application icon in Windows executables.
- Fixed the Windows title-bar theme toggle and simplified theme switching to Light and Dark (using the system appearance on first launch) with sun/moon icons and tooltips.
- Updated the Linux and Windows app icons to use a borderless dark background.

## 0.0.2

- Redesigned the UI into four views: Ready, Extracting, Finished, and Failed.
- Added a custom title bar, rounded window corners, and crisp vector icons.
- Added NSP filename detection for Base, Update, and DLC badges, versions, and file sizes.
- Added wrapping hover tooltips to show full file and folder paths.
- Added checkpoint resume (`.nsp-unpacker-state.json`) so cancelled or failed runs can continue where they stopped.
- Added automatic session restore on startup with a **Resume / Start new** banner.
- Added a **Tools & keys** modal, **Open folder**, **Copy path**, **Copy log**, and a selectable log box.
- Added Linux AppImage builds with `.AppImage.zsync` support for Gear Lever updates.
- Added `nstool` detection next to the `.AppImage` file.
- Shrunk the release binary size by optimizing `[profile.release]`.
- Cached Linux APT packages in CI and moved packaging scripts into `.github/scripts/`.

## 0.0.1

- Built the cross-platform Rust desktop GUI with GPUI Kit for Linux, macOS, and Windows.
- Bundled Geist and Geist Mono fonts with System, Light, and Dark themes.
- Added automatic `nstool` and `prod.keys` detection.
- Added base game, newest update, and DLC matching via CNMT parsing.
- Added file-count progress tracking and output checks before finishing.
- Added GitHub Actions CI and automated releases with `git-cliff`.
