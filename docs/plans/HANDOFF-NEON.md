# Handoff for Neon: Pure-Rust Switch Extraction & Expanded Format Support

This document is a self-contained execution brief for picking up the `nstool` removal and expanded format support plan on `amrkmn/nxtract`. Read this together with [`docs/plans/pure-rust-extraction.md`](pure-rust-extraction.md).

---

## 1. Current State

- **Repository:** `amrkmn/nxtract` (MIT License, public GitHub repo)
- **Active branch:** `feat/cli-and-pure-rust-plan` (PR #8 → `main`)
- **Commits already on branch:**
  - `4310c9d` — `docs(plan): add pure-Rust extraction and format roadmap`
  - `e0318bb` — `feat(cli): add nxtract-cli for headless extraction and diff testing`
- **Local workspace note:** `.gitignore` (modified) and `.gitattributes` (untracked) belong to local `graphify` setup. **Do not stage, commit, revert, or delete them.**
- **Existing test baseline:**
  - `cargo test --workspace` → passes (`nxtract-core`: 36 tests, `nxtract-cli`: 5 tests)
  - `cargo fmt --check` → passes
  - `cargo clippy -p nxtract-cli -p nxtract-core --all-targets -- -D warnings` → passes
- **Dependencies:** `crates/nxtract-core` already has `aes = "0.8"`, `ctr = "0.9"`, `sha2 = "0.10"`, `zstd = "0.13"`, `tempfile = "3"`, `serde = "1"`, `serde_json = "1"`, `dirs = "6"`. **Tier 1 requires zero new crates.**

### Read These Files First

1. `docs/plans/pure-rust-extraction.md` — full spec, format matrix, quirks, and phase roadmap.
2. `Cargo.toml` and `crates/nxtract-core/Cargo.toml` — workspace members and deps.
3. `crates/nxtract-core/src/lib.rs` — core module exports.
4. `crates/nxtract-core/src/extractor.rs` — current orchestrator & the 4 `nstool` call sites.
5. `crates/nxtract-core/src/ncz.rs` — existing pure-Rust NCZ decompressor (follow its bounds-checking and cleanup style).
6. `crates/nxtract-core/src/nup.rs` — existing pure-Rust NUP extractor (follow its `checked_name`, cycle/depth guards, and progress style).
7. `crates/nxtract-cli/src/main.rs` — headless CLI (`detect`, `inspect`, `extract`, `status`, `verify`).

---

## 2. Hard Constraints & Safety Rules

1. **License hygiene:** `nxtract` is MIT-licensed. Reference Switchbrew specs, `jakcron/nstool` + `jakcron/libpietendo` (MIT), and `SciresM/hactool` (ISC) concepts only. **Do not copy code from GPLv2 `Atmosphere-NX/hac2l`.**
2. **Public repo & secret hygiene:**
   - **Never** print, log, or commit contents of `prod.keys` or `title.keys` (even in `Debug` impls or error messages — redact key bytes, show key *names* and *generations* only).
   - **Never** commit real ROM files, tickets, certs, game-specific hashes, or local machine paths into the repo.
   - Use synthetic fixtures in unit tests; use local ROMs only via CLI runs into temporary directories (and delete extracted temp outputs when done).
3. **Bounds checking & security:**
   - Use `u64` for all file/container/table offsets and sizes (Switch dumps exceed 4 GiB).
   - Use checked arithmetic for every offset+size calculation and cap allocations before `Vec::with_capacity`.
   - Reuse/mirror `checked_name()` to reject `..`, `.`, `/`, `\`, `:`, `\0`, and symlinks.
   - Enforce `MAX_DIR_DEPTH = 128` and cycle detection when traversing RomFS directory/file linked lists.
   - Keep atomic checkpoint writes (`tempfile::NamedTempFile::new_in` + `persist`).
4. **Do not break `main` or the desktop GUI:**
   - Keep work on feature branches opened as PRs against `main`.
   - Keep `nstool` fallback working via an `ExtractBackend` abstraction until Phase 7.
   - Do not modify `src/` (GPUI desktop app) during Phases 1–3; wire GUI updates cleanly in Phase 4+.

---

## 3. Exact Target Architecture (`crates/nxtract-core/src/switch/`)

```text
crates/nxtract-core/src/switch/
  mod.rs        # FormatKind detection (magic + ext), shared VirtualFs trait
  io.rs         # SubReader<R: Read + Seek>, checked LE helpers, safe_name()
  keys.rs       # KeySet (prod.keys / dev.keys / title.keys) + AES-128-ECB derivation
  crypto.rs     # Switch AES-128-XTS (BE tweak), AES-128-CTR, AES-128-CTR-EX, SHA-256
  pfs.rs        # Streaming Pfs0 & Hfs0 readers (zero-copy SubReader entries)
  xci.rs        # HEAD header (0x100) + root HFS0 (0x130) + update/normal/secure/logo
  ticket.rs     # ES v2 ticket parser (all 6 sig types) + titlekek_XX decrypt
  cnmt.rs       # Lift parse_cnmt from extractor.rs, expand metadata types 0x01–0x84
  nca.rs        # NCA3/NCA2 header decrypt, FsHeader, HierarchicalSha256, IVFC
  bktr.rs       # BucketTree, RelocationTable, SubsectionTable, PatchedRomfsReader
  romfs.rs      # Switch 0x50-byte RomFS reader + iterative DFS streaming extractor
  nacp.rs       # Tier 2: control.nacp (title names, publisher, display version)
  cert.rs       # Tier 2: ES certificate chain parser
  npdm.rs       # Tier 2: META/NPDM parser
  exec.rs       # Tier 2: NSO0 (lz4_flex), NRO0 + ASET (icon/nacp/romfs)
  firmware.rs   # Tier 2/3: INI1, KIP1, PK11, PK21
  nax0.rs       # Tier 3: SD-card NAX0 decrypt (hmac)
  save.rs       # Tier 3: Save container (DISF/DPFS/IVFC/JNGL/RMAP/FAT)
```

---

## 4. Phase-by-Phase Execution Checklist

Complete phases in order. Keep each phase green with `cargo test --workspace`, `cargo fmt --check`, and `cargo clippy -p nxtract-cli -p nxtract-core --all-targets -- -D warnings`.

### Phase 1 — `io.rs`, `keys.rs`, `crypto.rs`, `pfs.rs`, `xci.rs`

1. **`io.rs`**
   - `SubReader<R: Read + Seek>` clamping reads/seeks to `[base, base + len)` using checked `u64` math.
   - Helpers: `read_u8`, `read_u16_le`, `read_u32_le`, `read_u64_le`, `read_exact_at`.
   - `checked_name(&str)` (reuse `crate::nup::checked_name` rather than duplicating).
2. **`keys.rs`**
   - Parse `key = <hex>` INI files (`prod.keys`, `dev.keys`, `title.keys`), ignoring blank lines, `#`/`;` comments.
   - `Debug` impl **redacts all key bytes** (prints counts/max keygen only).
   - Store: `header_key` (32B), `master_key_XX` (16B), `titlekek_XX` (16B), `key_area_key_{application,ocean,system}_XX` (16B), `title_keys: HashMap<[u8; 16], [u8; 16]>`, plus source keys (`*_source`) to derive missing `titlekek_XX` and `key_area_key_*_XX` via AES-128-ECB when only `master_key_XX` is present.
   - Also keep `max_key_generation()` helper in sync with `extractor::parse_max_key_generation_from_keys_str`.
3. **`crypto.rs`**
   - `decrypt_xts_switch(key: &[u8; 32], sector: u64, sector_size: usize, buf: &mut [u8])`:
     - Uses two AES-128 keys (`key[0..16]` = data key, `key[16..32]` = tweak key).
     - **CRITICAL:** Nintendo uses a **big-endian** initial tweak (`(sector as u128).to_be_bytes()`).
     - Standard GF(2^128) multiply-by-`x` (`0x87` reduction polynomial) between 16-byte blocks within a sector.
   - `AesCtrReader<R>` (standard Switch CTR: upper 8 bytes = `section_ctr`, lower 8 bytes = `(offset >> 4).to_be_bytes()`, unaligned seek support).
   - `aes_ctr_ex_decrypt_block` (BKTR CTR: overrides bytes `4..8` with `ctr_val.to_be_bytes()`).
   - `aes_ecb_decrypt_block(key: &[u8; 16], block: &mut [u8; 16])`.
   - SHA-256 verification helper for `HFS0`, `HierarchicalSha256`, and `IVFC`.
4. **`pfs.rs`**
   - `Pfs0`: magic `PFS0`, `file_count: u32`, `str_table_size: u32`, reserved `u32`; entries `0x18` bytes (`data_offset: u64, size: u64, str_offset: u32, reserved: u32`).
   - `Hfs0`: magic `HFS0`, same header; entries `0x40` bytes (`data_offset: u64, size: u64, str_offset: u32, hashed_size: u32, reserved: u64, sha256: [u8; 32]`).
   - Reject out-of-bounds string offsets, missing NUL terminators, overlapping/out-of-bounds data extents, and unsafe names.
   - Expose `entries()`, `open_entry(name)`, `open_index(i)` returning `SubReader`, and optional `verify_entry(i)`.
5. **`xci.rs`**
   - Validate `HEAD` magic at `0x100`.
   - Parse `card_header_version` (`0x10E`), `flags` (`0x10F`), `package_id` (`0x110`), `root_hfs0_offset` (`0x130`), `root_hfs0_size` (`0x138`), `root_hfs0_sha256` (`0x140`).
   - Open root `Hfs0` via `SubReader`, verify root header SHA-256 if requested, expose `partition("secure" | "update" | "normal" | "logo") -> Hfs0<...>`.
- **Phase 1 exit criteria:**
  - Synthetic unit tests for `SubReader`, `KeySet` (including redaction & derivation), `AES-128-XTS` BE tweak, `AES-128-CTR`, `Pfs0`, `Hfs0` (including hash mismatch), and `Xci`.
  - Wire native tree listing into `nxtract-cli inspect --native <file>` and confirm output matches `nstool --fstree` on local `.nsp`, `.nsz`, and `.xci` files.

### Phase 2 — `ticket.rs`, `cnmt.rs`, `nca.rs`

1. **`ticket.rs`**
   - Handle all 6 ES signature types (`0x010000`–`0x010005`):
     - `0x010000` / `0x010003`: `ticket_data` at `0x240`
     - `0x010001` / `0x010004`: `ticket_data` at `0x140`
     - `0x010002` / `0x010005`: `ticket_data` at `0x80`
   - Parse relative to `ticket_data`: `title_key_block` (`0x40`, `0x100`), `format_version` (`0x140`), `title_key_type` (`0x141`: `0` = common, `1` = personalized), `master_key_revision` (`0x145`), `rights_id` (`0x160`, `0x10`).
   - Decrypt common ticket (`title_key_block[0..16]`) using `titlekek_{rev:02x}`.
   - Return an actionable error on personalized tickets unless optional RSA feature is enabled (see Section 7).
   - Build `TitleKeyStore` merging container `.tik` entries + `title.keys` fallback.
2. **`cnmt.rs`**
   - Lift `parse_cnmt` from `extractor.rs` (keep re-export in `extractor.rs` for compatibility).
   - Accept both `&Path` and `&[u8]` (so `.cnmt` is parsed straight from memory without writing to disk).
   - Expand metadata types beyond `0x80`–`0x82` (`0x01`–`0x04` system, `0x83`–`0x84` delta/add-on patch).
3. **`nca.rs`**
   - Decrypt first `0xC00` bytes with `header_key`:
     - Try `NCA3` contiguous sectors `0..6`.
     - If magic is `NCA2`, decrypt each `0x200`-byte `FsHeader` individually with sector `0`.
   - Validate magic (`NCA3` / `NCA2`), parse `distribution_type` (`0x204`), `content_type` (`0x205`), `key_gen_old` (`0x206`), `kaek_idx` (`0x207`), `content_size` (`0x208`), `program_id` (`0x210`), `key_gen_new` (`0x220`), `rights_id` (`0x230..0x240`), 4 `SectionEntry` (`0x240..0x280`), 4 `FsHeader` SHA-256 hashes (`0x280..0x300`), encrypted key area (`0x300..0x340`).
   - Effective keygen: `max(key_gen_old, key_gen_new)`, 0-based index `idx = eff.saturating_sub(1)`.
   - Key lookup: non-zero `rights_id` → `TitleKeyStore` (helpful error naming required `master_key_{idx:02x}` vs missing `.tik`, matching `validate_nstool_output_with_keys`); zero `rights_id` → decrypt key area slot 2 (CTR) or slots 0..2 (XTS) with `key_area_key_{app,ocean,system}_{idx:02x}`.
   - Parse each `FsHeader` (`0x400 + i * 0x200`): `partition_type`, `fs_type` (`2` = PFS0, `3` = RomFS), `crypt_type` (`1` = None, `2` = XTS, `3` = CTR, `4` = BKTR), `superblock` (`0x138` bytes), `section_ctr` (`0x140..0x148`).
   - Support reading section data through:
     - `HierarchicalSha256` (for PFS0/ExeFS sections; optional hash verification).
     - `IVFC` (for RomFS sections; map virtual offset to bottom data level, optional Merkle verification).
- **Phase 2 exit criteria:**
  - Synthetic unit tests for `NCA3`, `NCA2`, all 6 ticket signature types, common titlekey decryption, `HierarchicalSha256`, and `IVFC`.
  - Native path extracts and parses `title.cnmt` from every `.cnmt.nca` in the local ROM suite and matches `nstool`.

### Phase 3 — `bktr.rs` & `romfs.rs`

1. **`bktr.rs`**
   - Generic `BucketTree` parser (header magic `BKTR`, version, `entry_count`, bucket array traversal + binary search, strict bounds checks).
   - `RelocationTable`: entries `(virt_offset: u64, phys_offset: u64, is_patch: u32)`.
   - `SubsectionTable`: entries `(offset: u64, _pad: u32, ctr_val: u32)`.
   - `PatchedRomfsReader<B: Read + Seek, P: Read + Seek>`: handles arbitrary unaligned reads spanning multiple relocation AND subsection boundaries, switching seamlessly between base RomFS storage and AES-128-CTR-EX patch storage.
   - Watch boundary cases: trailing virtual bytes, reads crossing a 16-byte AES block boundary inside a subsection, and reads crossing `is_patch` `0 ↔ 1`.
2. **`romfs.rs`**
   - Switch **`0x50`-byte header** (all `u64` LE): `header_size`, `dir_hash_table_{ofs,size}`, `dir_table_{ofs,size}`, `file_hash_table_{ofs,size}`, `file_table_{ofs,size}`, `file_partition_ofs`.
   - Directory entry (`0x18` header + 4B-aligned UTF-8 name): `parent, sibling, child, file, hash, name_len` (all `u32`).
   - File entry (`0x20` header + 4B-aligned UTF-8 name): `parent: u32, sibling: u32, data_offset: u64, data_size: u64, hash: u32, name_len: u32`.
   - **Iterative DFS** (never recursive!) with `MAX_DIR_DEPTH = 128`, visited-offset set (cycle prevention), `checked_name()`, duplicate-name check, streaming 256 KiB copy buffer, `ProgressEvent` reporting (byte + file count), and `AtomicBool` cancellation.
- **Phase 3 exit criteria:**
  - Synthetic unit tests for BKTR boundary reads (multi-relocation, multi-subsection, unaligned offsets), RomFS cycles/depth/traversal, and full tree extraction.
  - Differential SHA-256 verification (`nxtract-cli verify`) passes **bit-for-bit** against `nstool` v1.9.2 across the full local ROM matrix (Section 5).

### Phase 4 — Dual-Backend Integration (`ExtractBackend`)

- Add `ExtractBackend::{Native, Nstool}` in `crates/nxtract-core/src/extractor.rs` (default `Native`; keep `Nstool` during soak testing).
- Add `--backend native|nstool` flag to `nxtract-cli extract`.
- Stream `.nsp` / `.xci` directly via `SubReader` (eliminates full intermediate NCA copies on disk!).
- For `.nsz` / `.xcz`: keep `ncz::decompress_ncz` to temp `.nca` first (with early keygen probe on `.cnmt.nca` before decompressing); follow up with seekable `NCZBLOCK` reader if desired.
- Update desktop GUI (`src/`) to default to native extraction and optionally hide/mark `nstool` as fallback/optional.
- Wire `NACP` (once implemented in Phase 5) into GUI/CLI display names.

### Phase 5 — Tier 2 Formats (`nstool` Parity)

- `nacp.rs`: parse `control.nacp` (title names, publisher, display version).
- `cert.rs`: parse ES certificate chains.
- `npdm.rs`: parse `META` / `main.npdm`.
- `exec.rs`: `NSO0` (add `lz4_flex`), `NRO0` + `ASET` (extract icon/NACP/RomFS).
- `firmware.rs`: `INI1` / `KIP1`.
- Standalone extraction/inspection in `nxtract-cli` for `.nca`, `.ncz`, `.pfs0`, `.hfs0`, `.romfs`, `.tik`, `.cert`, `.nacp`, `.npdm`, `.nso`, `.nro`, `.ini`, `.kip`, `.cnmt.xml`, and XCI `update`/`normal`/`logo` partitions (`--partition <name|all>`).

### Phase 6 — Tier 3 Formats (`hactool`-Class)

- Sparse NCA `sparse_info` bucket tree.
- Legacy `NCA0` / `NCA1` support.
- `nax0.rs` (add `hmac`; SD card `sd_seed` + `sd_card_nca_key`).
- `PK11` / `PK21` firmware packages.
- `save.rs` (`DISF` / `DPFS` / `IVFC` / `JNGL` / `RMAP` / `FAT`).
- Optional feature-gated `rsa` personalized ticket decryption (`eticket_rsa_keypair`).

### Phase 7 — Remove `nstool` Dependency

- After soak testing on Linux, macOS, and Windows:
  - Remove `RealRunner`, `ToolRunner`, `detect_nstool`, `validate_nstool_output*`, `tree_files`, `NSTOOL_CREDIT`, and `nstool_path` UI controls (keep `AppConfig` deserializing old `config.json` with unknown `nstool_path` ignored).
  - Update `README.md`, `Cargo.toml` descriptions, CLI help text, and `licenses/` as appropriate.

---

## 5. Differential Verification Commands

Set these shell variables locally (do **not** commit paths or keys):

```bash
export NSTOOL="/path/to/nstool"
export KEYS="/path/to/prod.keys"
export ROMS="/path/to/Nintendo"
```

Run side-by-side comparison for any combination (base NSP, update NSP, DLC NSP, XCI + update, NSZ + update, tiny DLC):

```bash
# 1. Baseline via nstool
cargo run -p nxtract-cli --release -- extract \
  --nstool "$NSTOOL" --keys "$KEYS" \
  -o /tmp/nxtract-out-nstool \
  "$ROMS/..."

# 2. Native pure-Rust backend (available in Phase 4+)
cargo run -p nxtract-cli --release -- extract \
  --backend native --keys "$KEYS" \
  -o /tmp/nxtract-out-native \
  "$ROMS/..."

# 3. Byte-for-byte SHA-256 comparison
cargo run -p nxtract-cli --release -- verify \
  /tmp/nxtract-out-nstool /tmp/nxtract-out-native --ignore-meta

# 4. Always clean up temp extraction dirs
rm -rf /tmp/nxtract-out-nstool /tmp/nxtract-out-native
```

### Recommended Real-World Test Cases

1. Standalone DLC `.nsp` (small, fast smoke test — including high KeyGen `.tik` like `0x12` / KeyGen 19)
2. Tiny DLC `.nsp` (small stub Data NCA containing e.g. `dummy.txt`) and any entitlement-only DLC
3. Large base `.nsp` (>4 GiB) + update `.nsp` (with `.cnmt.xml`) + DLC `.nsp`s
4. Base `.xci` + update `.nsp` (cross-container BKTR + nested HFS0)
5. Base `.xci` + update `.nsp` + many small DLC `.nsp`s
6. Base `.nsz` + update `.nsz` + DLC `.nsp`s (NCZ decompression + BKTR)
7. Switch 2 `.nup` archives (pure Rust, verify `inspect` + extraction)

---

## 6. Verification Gates Before Opening / Updating a PR

```bash
cargo fmt --check
cargo clippy -p nxtract-cli -p nxtract-core --all-targets -- -D warnings
cargo test --workspace
```

Check `git status --porcelain` before committing to ensure `.gitignore`, `.gitattributes`, keys, and temp outputs are never staged.

---

## 7. Decisions & Open Items

1. **Personalized ticket RSA decryption (`rsa` crate) — *Open (recommended: optional Cargo feature)*:** Most `.nsp`/`.xci` dumps use common tickets (AES with `titlekek_XX`, no extra crate needed). Personalized tickets are tied to one specific Switch console and require `eticket_rsa_keypair` + the `rsa` crate. Confirm whether to add it behind an optional Cargo feature in Phase 6 (do not add `rsa` by default in Tier 1/2).
2. **Desktop GUI scope for Tier 2/3 — *Decided*:** Keep the GUI focused on game extraction (+ `NACP` title/version enrichment) while `nxtract-cli` exposes low-level `NSO0`/`NRO0`/`INI1`/`KIP1`/`CERT`/`NPDM`/`NAX0`/`SAVE`.
3. **Checkpoint version — *Decided*:** Bump `STATE_VERSION` from `2` to `3` when moving to streaming native extraction (Phase 4).
