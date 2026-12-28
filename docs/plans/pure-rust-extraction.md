# Plan: Pure-Rust Switch Extraction & Expanded Format Support (Removing `nstool`)

- **Status:** Proposed (Phase 0 complete: research + `nxtract-cli` differential test harness)
- **Target crate:** `crates/nxtract-core`
- **Reference specs & tools:**
  - [Switchbrew Wiki](https://switchbrew.org) (canonical format specs)
  - [`jakcron/nstool`](https://github.com/jakcron/nstool) & [`jakcron/libpietendo`](https://github.com/jakcron/libpietendo) — **MIT License**
  - [`SciresM/hactool`](https://github.com/SciresM/hactool) — **ISC License**
  - [`Atmosphere-NX/hac2l`](https://github.com/Atmosphere-NX/hac2l) — **GPLv2** *(license note: do NOT copy code from `hac2l` into MIT-licensed `nxtract`; use Switchbrew specs and MIT/ISC design concepts only)*

---

## 1. Goals

1. **Remove the runtime dependency on `nstool`** so `nxtract` unpacks `.nsp`, `.nsz`, `.xci`, and `.xcz` in pure Rust on Linux, macOS, and Windows (matching how `.nup` and `.ncz` already work).
2. **Eliminate redundant full-container temp copies** by parsing `PFS0`, `HFS0`, `XCI`, `NCA`, `RomFS`, and `BKTR` through streaming `Read + Seek` virtual readers.
3. **Support as many Nintendo Switch formats as practical**, covering both `nstool` and `hactool` format families where specs are public and clean pure-Rust implementations make sense.
4. **Keep the migration safe and verifiable** via a dual-backend phase (`--backend native|nstool`) and differential SHA-256 verification against `nstool` v1.9.2 using `nxtract-cli verify` on real ROM dumps.

---

## 2. Current Architecture Audit

Today, `crates/nxtract-core` already handles several layers in pure Rust:

| Component | Current Implementation | File |
| --- | --- | --- |
| `.nup` container parsing & extraction | Pure Rust (TOC SHA-256, zstd, multi-package layout) | `crates/nxtract-core/src/nup.rs` |
| `.ncz` decompression | Pure Rust (`NCZSECTN` + solid zstd + `NCZBLOCK` + AES-128-CTR re-encryption) | `crates/nxtract-core/src/ncz.rs` |
| `.cnmt` binary parsing | Pure Rust (types `0x80`–`0x82` only) | `crates/nxtract-core/src/extractor.rs` |
| Checkpoint & input fingerprinting | Pure Rust (atomic `.nxtract-state.json` v2) | `crates/nxtract-core/src/extractor.rs` |
| `.nsp` / `.nsz` container list & unpack | **Calls `nstool --fstree` / `-x`** | `crates/nxtract-core/src/extractor.rs` |
| `.xci` / `.xcz` container list & unpack | **Calls `nstool --fstree` / `-x /secure`** | `crates/nxtract-core/src/extractor.rs` |
| `.cnmt.nca` decrypt & extract | **Calls `nstool -x`** | `crates/nxtract-core/src/extractor.rs` |
| Program/Data `.nca` list & extract | **Calls `nstool --fstree` / `-x /<part> [--basenca]`** | `crates/nxtract-core/src/extractor.rs` |

Because only **four** operations call `nstool`, the replacement boundary is unusually clean. Note also that the existing `RealRunner` spawns a subprocess per list and extract step, parses stdout trees, polls the filesystem for progress, and writes full intermediate NCAs to `_nsp_work_*`.

---

## 3. Reference Analysis: `nstool` vs `hactool`

| Aspect | `nstool` / `libpietendo` | `hactool` | Implication for `nxtract` |
| --- | --- | --- | --- |
| License | MIT | ISC (`hac2l` is GPLv2) | Safe to study MIT/ISC designs; keep `nxtract` 100% MIT; do not copy GPL code |
| Language | C++ (`tc`, `libpietendo`) | C | Port specs idiomatically to safe, bounds-checked Rust |
| Key handling | Reads `prod.keys` / `dev.keys` via `-k`, derives missing keys | Reads `prod.keys` / `dev.keys` via `-k`, derives missing keys | Support full `prod.keys` + `title.keys` + AES-ECB derivation from `master_key_XX` + `*_source` |
| Tickets | `.tik` (v2), `--titlekey`, `--cert` | `--titlekey` (manual hex) | Auto-load `.tik` from container **and** fall back to `title.keys` |
| Update patching | `--basenca` via BKTR | `--basenca` via BKTR | Implement `BucketTree`, `RelocationTable`, `SubsectionTable`, `AES-128-CTR-EX` |
| `NCA2` quirk | Supported | Explicit sector-0 quirk in `nca_decrypt_header` | Handle both `NCA3` and `NCA2` (and document `NCA0`/`NCA1`) |
| Sparse NCAs | Limited | Not primary | Support `SparseInfo` bucket tree in Tier 3 (needed by newer Switch titles) |
| Extra formats | `PFS0`, `HFS0`, `RomFS`, `NCA`, `NSP`, `XCI`, `META/NPDM`, `NACP`, `CNMT`, `CERT`, `TIK`, `NSO0`, `NRO0`, `ASET`, `INI1`, `KIP1` | Adds `NAX0`, `PK11`, `PK21`, `SAVE` (DISF/DPFS/IVFC/JNGL/RMAP/FAT), `NCA0` | Target `nstool` parity first, then add high-value `hactool` formats |

### Cryptographic & Binary Quirks to Match Exactly

1. **NCA header AES-128-XTS tweak endianness:** Nintendo reverses the XTS tweak relative to IEEE P1619. Sector size is `0x200`, and the tweak for sector `n` is `n.to_be_bytes()` placed in the 16-byte big-endian tweak block (NOT little-endian!).
2. **`NCA2` vs `NCA3` FsHeader sector tweaks:** For `NCA3`, the first `0xC00` bytes use consecutive XTS sectors `0..6`. For `NCA2`, each `0x200`-byte `FsHeader` is encrypted with sector index `0` individually.
3. **Effective key generation:**
   - Read `key_gen_old = header[0x206]` and `key_gen_new = header[0x220]`.
   - `effective = key_gen_old.max(key_gen_new)`.
   - 0-based key index: `idx = effective.saturating_sub(1)` (so `0` and `1` both map to `master_key_00` / `key_area_key_*_00` / `titlekek_00`; `2` maps to `01`; `0x13` = KeyGen 19 maps to `12`; etc.).
4. **Titlekey vs key-area crypto:** If `rights_id` (`header[0x230..0x240]`) is all zeros, decrypt the 4×16-byte key area at `header[0x300..0x340]` using `key_area_key_{application,ocean,system}_{idx:02x}` (selected by `header[0x207]`). Otherwise, look up `rights_id` in embedded `.tik` files or `title.keys` and decrypt the encrypted titlekey with `titlekek_{idx:02x}` (AES-128-ECB) for common tickets.
5. **Ticket offsets depend on signature type** (first 4 bytes `u32` LE):
   - `0x010000` (RSA-4096 SHA-1) / `0x010003` (RSA-4096 SHA-256): sig `0x200` + pad `0x3C` → `ticket_data` starts at `0x240`.
   - `0x010001` (RSA-2048 SHA-1) / `0x010004` (RSA-2048 SHA-256): sig `0x100` + pad `0x3C` → `ticket_data` starts at `0x140`.
   - `0x010002` (ECDSA SHA-1) / `0x010005` (ECDSA SHA-256): sig `0x3C` + pad `0x40` → `ticket_data` starts at `0x80`.
6. **AES-128-CTR counter format:** Upper 8 bytes come from `fs_header.section_ctr` (reversed/big-endian generation+secure value as stored), lower 8 bytes are `(file_offset >> 4).to_be_bytes()`. Handle non-16-byte-aligned reads via `seek` within the keystream block.
7. **BKTR AES-128-CTR-EX counter format:** Same lower 8 bytes `(phys_offset >> 4).to_be_bytes()`, while bytes `4..8` (big-endian `u32`) are overridden with the active subsection entry's `ctr_val`.
8. **Switch RomFS vs 3DS RomFS:** Switch RomFS header is **`0x50` bytes with `u64` LE fields** and UTF-8 names (do not confuse with the 3DS `0x28`-byte `u32`/UTF-16 RomFS layout).
9. **64-bit offsets everywhere:** Switch dumps routinely exceed 4 GiB (e.g., BOTW base is 14.5 GB, Ocarina of Time NUP is 25 GB). All container/table/file offsets and sizes must use `u64` with checked arithmetic.

---

## 4. Target Format Support Matrix

### Tier 1 — Core `nstool` Replacement (Required)

| Format | Operations | Keys Needed | Notes |
| --- | --- | --- | --- |
| `NUP` | Inspect, list, extract (verified) | None | **Already pure Rust** (`nup.rs`) |
| `NCZ` | Decompress (solid & `NCZBLOCK`) | None (re-encrypts with embedded keys) | **Already pure Rust** (`ncz.rs`); add optional seekable `NCZBLOCK` reader later |
| `PFS0` / `.pfs0` | Inspect, list, extract, stream | None | Flat archive; backs `NSP`, `NSZ`, and `ExeFS` |
| `HFS0` / `.hfs0` | Inspect, list, extract, stream, SHA-256 verify | None | Hashed archive; backs `XCI` root and partitions |
| `NSP` | Inspect, list, extract (streaming) | For inner NCAs | PFS0 wrapper containing NCAs, `.tik`, `.cert`, optional `.cnmt.xml` |
| `NSZ` | Inspect, list, extract (streaming + NCZ) | For inner NCAs | PFS0 wrapper containing `.ncz` + `.cnmt.nca` + `.tik` |
| `XCI` | Inspect, list, extract (`secure` default; `update`/`normal`/`logo` optional) | For inner NCAs | `HEAD` header at `0x100`, root HFS0 offset at `0x130` |
| `XCZ` | Inspect, list, extract (`secure` + NCZ) | For inner NCAs | XCI with `.ncz` files inside `secure/` |
| `TIK` (ES v2) | Parse, decrypt common titlekey; optional personalized RSA-OAEP | `titlekek_XX` (+ `eticket_rsa_keypair` if personalized) | All 6 signature types (`0x010000`–`0x010005`) |
| `CNMT` | Parse all metadata types (`0x01`–`0x84`) | None (after `.cnmt.nca` decrypt) | Currently only `0x80`–`0x82`; expand for system/firmware/delta metadata |
| `NCA` (`NCA3`, `NCA2`) | Inspect header/sections, decrypt, list, extract | `header_key`, `key_area_key_*`, `titlekek_XX` | Program, Meta, Control, Manual, Data, PublicData |
| `ExeFS` | List, extract, optional `HierarchicalSha256` verify | Via parent NCA | PFS0 inside NCA section 0 |
| `RomFS` (`.romfs` & NCA) | List, extract, optional `IVFC` Merkle verify | Via parent NCA | `0x50`-byte header, iterative DFS traversal |
| `BKTR` (Patch RomFS) | Virtual patched `Read + Seek` merging base + update NCA | Base + update NCA keys | Relocation + Subsection bucket trees + AES-CTR-EX |

### Tier 2 — High-Value Inspection & Asset Formats (`nstool` Parity)

| Format | Operations | Value to `nxtract` |
| --- | --- | --- |
| `NACP` (`control.nacp`) | Parse title names (all languages), publisher, display version, flags | Real game names & versions in GUI/CLI instead of parsing `[TitleID]` filenames! |
| `CERT` (`.cert`) | Parse certificate chain, issuer, key type, expiry/metadata | Full `.nsp`/`.tik` inspection and optional signature chain checks |
| `NPDM` (`META` / `main.npdm`) | Parse title ID, ACI0/ACID, thread priority, stack, permissions | Useful for ExeFS inspection and homebrew/modding workflows |
| `NSO0` (`.nso`) | Parse header, LZ4-decompress segments, extract build ID / SDK API / symbols | ExeFS inspection (requires `lz4_flex`) |
| `NRO0` + `ASET` (`.nro`) | Parse header + extract embedded Homebrew Asset Blob (`--icon`, `--nacp`, RomFS) | Full homebrew package inspection & extraction |
| `INI1` / `KIP1` | List & extract embedded KIPs; parse KIP1 headers & decompress segments | Firmware / Horizon OS inspection |
| Standalone `.romfs`, `.exefs`, `.cnmt`, `.nca`, `.tik` | Direct `inspect` / `extract` without needing a wrapping NSP/XCI | Matches `nstool -t <type>` versatility |
| `XCI` `update` / `normal` / `logo` partitions | Optional `--partition <name\|all>` extraction | Firmware dump & boot logo extraction |
| `.cnmt.xml` | Parse alongside/instead of missing CNMT inspection metadata | Matches real-world scene/eShop NSPs (seen in Link's Awakening update) |

### Tier 3 — Extended `hactool`-Class Formats

| Format | Operations | Notes / Extra Deps |
| --- | --- | --- |
| Sparse NCA (`sparse_info`) | Virtual sparse-to-linear `Read + Seek` | Needed for newer sparse Switch titles |
| `NCA0` / `NCA1` | Legacy header & RomFS layout | Rare (early pre-1.0 / kiosk dumps) |
| `NAX0` | Decrypt SD-card NCA/save files | `aes` XTS + `hmac` SHA-256 + `sd_seed` / `sd_card_nca_key` from `prod.keys` |
| `SAVE` (`DISF` / `DPFS` / `IVFC` / `JNGL` / `RMAP` / `FAT`) | Inspect & extract Switch save containers | Complex multi-layer journaling filesystem; separate milestone |
| `PK11` / `PK21` | Decrypt & extract firmware Package1 / Package2 (`INI1`, kernel) | Uses `package1_key_XX`, `package2_key_XX` |
| Personalized `.tik` RSA-OAEP decryption | Decrypt console-unique tickets when `eticket_rsa_keypair` is present in `prod.keys` | Requires `rsa` crate (feature-gated or optional) |

### Explicitly Out of Scope (for now)

- **Encrypted native Switch 2 containers:** No public spec/keys exist at this time. Switch 2 **`.nup` archives are already supported** in pure Rust without keys.
- **Writing / repacking NSP, XCI, or NCA:** `nxtract` is an extractor/inspector; repacking (`hacPack`-style) is a separate project scope.
- **Shipping keys or tickets:** Users always supply their own `prod.keys` / `title.keys`.

---

## 5. Proposed Module Architecture

Add a `crates/nxtract-core/src/switch/` module tree while keeping `nup.rs`, `ncz.rs`, and `config.rs` untouched (until final UI wiring):

```text
crates/nxtract-core/src/
  lib.rs
  config.rs
  ncz.rs
  nup.rs
  extractor.rs            # Orchestrator; gains ExtractBackend trait (Native vs Nstool during transition)
  switch/
    mod.rs                # Auto-detect format by magic bytes + extension, unified FormatKind
    io.rs                 # Bounded Read+Seek sub-reader (SubReader<R>), checked LE helpers, safe names
    keys.rs               # KeySet (prod.keys / dev.keys / title.keys) + AES-ECB key derivation
    crypto.rs             # Switch AES-128-XTS (BE tweak), AES-128-CTR, AES-128-CTR-EX, SHA-256 verify
    pfs.rs                # Streaming Pfs0 & Hfs0 readers (zero-copy sub-readers)
    xci.rs                # GameCard HEAD header + nested HFS0 (update/normal/secure/logo)
    ticket.rs             # ES v2 ticket parser + common titlekey decrypt (+ optional RSA-OAEP)
    cnmt.rs               # Expanded CNMT parser (lifted from extractor.rs, types 0x01–0x84)
    nca.rs                # NCA3/NCA2 header decrypt, FsHeader, HierarchicalSha256, IVFC layers
    bktr.rs               # BucketTree, RelocationTable, SubsectionTable, PatchedRomfsReader
    romfs.rs              # Switch 0x50-byte RomFS reader & iterative DFS streaming extractor
    nacp.rs               # Tier 2: Control metadata (title, version, publisher)
    cert.rs               # Tier 2: ES certificate chain parser
    npdm.rs               # Tier 2: META/NPDM parser
    exec.rs               # Tier 2: NSO0, NRO0 + ASET (icon/nacp/romfs)
    firmware.rs           # Tier 2/3: INI1, KIP1, PK11, PK21
    nax0.rs               # Tier 3: SD card NAX0 decryption
    save.rs               # Tier 3: Save container (DISF/DPFS/IVFC/JNGL/RMAP/FAT)
```

### Key Design Principles

1. **Zero-copy streaming pipeline:**
   - Open `foo.nsp` (`Pfs0<File>`) or `foo.xci` (`Xci<File>` → `Hfs0<SubReader<File>>`).
   - Open `.cnmt.nca` directly via `Nca::open(SubReader<...>, &keyset, &tickets)` — **never write it to disk first**.
   - Parse `.cnmt` straight from memory.
   - Open Program/Data `.nca` via `SubReader` (for `.nsp`/`.xci`) or decompressed `.nca` / block-cached `NczBlockReader` (for `.nsz`/`.xcz`).
   - Stream `ExeFS` and `RomFS` directly to output directory with byte-level progress events (`completed_bytes / total_bytes`, accurate ETA, instant cancellation).
   - **Result:** For standard `.nsp`/`.xci` dumps, peak extra disk usage drops from **2× game size** (temp NCAs + extracted files) to **1× extracted files only**.
2. **Exact, fail-closed bounds checking:**
   - Mirror the hardening already applied in `ncz.rs` and `nup.rs`: checked arithmetic for all offset/size additions, maximum table/depth caps (`MAX_DIR_DEPTH = 128`, cycle detection for RomFS parent/sibling/child links), `checked_name()` against path traversal (`..`, `/`, `\`, `:`, `\0`), atomic checkpoint writes.
3. **Never leak key material in errors or logs:**
   - `KeySet`'s `Debug` impl redacts all key bytes. Error messages report key *names* and *key generations* (e.g., `master_key_15`), never hex key values.
4. **Shared `VirtualFs` trait across formats:**
   - `Pfs0`, `HFS0`, `RomFS`, `ExeFS`, `ASET`, and `NUP` expose a uniform `list_files()` + `open_file()` + `extract_all(dest, progress, cancel)` interface so both the GUI and `nxtract-cli` work identically on any container.

### Dependency Footprint

Already in `crates/nxtract-core/Cargo.toml`:
- `aes = "0.8"` (also provides `BlockEncrypt`/`BlockDecrypt` for ECB and our ~60-line Switch AES-128-XTS module — **no `xts-mode` crate required**, avoiding endianness bugs!)
- `ctr = "0.9"` (for AES-128-CTR and CTR-EX)
- `sha2 = "0.10"` (for HFS0, HierarchicalSha256, IVFC, fingerprinting)
- `zstd = "0.13"` (for NCZ and NUP)
- `tempfile`, `serde`, `serde_json`, `dirs`

Minimal additions (only when their tier begins):
- Tier 1: **Zero new dependencies!** (Every primitive is already in `Cargo.lock`.)
- Tier 2: `lz4_flex` (pure Rust LZ4 for `NSO0`/`KIP1`).
- Tier 3: `hmac` (for `NAX0`), optional `rsa` behind a cargo feature (for personalized `.tik` RSA-OAEP if desired).

---

## 6. Phased Implementation Roadmap

### Phase 0 — Tooling & Verification Harness *(done in this PR)*
- Research `nstool` v1.9.2 and `hactool` specs.
- Add `crates/nxtract-cli` with `extract`, `inspect`, `detect`, `status`, and `verify` (streaming SHA-256 directory diff).
- Baseline-test `nxtract-cli` against real files in `~/Games/ROMs/Nintendo`.

### Phase 1 — Crypto, Keys, and Container Readers (`io.rs`, `keys.rs`, `crypto.rs`, `pfs.rs`, `xci.rs`)
- Implement `SubReader<R>`, checked binary readers, `KeySet` (`prod.keys`, `dev.keys`, `title.keys`, key derivation).
- Implement Switch AES-128-XTS (BE tweak), AES-128-CTR, AES-128-CTR-EX, AES-128-ECB.
- Implement streaming `Pfs0` & `HFS0` readers with optional SHA-256 verification.
- Implement `XCI` `HEAD` parser and nested partition lookup.
- **Exit criteria:** Unit tests for synthetic PFS0/HFS0/XCI/XTS/CTR + `nxtract-cli inspect` lists exact same trees as `nstool --fstree` on all NSP/XCI/NSZ/XCZ samples in `~/Games/ROMs/Nintendo`.

### Phase 2 — Tickets, CNMT, and NCA Decryption (`ticket.rs`, `cnmt.rs`, `nca.rs`)
- Implement ES v2 ticket parsing (all 6 signature types) and common titlekey decryption + `title.keys` fallback.
- Lift `parse_cnmt` into `switch/cnmt.rs`, extending types `0x01`–`0x84`.
- Implement `NCA3`/`NCA2` header decryption, `key_generation` resolution, key area decryption, `FsHeader` parsing, `HierarchicalSha256`, and `IVFC` read layers.
- **Exit criteria:** Unit tests for synthetic NCA3/NCA2 headers, common tickets, and IVFC. Native decryption reads `title.cnmt` from every `.cnmt.nca` in the test ROM collection and matches `nstool`.

### Phase 3 — RomFS, ExeFS, and BKTR Update Patching (`romfs.rs`, `bktr.rs`)
- Implement Switch `0x50`-byte `RomFS` parser and iterative DFS extractor (with cycle checks, depth cap, `checked_name`, progress, cancellation).
- Implement `BucketTree`, `RelocationTable`, `SubsectionTable`, and `PatchedRomfsReader` supporting BKTR updates (`--basenca` equivalent).
- Integrate `NCZ` handling: decompress to temp `.nca` initially; follow up with optional seekable `NCZBLOCK` reader for zero-temp-NCA block-compressed `.nsz`/`.xcz`.
- **Exit criteria:** Differential SHA-256 verification (`nxtract-cli verify`) passes **bit-for-bit** against `nstool` v1.9.2 across the full real ROM matrix (Section 7).

### Phase 4 — Dual-Backend Integration & Native Default
- Introduce `ExtractBackend` in `extractor.rs` supporting both `Native` and `Nstool` (default `Native`, fallback flag `--backend nstool` in CLI during soak testing).
- Upgrade `Extractor` progress reporting to include true byte progress + container streaming (skip temp NCA copies for `.nsp`/`.xci`).
- Wire `NACP` title lookup into GUI (`src/ui.rs`) and CLI `inspect` so games display real titles & versions even before extraction.
- Checkpointing: update `STATE_VERSION` cleanly (or remain compatible with resume for `.ncz` decompression and completed target skipping).

### Phase 5 — Tier 2 Formats (`nacp.rs`, `cert.rs`, `npdm.rs`, `exec.rs`, `firmware.rs`)
- Add `NACP`, `CERT`, `NPDM`, `NSO0` (with `lz4_flex`), `NRO0` + `ASET` (extract icon/NACP/RomFS), `INI1`/`KIP1`, `.cnmt.xml`.
- Add standalone extraction/inspection support in `nxtract-cli` for `.nca`, `.ncz`, `.pfs0`, `.hfs0`, `.romfs`, `.tik`, `.cert`, `.nacp`, `.npdm`, `.nso`, `.nro`, `.ini`, `.kip`, and XCI `update`/`normal`/`logo` partitions.

### Phase 6 — Tier 3 Formats (`sparse`, `nax0.rs`, `save.rs`, `PK11`/`PK21`, optional `rsa`)
- Sparse NCA bucket tree support (for sparse titles).
- `NAX0` SD card decryption (`hmac` + `sd_card_nca_key` + `sd_seed`).
- `PK11` / `PK21` firmware package decryption & extraction.
- `SAVE` (`DISF`/`DPFS`/`IVFC`/`JNGL`/`RMAP`/`FAT`) container reader/extractor.
- Optional feature-gated `rsa` personalized ticket decryption when `eticket_rsa_keypair` is present.

### Phase 7 — Remove `nstool` Dependency
- Once differential testing passes across Linux, macOS, and Windows and soak period concludes:
  - Remove `RealRunner`, `ToolRunner`, `detect_nstool`, `validate_nstool_output*`, `tree_files`, `NSTOOL_CREDIT`, and `nstool_path` UI field (keep serde `#[serde(default)]` ignored or tolerated on `config.json` load for backward compatibility).
  - Update `README.md`, release notes, and `licenses/NSTool-MIT.txt` (retain attribution if any MIT design note applies, or remove tool bundling instructions).
  - Update `nxtract-core` crate description and CLI help text.

---

## 7. Real-World Verification Matrix (`~/Games/ROMs/Nintendo`)

Using the local test files discovered in `~/Games/ROMs/Nintendo` (keys are already at `~/Games/ROMs/Nintendo/prod.keys` covering `master_key_00`..`master_key_16`, plus `title.keys`):

| Format / Case | Test File(s) | Covers |
| --- | --- | --- |
| **NSP DLC (standalone)** | Katamari Dance Dance Remixes DLC (~39 MB) | PFS0, common `.tik`, Data NCA RomFS |
| **NSP DLC (standalone, tiny)** | Katamari Face 3 items (~106 KB, contains 2-byte `romfs/dummy.txt`), BOTW DLC Pack 2 (~122 KB) | Small/stub Data NCA RomFS & CNMT handling |
| **NSP Base + Update + DLC** | Zelda: Link's Awakening (~6.3 GB + 40 MB `.cnmt.xml` update), BOTW (~14.5 GB + 1 GB update + 1.4 GB DLC) | Large >4 GiB PFS0, BKTR patching, multi-DLC, `.cnmt.xml` |
| **XCI Base + NSP Update** | Hello Kitty Party Land (~4 GB XCI + 463 MB NSP) | `HEAD`, nested HFS0 (`update`/`normal`/`secure`/`logo`), cross-container BKTR |
| **XCI Base + NSP Update + 12 DLCs** | Story of Seasons: Grand Bazaar (~3.3 GB XCI + 475 MB NSP + 12 JP DLCs) | Many small DLCs, mixed container batch |
| **NSZ Base + NSZ Update + NSP DLC** | Once Upon A Katamari (~2.2 GB NSZ + 907 MB NSZ + 3 DLCs) | High key generation (`0x12` / KeyGen 19 `.tik`), NCZ decompression + BKTR |
| **NUP (Switch 2)** | Pokemon Pokopia (~8.2 GB), Zelda: Ocarina of Time (~25 GB) | Pure-Rust NUP TOC, SHA-256 verification, large >20 GiB streaming |

### Differential Testing Workflow

```bash
# 1. Baseline extraction via nstool
cargo run -p nxtract-cli --release -- extract \
  --nstool /path/to/nstool \
  --keys ~/Games/ROMs/Nintendo/prod.keys \
  -o /tmp/out-nstool \
  <input-files...>

# 2. Future native extraction (Phase 4+)
cargo run -p nxtract-cli --release -- extract \
  --backend native \
  --keys ~/Games/ROMs/Nintendo/prod.keys \
  -o /tmp/out-native \
  <input-files...>

# 3. Byte-for-byte SHA-256 comparison of every extracted file
cargo run -p nxtract-cli --release -- verify /tmp/out-nstool /tmp/out-native
```

---

## 8. Key Risks & Mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Subtle AES-XTS tweak / CTR-EX counter bug | Silent garbage output or unreadable headers | Known-answer synthetic vectors + differential `verify` against `nstool` on real ROMs |
| `BKTR` edge cases (unaligned reads spanning multiple relocation & subsection entries, virtual trailing bytes) | Corrupt patched RomFS files | Dedicated boundary tests for reads crossing relocation + subsection edges + full-game hash diffs vs `nstool` |
| High key generation titles (`master_key_12`+) | Missing key errors | Check `prod.keys` key generation early and derive missing `key_area_key_*`/`titlekek_*` from `master_key_XX` + `*_source` |
| Memory usage / OOM on corrupt headers | Crash or DoS | Checked casts, bounded table allocations, `MAX_DIR_DEPTH = 128`, cycle detection (matching `ncz.rs`/`nup.rs`) |
| Disk space during `.nsz`/`.xcz` extraction | Fails on large games | Initially keep NCZ decompression cleanup; later add seekable `NCZBLOCK` reader for zero temp `.nca` |
| License contamination | Legal conflict with MIT license | Never copy code from GPLv2 `hac2l`; follow Switchbrew specs + MIT `libpietendo` / ISC `hactool` concepts |
| `prod.keys` / `title.keys` leakage in logs or tests | Secret exposure | Redact key material in `Debug`/`Display`; never commit keys or real game hashes tied to copyrighted dumps |
| CI build regressions across Linux/macOS/Windows | Broken releases | Pure-Rust Tier 1 adds zero new crates; run `cargo test --workspace` on all 3 matrix OSes |

---

## 9. Decisions & Open Questions

1. **Personalized ticket RSA decryption (`rsa` crate) — *Open (recommended: optional Cargo feature)*:** Most shared `.nsp`/`.xci` dumps use *common* tickets (decrypted with `titlekek_XX` via AES, already built in). *Personalized* tickets are tied to one specific console and need both `eticket_rsa_keypair` from that console's `prod.keys` and the `rsa` crate. Keeping `rsa` behind an optional Cargo feature avoids extra build size/dependencies for everyone else.
2. **UI scope for Tier 2/3 formats — *Decided*:** Keep the GPUI desktop app focused on game package extraction (plus `NACP` title/version display), while `nxtract-cli` exposes low-level inspection/extraction for `NSO0`, `NRO0`, `INI1`, `KIP1`, `CERT`, `NPDM`, `NAX0`, and `SAVE`.
3. **Checkpoint compatibility — *Decided*:** Bump `STATE_VERSION` from `2` to `3` when switching to streaming native extraction (track completed target keys and temporary `.ncz` decompression paths when applicable).
