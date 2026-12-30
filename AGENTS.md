# AGENTS.md

NXtract: pure-Rust desktop GUI (`nxtract`, `src/`) and headless CLI (`crates/nxtract-cli`) that inspect and extract Nintendo Switch packages. Shared logic lives in `crates/nxtract-core`. No external tools such as `nstool`.

## Commands

```bash
cargo test --workspace --release      # same as CI
cargo build --workspace --release     # same as CI
cargo run --release -p nxtract-cli -- help
```

- Use `--release` when running extraction or `verify`; debug speed is not representative.
- Linux system packages and linker flags: see `.github/workflows/build.yml`.
- `personalized-tickets` (`nxtract-core` feature) is off by default, so the commands above do not build it.
- If `~/.forge/bin/forge` exists, `forge build`, `forge test` (both with `--workspace`) and `forge audit` also work.
- Code search: follow `.agents/rules/graphify.md`. If `graphify-out/graph.json` exists, query the graph before broad searches. Run `graphify update .` after changing code.

## Rules

- `nxtract-cli` must not depend on GPUI or a display server. Put shared logic in `nxtract-core`.
- Stream package data. Do not write intermediate `.nca`/`.ncz` files, add unbounded buffering, or block the GUI thread.
- Keep names self-explanatory. Do not shorten identifiers to cut lines.
- Keep UI labels and docs short and plain. `README.md` terms must match the UI labels in `src/`.
- Use Conventional Commits (`cliff.toml` builds the changelog from them).

## Gotchas

- **Log text drives GUI progress.** `src/worker.rs` (`detect_stage_from_log`, `detect_stage_from_progress`) matches strings emitted by `nxtract-core`. When changing a log or progress string, update and verify `worker.rs`. Metadata summary lines must stay in Stage 0.
- **Input batches** (`classify_inputs`): `.nsp`/`.nsz`/`.xci`/`.xcz` can be mixed and need `prod.keys`. `.nup` and `.nx` need no keys. Mixing format families is rejected. Updates need their base game; DLC can be extracted alone.
- **Output layouts differ** between Switch packages and `.nup`/`.nx`. Strict `nxformat pack-tree` rejects Switch output: it refuses `DLC/`, `extraction.json`, and `dlc/` next to root `exefs/`/`romfs/`.
- **Resume** (`extractor.rs`): `.nxtract-state.json` is versioned by `STATE_VERSION`. Work directories (`_nsp_work_*`) must pass `resolve_safe_work_dir`, which rejects symlinks and path traversal. Both are deleted on success.
- **Config:** portable `config.json` beside the binary wins over the OS config directory. Legacy `nsp-unpacker/config.json` is read-only fallback.

## Keys and game files

- Never print, log, embed, or commit key values from `prod.keys`, or game files.
- Never commit extracted game folders, `.xcz`/`.nup`/`.nx` files (not covered by `.gitignore`), `graphify-out/`, or `handoff.md`.
- After testing with real ROMs outside the repo, delete the extracted output.
- Watch RAM and swap during heavy builds or parallel tests.

## Release (only when asked)

1. Bump the version in `Cargo.toml` (`[workspace.package]`), `Cargo.lock`, `.github/scripts/nxtract.iss` (`MyAppVersion`) and `CHANGELOG.md`.
2. Commit on `main` as `chore(release): prepare vX.Y.Z`.
3. Create an annotated tag `vX.Y.Z`, then push `main` and the tag. `release.yml` publishes the release.
