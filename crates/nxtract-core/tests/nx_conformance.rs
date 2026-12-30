use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use nxtract_core::nx::{NxArchive, extract_nx};
use tempfile::TempDir;

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("nx")
}

#[test]
fn accept_fixtures_open_and_verify() {
    let accepted = [
        "minimal_valid.nx",
        "raw_only.nx",
        "nested_vfs.nx",
        "zstd_single.nx",
        "multi_block_file.nx",
        "shared_blocks.nx",
        "shared_snapshots.nx",
        "deleted_between_versions.nx",
        "multiple_programs.nx",
        "localized_metadata_icons.nx",
        "jpeg_icon.nx",
        "dlc_with_program.nx",
        "dlc_without_program.nx",
        "dlc_only_application.nx",
        "empty_files.nx",
        "appended_generation.nx",
        "interrupted_commit.nx",
        "lost_header_page_0.nx",
        "lost_header_page_1.nx",
        "same_application_id_cross_platform.nx",
        "source_resource_v103.nx",
        "native_external_base.nx",
    ];

    for name in accepted {
        let path = fixture_dir().join(name);
        let archive = NxArchive::open(&path)
            .unwrap_or_else(|e| panic!("Expected {name} to open, got error: {e}"));
        archive
            .verify_full()
            .unwrap_or_else(|e| panic!("Expected {name} to pass full verify, got error: {e}"));
    }
}

#[test]
fn reject_structural_fixtures() {
    let rejected = [
        "corrupted_manifest.nx",
        "corrupted_hot_index.nx",
        "corrupted_index_sha256.nx",
        "corrupted_integrity_table.nx",
        "truncated_archive.nx",
        "truncated_header_area.nx",
        "invalid_offsets.nx",
        "invalid_path.nx",
        "cyclic_directory.nx",
        "repeated_directory.nx",
        "repeated_file.nx",
        "unknown_mandatory_feature.nx",
        "unknown_optional_header_feature.nx",
        "slot_generation_conflict.nx",
        "damaged_both_slots.nx",
        "bad_header_page_padding_1.nx",
        "duplicate_application_key.nx",
        "duplicate_snapshot_identity.nx",
        "legacy_shared_header_page.nx",
        "invalid_language_subtag.nx",
    ];

    for name in rejected {
        let path = fixture_dir().join(name);
        let res = NxArchive::open(&path);
        assert!(
            res.is_err(),
            "Expected {name} to be rejected on open(), but it succeeded"
        );
    }
}

#[test]
fn reject_full_verify_fixtures() {
    let corrupted = ["corrupted_block_payload.nx", "corrupted_orphan_block.nx"];
    for name in corrupted {
        let path = fixture_dir().join(name);
        let archive = NxArchive::open(&path)
            .unwrap_or_else(|e| panic!("Expected {name} to mount structurally, got: {e}"));
        let res = archive.verify_full();
        assert!(
            res.is_err(),
            "Expected {name} to fail full verification, but it succeeded"
        );
    }
}

#[test]
fn source_resource_v03_detected() {
    let archive = NxArchive::open(&fixture_dir().join("source_resource_v103.nx")).unwrap();
    assert_eq!(archive.version(), (0, 3));
    assert!(!archive.source_resources().is_empty());
}

#[test]
fn native_dnca_archive_is_parsed_and_exefs_attempted() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    let cancelled = AtomicBool::new(false);
    let mut logs = Vec::new();
    let res = extract_nx(
        &fixture_dir().join("native_external_base.nx"),
        &out,
        true,
        &cancelled,
        &mut |l| logs.push(l),
        &mut |_| {},
    );
    // The synthetic fixture in Lichii (from older nxformat d0c45874) wrote name_len = 0xFFFFFFFF
    // on the root RomFS dir entry; confirm our pipeline gets past DNCA/CNMT/ExeFS and catches it.
    let err = res.expect_err("Expected malformed synthetic RomFS root name_len to be rejected");
    assert!(
        err.contains("RomFS dir entry name") && err.contains("4294967295"),
        "Unexpected error: {err}"
    );
    assert!(
        logs.iter().any(|l| l.contains("ExeFS:")),
        "Expected ExeFS extraction to run before RomFS validation; logs: {logs:?}"
    );
}

#[test]
fn extract_lichii_synthetic_if_present() {
    // Also exercise real Lichii tree fixtures if present in ~/Codes/Lichii.
    let Some(home) = dirs::home_dir() else {
        return;
    };
    for name in ["lichii_synthetic.nx", "standalone_update.nx"] {
        let path = home
            .join("Codes")
            .join("Lichii")
            .join("src")
            .join("tests")
            .join("core")
            .join("nx_fixtures")
            .join(name);
        if !path.is_file() {
            continue;
        }
        let archive =
            NxArchive::open(&path).unwrap_or_else(|e| panic!("Failed to open {name}: {e}"));
        archive
            .verify_full()
            .unwrap_or_else(|e| panic!("Failed full verify on {name}: {e}"));
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let cancelled = AtomicBool::new(false);
        extract_nx(&path, &out, true, &cancelled, &mut |_| {}, &mut |_| {})
            .unwrap_or_else(|e| panic!("Failed to extract {name}: {e}"));
        assert!(out.join("base").join("exefs").is_dir());
        assert!(out.join("base").join("romfs").is_dir());
        assert!(out.join("updates").is_dir());
        assert!(out.join("dlc").is_dir());
    }
}
