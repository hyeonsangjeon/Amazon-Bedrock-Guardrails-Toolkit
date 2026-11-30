"""Tests for scripts/fetch_datasets.py SHA-256 verification, mirrors, import, and samples."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from scripts import fetch_datasets

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestSampleManifestVerification:
    def test_verify_mode_sample_passes_on_committed_datasets(self) -> None:
        manifest = fetch_datasets.load_manifest(fetch_datasets.DEFAULT_MANIFEST_PATH)
        assert "stage1_sample" in manifest["sample_datasets"]
        assert "stage2_sample" in manifest["sample_datasets"]
        assert "agentdojo_injection_sample" in manifest["sample_datasets"]

        for name, entry in manifest["sample_datasets"].items():
            res = fetch_datasets.verify_dataset(entry, root=REPO_ROOT, name=name, check_sha256=True)
            assert res.ok is True, f"{name} failed verification: {res.reason}"
            assert res.schema_ok is True
            assert res.actual_sha256 == entry["sha256"]

        rc = fetch_datasets.main(["verify", "--mode", "sample"])
        assert rc == 0


class TestFetchFromUrlLocalMirror:
    def test_fetch_from_file_mirror_succeeds_with_matching_sha256(self, tmp_path: Path) -> None:
        mirror_dir = tmp_path / "mirror"
        mirror_dir.mkdir()
        dest_root = tmp_path / "workspace"

        csv_bytes = "content,label\n정상 문장입니다,0\n테스트 유해 문장,1\n".encode()
        source_file = mirror_dir / "stage1_data.csv"
        source_file.write_bytes(csv_bytes)

        entry = {
            "path": "notebook/data/1.harmful_detection/stage1_data.csv",
            "format": "csv",
            "columns": ["content", "label"],
            "sha256": _sha256_bytes(csv_bytes),
        }

        dest = fetch_datasets.fetch_from_url(
            mirror_dir.as_uri(),
            "stage1",
            entry,
            dest_root=dest_root,
        )

        assert dest == dest_root / entry["path"]
        assert dest.is_file()
        assert dest.read_bytes() == csv_bytes
        # No leftover temporary files
        assert not list(dest.parent.glob("*.tmp"))

    def test_fetch_from_file_mirror_rejects_bad_sha256_and_cleans_up_temp_file(
        self, tmp_path: Path
    ) -> None:
        mirror_dir = tmp_path / "mirror"
        mirror_dir.mkdir()
        dest_root = tmp_path / "workspace"

        bad_csv_bytes = "content,label\n변조된 데이터,1\n".encode()
        (mirror_dir / "stage1_data.csv").write_bytes(bad_csv_bytes)

        entry = {
            "path": "notebook/data/1.harmful_detection/stage1_data.csv",
            "format": "csv",
            "columns": ["content", "label"],
            "sha256": "0" * 64,
        }

        # Pre-seed an existing destination file to verify atomic failure leaves it untouched
        existing_dest = dest_root / entry["path"]
        existing_dest.parent.mkdir(parents=True, exist_ok=True)
        original_sentinel = b"content,label\noriginal,0\n"
        existing_dest.write_bytes(original_sentinel)

        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            fetch_datasets.fetch_from_url(
                mirror_dir.as_uri(),
                "stage1",
                entry,
                dest_root=dest_root,
            )

        # Destination MUST remain completely untouched and ALL .tmp files cleaned up
        assert existing_dest.read_bytes() == original_sentinel
        leftover_tmps = list(existing_dest.parent.glob("*.tmp")) + list(
            existing_dest.parent.glob(".*.tmp")
        )
        assert leftover_tmps == []

    def test_validate_base_url_rejects_unsupported_scheme(self) -> None:
        with pytest.raises(ValueError, match="Unsupported URL scheme"):
            fetch_datasets.validate_base_url("ftp://example.com/datasets")


class TestImportLocalCsv:
    def test_import_local_csv_validates_columns_and_sha256(self, tmp_path: Path) -> None:
        dest_root = tmp_path / "workspace"
        good_bytes = "content,label\n안녕하세요,0\n".encode()
        good_src = tmp_path / "good_stage1.csv"
        good_src.write_bytes(good_bytes)

        entry = {
            "path": "notebook/data/1.harmful_detection/stage1_data.csv",
            "format": "csv",
            "columns": ["content", "label"],
            "sha256": _sha256_bytes(good_bytes),
        }

        imported = fetch_datasets.import_local_csv(good_src, entry, dest_root=dest_root)
        assert imported.is_file()
        assert imported.read_bytes() == good_bytes

        # Corrupted CSV header rejected
        bad_header_src = tmp_path / "bad_header.csv"
        bad_header_src.write_text("wrong_col,label\nhello,0\n", encoding="utf-8")
        with pytest.raises(ValueError, match="header mismatch"):
            fetch_datasets.import_local_csv(bad_header_src, entry, dest_root=dest_root)

        # Valid header but wrong SHA-256 rejected unless skip_sha256=True
        wrong_hash_src = tmp_path / "wrong_hash.csv"
        wrong_hash_src.write_text("content,label\n다른 문장,1\n", encoding="utf-8")
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            fetch_datasets.import_local_csv(wrong_hash_src, entry, dest_root=dest_root)

        # Original destination remains untouched after failed import
        assert imported.read_bytes() == good_bytes

        # With skip_sha256=True, schema-valid revised export succeeds
        updated = fetch_datasets.import_local_csv(
            wrong_hash_src, entry, dest_root=dest_root, skip_sha256=True
        )
        assert updated.read_text(encoding="utf-8") == "content,label\n다른 문장,1\n"


class TestSampleCopyToNotebook:
    def test_sample_copy_to_notebook_into_isolated_tmp_path(self, tmp_path: Path) -> None:
        # Copy committed samples + manifest into isolated tmp_path so repo workspace stays clean
        isolated_samples = tmp_path / "datasets" / "samples"
        shutil.copytree(REPO_ROOT / "datasets" / "samples", isolated_samples)
        manifest_copy = tmp_path / "datasets" / "manifest.json"
        shutil.copy2(REPO_ROOT / "datasets" / "manifest.json", manifest_copy)

        rc = fetch_datasets.main(
            [
                "sample",
                "--copy-to-notebook",
                "--dest-root",
                str(tmp_path),
                "--manifest",
                str(manifest_copy),
            ]
        )
        assert rc == 0

        manifest = json.loads(manifest_copy.read_text(encoding="utf-8"))
        stage1_dest = tmp_path / manifest["full_datasets"]["stage1"]["path"]
        stage2_dest = tmp_path / manifest["full_datasets"]["stage2"]["path"]

        assert stage1_dest.is_file()
        assert stage2_dest.is_file()
        assert stage1_dest.read_bytes() == (isolated_samples / "stage1_sample.csv").read_bytes()
        assert stage2_dest.read_bytes() == (isolated_samples / "stage2_sample.csv").read_bytes()
