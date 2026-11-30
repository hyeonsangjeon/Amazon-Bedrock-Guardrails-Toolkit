#!/usr/bin/env python3
"""Pure-stdlib CLI for verifying, fetching, importing, and restoring Guardrails datasets.

Manages lightweight offline/CI sample datasets under ``datasets/samples/`` and
on-demand retrieval of the 63.5 MB AI Hub #71833 CSV datasets decoupled from git HEAD.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST_PATH = REPO_ROOT / "datasets" / "manifest.json"
ENV_BASE_URL = "GUARDRAIL_DATASET_BASE_URL"
ALLOWED_URL_SCHEMES = frozenset({"https", "http", "file"})
CHUNK_SIZE = 1024 * 1024


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of verifying a single dataset entry against its manifest specification."""

    name: str
    path: Path
    ok: bool
    reason: str
    actual_sha256: str | None = None
    expected_sha256: str | None = None
    actual_bytes: int | None = None
    expected_bytes: int | None = None
    schema_ok: bool = False

    def __bool__(self) -> bool:
        return self.ok


def compute_sha256(path: Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Stream-compute and return the lowercase hex SHA-256 digest of ``path``."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest(manifest_path: Path = DEFAULT_MANIFEST_PATH) -> dict[str, Any]:
    """Load and validate the JSON dataset manifest."""
    path = Path(manifest_path)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset manifest not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "full_datasets" not in data or "sample_datasets" not in data:
        raise ValueError(f"Invalid dataset manifest structure in {path}")
    return data


def validate_dataset_schema(path: Path, entry: dict[str, Any]) -> tuple[bool, str]:
    """Validate CSV header columns or JSONL record keys against a manifest entry."""
    fmt = entry.get("format")
    if fmt is None:
        if "columns" in entry:
            fmt = "csv"
        elif "schema" in entry:
            fmt = "jsonl"

    if fmt == "csv":
        expected_columns = entry.get("columns")
        if not expected_columns:
            return True, "no column schema declared"
        try:
            with path.open("r", encoding="utf-8-sig", newline="") as handle:
                reader = csv.reader(handle)
                header = next(reader, None)
        except (OSError, UnicodeDecodeError, csv.Error) as exc:
            return False, f"failed to read CSV header: {exc}"
        if header is None:
            return False, "CSV file is empty"
        if header != list(expected_columns):
            return False, f"CSV header mismatch: expected {expected_columns}, got {header}"
        return True, "csv schema ok"

    if fmt == "jsonl":
        required_keys = set(entry.get("schema", []))
        try:
            with path.open("r", encoding="utf-8") as handle:
                line_count = 0
                for lineno, raw_line in enumerate(handle, start=1):
                    line = raw_line.strip()
                    if not line:
                        continue
                    line_count += 1
                    obj = json.loads(line)
                    if not isinstance(obj, dict):
                        return False, f"JSONL line {lineno} is not a JSON object"
                    missing = sorted(required_keys - set(obj.keys()))
                    if missing:
                        return False, f"JSONL line {lineno} missing required keys: {missing}"
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return False, f"failed to parse JSONL: {exc}"
        if line_count == 0:
            return False, "JSONL file contains no records"
        return True, "jsonl schema ok"

    return True, "no schema check applicable"


def verify_dataset(
    entry: dict[str, Any],
    root: Path = REPO_ROOT,
    *,
    name: str = "",
    check_sha256: bool = True,
) -> VerificationResult:
    """Verify file existence, schema, and optional SHA-256 digest for a manifest entry."""
    rel_path = entry["path"]
    target_path = Path(root) / rel_path
    expected_sha256 = entry.get("sha256")
    expected_bytes = entry.get("bytes")
    label = name or rel_path

    if not target_path.is_file():
        return VerificationResult(
            name=label,
            path=target_path,
            ok=False,
            reason=f"file not found: {target_path}",
            expected_sha256=expected_sha256,
            expected_bytes=expected_bytes,
            schema_ok=False,
        )

    actual_bytes = target_path.stat().st_size
    schema_ok, schema_msg = validate_dataset_schema(target_path, entry)
    if not schema_ok:
        return VerificationResult(
            name=label,
            path=target_path,
            ok=False,
            reason=schema_msg,
            expected_sha256=expected_sha256,
            actual_bytes=actual_bytes,
            expected_bytes=expected_bytes,
            schema_ok=False,
        )

    actual_sha256 = compute_sha256(target_path) if check_sha256 else None
    if check_sha256:
        if not expected_sha256:
            return VerificationResult(
                name=label,
                path=target_path,
                ok=False,
                reason=f"Manifest entry for {label} is missing required sha256 digest",
                actual_sha256=actual_sha256,
                expected_sha256=None,
                actual_bytes=actual_bytes,
                expected_bytes=expected_bytes,
                schema_ok=True,
            )
        if actual_sha256 != expected_sha256:
            return VerificationResult(
                name=label,
                path=target_path,
                ok=False,
                reason=(
                    f"SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"
                ),
                actual_sha256=actual_sha256,
                expected_sha256=expected_sha256,
                actual_bytes=actual_bytes,
                expected_bytes=expected_bytes,
                schema_ok=True,
            )

    return VerificationResult(
        name=label,
        path=target_path,
        ok=True,
        reason="ok",
        actual_sha256=actual_sha256,
        expected_sha256=expected_sha256,
        actual_bytes=actual_bytes,
        expected_bytes=expected_bytes,
        schema_ok=True,
    )


def validate_base_url(base_url: str) -> str:
    """Validate that ``base_url`` uses an allowed URL scheme (https, http, or file)."""
    cleaned = base_url.strip()
    if not cleaned:
        raise ValueError("Base URL must not be empty.")
    parsed = urllib.parse.urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        allowed = ", ".join(sorted(ALLOWED_URL_SCHEMES))
        raise ValueError(
            f"Unsupported URL scheme {parsed.scheme!r} in {cleaned!r}; allowed: {allowed}."
        )
    if scheme in {"http", "https"} and not parsed.netloc:
        raise ValueError(f"URL {cleaned!r} is missing a network host.")
    if scheme == "file" and not parsed.path:
        raise ValueError(f"File URL {cleaned!r} is missing a filesystem path.")
    return cleaned


def _candidate_urls(base_url: str, entry: dict[str, Any]) -> list[str]:
    """Build candidate download URLs supporting flat mirror and repo-relative layouts."""
    rel_path = entry["path"].lstrip("/")
    filename = Path(rel_path).name
    stripped = base_url.rstrip("/")
    if stripped.endswith(f"/{filename}") or stripped == filename:
        return [stripped]
    return [f"{stripped}/{filename}", f"{stripped}/{rel_path}"]


def _atomic_write_stream(
    dest_path: Path,
    stream_reader: Any,
    entry: dict[str, Any],
    *,
    check_sha256: bool = True,
) -> tuple[str, int]:
    """Stream bytes into a temp file beside ``dest_path``, verify integrity, then replace."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    digest = hashlib.sha256()
    total_bytes = 0
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=dest_path.parent,
            prefix=f".{dest_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            while True:
                chunk = stream_reader.read(CHUNK_SIZE)
                if not chunk:
                    break
                tmp_file.write(chunk)
                digest.update(chunk)
                total_bytes += len(chunk)

        actual_sha256 = digest.hexdigest()
        expected_sha256 = entry.get("sha256")
        if check_sha256:
            if not expected_sha256:
                raise ValueError(
                    f"Manifest entry for {dest_path.name} is missing required sha256 digest."
                )
            if actual_sha256 != expected_sha256:
                raise ValueError(
                    f"SHA-256 mismatch for {dest_path.name}: "
                    f"expected {expected_sha256}, got {actual_sha256}"
                )

        schema_ok, schema_msg = validate_dataset_schema(tmp_path, entry)
        if not schema_ok:
            raise ValueError(f"Schema validation failed for {dest_path.name}: {schema_msg}")

        os.replace(tmp_path, dest_path)
        tmp_path = None
        return actual_sha256, total_bytes
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTP/HTTPS redirects only to http:// or https:// targets (never file:// or ftp://)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"Blocked unsafe redirect target: {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_from_url(
    base_url: str,
    dataset_name: str,
    entry: dict[str, Any],
    dest_root: Path = REPO_ROOT,
    *,
    timeout: float = 60.0,
) -> Path:
    """Download a dataset from ``base_url``, verifying SHA-256 and schema before replacing."""
    validated_base = validate_base_url(base_url)
    dest_path = Path(dest_root) / entry["path"]
    candidates = _candidate_urls(validated_base, entry)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    last_error: Exception | None = None

    for idx, url in enumerate(candidates):
        try:
            request = urllib.request.Request(
                url,
                headers={"User-Agent": "bedrock-guardrails-toolkit-dataset-fetcher/2.0"},
            )
            with opener.open(request, timeout=timeout) as response:
                _atomic_write_stream(dest_path, response, entry, check_sha256=True)
            return dest_path
        except ValueError:
            raise
        except (urllib.error.HTTPError, urllib.error.URLError) as exc:
            last_error = exc
            is_not_found = (
                isinstance(exc, urllib.error.HTTPError) and exc.code == 404
            ) or isinstance(getattr(exc, "reason", None), FileNotFoundError)
            if is_not_found and idx + 1 < len(candidates):
                continue
            break

    raise RuntimeError(
        f"Failed to fetch dataset {dataset_name!r} from {validated_base!r}: {last_error}"
    ) from last_error


def import_local_csv(
    src_path: Path,
    entry: dict[str, Any],
    dest_root: Path = REPO_ROOT,
    *,
    skip_sha256: bool = False,
) -> Path:
    """Validate and atomically import a user-downloaded AI Hub CSV into ``dest_root``."""
    source = Path(src_path).expanduser()
    if not source.is_file():
        raise FileNotFoundError(f"Source CSV not found: {source}")

    schema_ok, schema_msg = validate_dataset_schema(source, entry)
    if not schema_ok:
        raise ValueError(f"Invalid CSV schema in {source}: {schema_msg}")

    expected_sha256 = entry.get("sha256")
    if not skip_sha256 and expected_sha256:
        actual_sha256 = compute_sha256(source)
        if actual_sha256 != expected_sha256:
            raise ValueError(
                f"SHA-256 mismatch for {source}: expected {expected_sha256}, got {actual_sha256}. "
                "Re-run with --skip-sha256 if importing a revised AI Hub export."
            )

    dest_path = Path(dest_root) / entry["path"]
    if dest_path.exists() and source.resolve() == dest_path.resolve():
        return dest_path

    with source.open("rb") as handle:
        _atomic_write_stream(dest_path, handle, entry, check_sha256=not skip_sha256)
    return dest_path


def restore_from_git(
    entry: dict[str, Any],
    dest_root: Path = REPO_ROOT,
    *,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Restore a decoupled dataset from local git history via ``git show`` and verify SHA-256."""
    commit = entry.get("git_restore_commit")
    if not commit:
        raise ValueError(f"Manifest entry {entry.get('path')!r} has no git_restore_commit.")

    rel_path = entry["path"]
    git_spec = f"{commit}:{rel_path}"
    dest_path = Path(dest_root) / rel_path
    dest_path.parent.mkdir(parents=True, exist_ok=True)

    tmp_path: Path | None = None
    digest = hashlib.sha256()
    try:
        proc = subprocess.Popen(
            ["git", "-C", str(repo_root), "show", git_spec],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc.stdout is None or proc.stderr is None:
            raise RuntimeError("Failed to capture git show subprocess streams.")

        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=dest_path.parent,
            prefix=f".{dest_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            while True:
                chunk = proc.stdout.read(CHUNK_SIZE)
                if not chunk:
                    break
                tmp_file.write(chunk)
                digest.update(chunk)

        stderr_bytes = proc.stderr.read()
        returncode = proc.wait()
        if returncode != 0:
            stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()
            raise RuntimeError(
                f"git show {git_spec} failed (exit {returncode}): {stderr_text}. "
                "If this is a shallow clone, run 'git fetch --unshallow' or use 'import'/'fetch'."
            )

        actual_sha256 = digest.hexdigest()
        expected_sha256 = entry.get("sha256")
        if expected_sha256 and actual_sha256 != expected_sha256:
            raise ValueError(
                f"SHA-256 mismatch after git restore of {rel_path}: "
                f"expected {expected_sha256}, got {actual_sha256}"
            )

        schema_ok, schema_msg = validate_dataset_schema(tmp_path, entry)
        if not schema_ok:
            raise ValueError(f"Schema validation failed for {rel_path}: {schema_msg}")

        os.replace(tmp_path, dest_path)
        tmp_path = None
        return dest_path
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def copy_samples_to_notebook(
    manifest: dict[str, Any],
    root: Path = REPO_ROOT,
) -> list[Path]:
    """Copy verified sample CSVs into ``notebook/data/`` for quick offline notebook runs."""
    copied: list[Path] = []
    mapping = [
        ("stage1_sample", "stage1"),
        ("stage2_sample", "stage2"),
    ]
    for sample_key, full_key in mapping:
        sample_entry = manifest["sample_datasets"][sample_key]
        full_entry = manifest["full_datasets"][full_key]
        result = verify_dataset(sample_entry, root=root, name=sample_key, check_sha256=True)
        if not result.ok:
            raise ValueError(f"Sample verification failed for {sample_key}: {result.reason}")

        dest_path = Path(root) / full_entry["path"]
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=dest_path.parent,
                prefix=f".{dest_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                with result.path.open("rb") as src_handle:
                    shutil.copyfileobj(src_handle, tmp_file, length=CHUNK_SIZE)
            os.replace(tmp_path, dest_path)
            tmp_path = None
            copied.append(dest_path)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
    return copied


def format_aihub_instructions(manifest: dict[str, Any]) -> str:
    """Return human-readable download and import instructions for AI Hub Dataset #71833."""
    s1 = manifest["full_datasets"]["stage1"]
    s2 = manifest["full_datasets"]["stage2"]
    return "\n".join(
        [
            "AI Hub Dataset #71833 Import Instructions",
            "=========================================",
            f"Dataset : {s1['source']}",
            f"URL     : {s1['source_url']}",
            f"License : {s1['license_note']}",
            "",
            "1. Sign in to AI Hub and request access to Dataset #71833.",
            "2. Prepare or locate the Stage 1 (binary) and Stage 2 (12-label) CSV files:",
            f"   - stage1 ({s1['rows']:,} rows, {s1['bytes']:,} bytes) SHA-256: {s1['sha256']}",
            f"   - stage2 ({s2['rows']:,} rows, {s2['bytes']:,} bytes) SHA-256: {s2['sha256']}",
            "3. Import and verify them with:",
            "   python scripts/fetch_datasets.py import \\",
            "     --stage1 /path/to/stage1_data.csv \\",
            "     --stage2 /path/to/stage2_data.csv",
            "   (Add --skip-sha256 if importing a revised AI Hub export with the same columns.)",
            "",
            "Offline / CI alternative (no AI Hub download required):",
            "   python scripts/fetch_datasets.py sample --copy-to-notebook",
        ]
    )


def _select_full_datasets(manifest: dict[str, Any], dataset: str) -> list[tuple[str, dict[str, Any]]]:
    full = manifest["full_datasets"]
    if dataset == "all":
        return list(full.items())
    if dataset not in full:
        raise ValueError(f"Unknown dataset {dataset!r}; expected one of: {', '.join(full)}, all")
    return [(dataset, full[dataset])]


def _cmd_verify(args: argparse.Namespace) -> int:
    manifest = load_manifest(Path(args.manifest))
    root = Path(args.root)
    targets: list[tuple[str, dict[str, Any]]] = []
    if args.mode in {"sample", "all"}:
        targets.extend(manifest["sample_datasets"].items())
    if args.mode in {"full", "all"}:
        targets.extend(manifest["full_datasets"].items())

    all_ok = True
    for name, entry in targets:
        result = verify_dataset(entry, root=root, name=name, check_sha256=True)
        status = "OK" if result.ok else "FAIL"
        detail = f"sha256={result.actual_sha256[:12]}..." if result.ok and result.actual_sha256 else result.reason
        print(f"[{status}] {name}: {result.path} ({detail})")
        if not result.ok:
            all_ok = False
    return 0 if all_ok else 1


def _cmd_fetch(args: argparse.Namespace) -> int:
    base_url = args.base_url or os.environ.get(ENV_BASE_URL, "")
    if not base_url:
        print(
            f"Error: provide --base-url or set {ENV_BASE_URL}.",
            file=sys.stderr,
        )
        return 1

    manifest = load_manifest(Path(args.manifest))
    dest_root = Path(args.dest_root)
    selected = _select_full_datasets(manifest, args.dataset)

    for name, entry in selected:
        try:
            dest = fetch_from_url(base_url, name, entry, dest_root=dest_root)
            print(f"[OK] fetched {name} -> {dest} (sha256={entry['sha256'][:12]}...)")
        except Exception as exc:
            print(f"[FAIL] {name}: {exc}", file=sys.stderr)
            return 1
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    manifest = load_manifest(Path(args.manifest))
    if not args.stage1 and not args.stage2:
        print(format_aihub_instructions(manifest))
        return 0

    dest_root = Path(args.dest_root)
    pairs: list[tuple[str, str]] = []
    if args.stage1:
        pairs.append(("stage1", args.stage1))
    if args.stage2:
        pairs.append(("stage2", args.stage2))

    for key, src in pairs:
        entry = manifest["full_datasets"][key]
        try:
            dest = import_local_csv(
                Path(src),
                entry,
                dest_root=dest_root,
                skip_sha256=args.skip_sha256,
            )
            mode = "schema-only" if args.skip_sha256 else f"sha256={entry['sha256'][:12]}..."
            print(f"[OK] imported {key} -> {dest} ({mode})")
        except Exception as exc:
            print(f"[FAIL] {key}: {exc}", file=sys.stderr)
            return 1
    return 0


def _cmd_restore_git(args: argparse.Namespace) -> int:
    manifest = load_manifest(Path(args.manifest))
    dest_root = Path(args.dest_root)
    selected = _select_full_datasets(manifest, args.dataset)

    for name, entry in selected:
        try:
            dest = restore_from_git(entry, dest_root=dest_root, repo_root=REPO_ROOT)
            print(
                f"[OK] restored {name} from {entry['git_restore_commit'][:10]} -> {dest} "
                f"(sha256={entry['sha256'][:12]}...)"
            )
        except Exception as exc:
            print(f"[FAIL] {name}: {exc}", file=sys.stderr)
            return 1
    return 0


def _cmd_sample(args: argparse.Namespace) -> int:
    manifest = load_manifest(Path(args.manifest))
    root = Path(args.dest_root)
    all_ok = True
    for name, entry in manifest["sample_datasets"].items():
        result = verify_dataset(entry, root=root, name=name, check_sha256=True)
        status = "OK" if result.ok else "FAIL"
        detail = f"rows={entry.get('rows')}, sha256={result.actual_sha256[:12]}..." if result.ok and result.actual_sha256 else result.reason
        print(f"[{status}] {name}: {result.path} ({detail})")
        if not result.ok:
            all_ok = False
    if not all_ok:
        return 1

    if args.copy_to_notebook:
        copied = copy_samples_to_notebook(manifest, root=root)
        for dest in copied:
            print(f"[OK] copied sample -> {dest}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="fetch_datasets.py",
        description="Verify, fetch, import, or restore datasets defined in datasets/manifest.json.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_verify = subparsers.add_parser(
        "verify",
        help="Verify dataset existence, schema, and SHA-256 digests against manifest.json.",
    )
    p_verify.add_argument(
        "--mode",
        choices=("sample", "full", "all"),
        default="sample",
        help="Which dataset group to verify (default: sample).",
    )
    p_verify.add_argument(
        "--manifest",
        default=str(DEFAULT_MANIFEST_PATH),
        help="Path to datasets/manifest.json.",
    )
    p_verify.add_argument(
        "--root",
        default=str(REPO_ROOT),
        help="Repository root for resolving relative manifest paths.",
    )
    p_verify.set_defaults(func=_cmd_verify)

    p_fetch = subparsers.add_parser(
        "fetch",
        help="Stream-download full CSVs from an HTTP(S)/file mirror with SHA-256 verification.",
    )
    p_fetch.add_argument(
        "--base-url",
        default=None,
        help=f"Base mirror URL (https://, http://, or file://). Falls back to {ENV_BASE_URL}.",
    )
    p_fetch.add_argument(
        "--dataset",
        choices=("stage1", "stage2", "all"),
        default="all",
        help="Dataset to fetch (default: all).",
    )
    p_fetch.add_argument(
        "--dest-root",
        default=str(REPO_ROOT),
        help="Destination repository root.",
    )
    p_fetch.add_argument(
        "--manifest",
        default=str(DEFAULT_MANIFEST_PATH),
        help="Path to datasets/manifest.json.",
    )
    p_fetch.set_defaults(func=_cmd_fetch)

    p_import = subparsers.add_parser(
        "import",
        help="Import user-downloaded AI Hub #71833 CSVs with column and SHA-256 verification.",
    )
    p_import.add_argument("--stage1", default=None, help="Path to local stage1_data.csv.")
    p_import.add_argument("--stage2", default=None, help="Path to local stage2_data.csv.")
    p_import.add_argument(
        "--skip-sha256",
        action="store_true",
        help="Validate CSV headers only (for modified/updated AI Hub revisions).",
    )
    p_import.add_argument(
        "--dest-root",
        default=str(REPO_ROOT),
        help="Destination repository root.",
    )
    p_import.add_argument(
        "--manifest",
        default=str(DEFAULT_MANIFEST_PATH),
        help="Path to datasets/manifest.json.",
    )
    p_import.set_defaults(func=_cmd_import)

    p_restore = subparsers.add_parser(
        "restore-git",
        help="Restore full CSVs from local git history (requires non-shallow clone).",
    )
    p_restore.add_argument(
        "--dataset",
        choices=("stage1", "stage2", "all"),
        default="all",
        help="Dataset to restore from git history (default: all).",
    )
    p_restore.add_argument(
        "--dest-root",
        default=str(REPO_ROOT),
        help="Destination repository root.",
    )
    p_restore.add_argument(
        "--manifest",
        default=str(DEFAULT_MANIFEST_PATH),
        help="Path to datasets/manifest.json.",
    )
    p_restore.set_defaults(func=_cmd_restore_git)

    p_sample = subparsers.add_parser(
        "sample",
        help="Verify offline sample datasets and optionally copy CSV samples into notebook/data/.",
    )
    p_sample.add_argument(
        "--copy-to-notebook",
        action="store_true",
        help="Copy stage1_sample.csv and stage2_sample.csv into notebook/data/.",
    )
    p_sample.add_argument(
        "--dest-root",
        default=str(REPO_ROOT),
        help="Repository root.",
    )
    p_sample.add_argument(
        "--manifest",
        default=str(DEFAULT_MANIFEST_PATH),
        help="Path to datasets/manifest.json.",
    )
    p_sample.set_defaults(func=_cmd_sample)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for CLI execution."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
