"""Create and verify the sanitized Cached ATS public source export."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

EXCLUDED_PREFIXES = ("docs/agent-work/",)

PRIVATE_PATTERNS = (
    re.compile(r"[A-Za-z]:[\\/]+Users[\\/]", re.IGNORECASE),
    re.compile(r"(?:^|[\\/])AppData(?:[\\/]|$)", re.IGNORECASE),
    re.compile(r"(?:^|[\\/])\.codex(?:[\\/]|$)", re.IGNORECASE),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
)

MARKDOWN_LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)]+)\)")

# These files deliberately exercise redaction and hostile-input handling with
# synthetic credentials and host paths. A content hash binds each exception.
SYNTHETIC_FIXTURE_HASHES = {
    "tests/model/test_local_provider.py": (
        "532b645f229cd45033bbf83a3cbfdf37d98c41ea9235e82e406089a95c71ba1c"
    ),
    "tests/regression/test_m3b_run.py": (
        "90b9b7eb4c457ad3f43c469f7f0f71900b8d38dfe106719035e108f480b8de3f"
    ),
    "tests/schema/test_validation.py": (
        "f97501f6aabf60c983473da154e096c2680e759ee6675cdd01639b46ab251096"
    ),
    "tests/tci/test_windows_native.py": (
        "15b3c2ed7948ab2f7bd70c4c1bd58b0c5330cb1ffffc73df2c41d6e2435bb360"
    ),
}


def _git(root: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", *arguments],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _scan_text(path: Path) -> list[str]:
    data = path.read_bytes()
    if b"\x00" in data:
        return []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return []
    return [pattern.pattern for pattern in PRIVATE_PATTERNS if pattern.search(text)]


def _check_markdown_links(root: Path) -> int:
    checked = 0
    missing: list[str] = []
    for document in sorted(root.rglob("*.md")):
        text = document.read_text(encoding="utf-8")
        for raw_target in MARKDOWN_LINK.findall(text):
            target = raw_target.strip().split(" ", 1)[0].strip("<>")
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            checked += 1
            relative_path = target.split("#", 1)[0]
            if relative_path and not (document.parent / relative_path).resolve().exists():
                missing.append(f"{document.relative_to(root).as_posix()} -> {target}")
    if missing:
        raise RuntimeError("export link check failed: " + "; ".join(missing))
    return checked


def create_export(destination: Path) -> dict[str, object]:
    root = Path(_git(Path.cwd(), "rev-parse", "--show-toplevel"))
    if _git(root, "status", "--porcelain"):
        raise RuntimeError("source checkout must be clean before export")

    destination = destination.resolve()
    if destination.exists():
        raise RuntimeError(f"destination already exists: {destination}")
    if destination == root or root in destination.parents:
        raise RuntimeError("destination must be outside the source checkout")

    commit = _git(root, "rev-parse", "HEAD")
    tree = _git(root, "show", "-s", "--format=%T", "HEAD")
    destination.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="cached-ats-public-export-") as temporary:
        archive = Path(temporary) / "source.tar"
        with archive.open("wb") as stream:
            subprocess.run(
                ["git", "archive", "--format=tar", "HEAD"],
                cwd=root,
                check=True,
                stdout=stream,
            )
        destination.mkdir()
        with tarfile.open(archive, "r") as source:
            source.extractall(destination, filter="data")

    files: list[dict[str, object]] = []
    private_matches: list[dict[str, object]] = []
    for path in sorted(item for item in destination.rglob("*") if item.is_file()):
        relative = path.relative_to(destination).as_posix()
        if any(relative == prefix or relative.startswith(prefix) for prefix in EXCLUDED_PREFIXES):
            raise RuntimeError(f"excluded path survived export: {relative}")
        matches = _scan_text(path)
        if matches:
            allowed_hash = SYNTHETIC_FIXTURE_HASHES.get(relative)
            if allowed_hash is None or _sha256(path) != allowed_hash:
                private_matches.append({"path": relative, "patterns": matches})
        files.append(
            {
                "path": relative,
                "bytes": path.stat().st_size,
                "sha256": _sha256(path),
            }
        )

    if private_matches:
        raise RuntimeError(
            "private-pattern scan failed: "
            + json.dumps(private_matches, sort_keys=True, separators=(",", ":"))
        )

    markdown_links_checked = _check_markdown_links(destination)
    manifest: dict[str, object] = {
        "schema": "cached-ats-public-export-v1",
        "source_commit": commit,
        "source_tree": tree,
        "excluded_prefixes": list(EXCLUDED_PREFIXES),
        "file_count": len(files),
        "markdown_links_checked": markdown_links_checked,
        "files": files,
    }
    manifest_path = destination / "PUBLIC_EXPORT_MANIFEST.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {
        "status": "verified",
        "source_commit": commit,
        "source_tree": tree,
        "file_count": len(files),
        "markdown_links_checked": markdown_links_checked,
        "manifest_sha256": _sha256(manifest_path),
        "destination": str(destination),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    arguments = parser.parse_args()
    print(json.dumps(create_export(arguments.destination), sort_keys=True))


if __name__ == "__main__":
    main()
