#!/usr/bin/env python3
"""Download and SHA-256-verify a prebuilt Sniff release binary for GitHub Actions."""

from __future__ import annotations

import argparse
import hashlib
import os
import stat
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

TARGET_MAP: dict[tuple[str, str], tuple[str, str, str]] = {
    ("Linux", "X64"): ("x86_64-unknown-linux-gnu", "tar.gz", "sniff"),
    ("Linux", "ARM64"): ("aarch64-unknown-linux-gnu", "tar.gz", "sniff"),
    ("macOS", "X64"): ("x86_64-apple-darwin", "tar.gz", "sniff"),
    ("macOS", "ARM64"): ("aarch64-apple-darwin", "tar.gz", "sniff"),
    ("Windows", "X64"): ("x86_64-pc-windows-msvc", "zip", "sniff.exe"),
    ("Windows", "ARM64"): ("aarch64-pc-windows-msvc", "zip", "sniff.exe"),
}


def resolve_target(runner_os: str, runner_arch: str) -> tuple[str, str, str] | None:
    return TARGET_MAP.get((runner_os, runner_arch))


def parse_sha256sums(text: str) -> dict[str, str]:
    sums: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, name = parts[0].lower(), parts[1].strip().lstrip("*")
        if len(digest) == 64:
            sums[Path(name).name] = digest
    return sums


def verify_and_extract(
    archive_path: Path,
    archive_name: str,
    sha256sums_text: str,
    exe_name: str,
    dest_path: Path,
) -> Path:
    sums = parse_sha256sums(sha256sums_text)
    expected = sums.get(archive_name)
    if not expected:
        raise ValueError(f"Checksum entry missing for {archive_name} in SHA256SUMS")

    actual = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    if actual != expected:
        raise ValueError(
            f"SHA-256 mismatch for {archive_name}: expected {expected}, got {actual}"
        )

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    extracted = False
    if archive_name.endswith(".tar.gz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                if member.isfile() and Path(member.name).name == exe_name:
                    src = tf.extractfile(member)
                    if src is None:
                        continue
                    dest_path.write_bytes(src.read())
                    extracted = True
                    break
    elif archive_name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if not info.is_dir() and Path(info.filename).name == exe_name:
                    dest_path.write_bytes(zf.read(info.filename))
                    extracted = True
                    break
    else:
        raise ValueError(f"Unsupported archive format: {archive_name}")

    if not extracted:
        raise ValueError(f"Executable {exe_name} not found inside {archive_name}")

    if os.name != "nt":
        mode = dest_path.stat().st_mode
        dest_path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return dest_path


def _fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "trysniff-action"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--runner-os", required=True)
    parser.add_argument("--runner-arch", required=True)
    parser.add_argument("--dest-dir", type=Path, required=True)
    parser.add_argument("--repo", default="trysniff/sniff")
    args = parser.parse_args()

    tag = args.tag.strip()
    if not tag.startswith("v"):
        print(f"Action ref '{tag}' is not a release tag; falling back to source build.", file=sys.stderr)
        return 10

    resolved = resolve_target(args.runner_os.strip(), args.runner_arch.strip())
    if resolved is None:
        print(
            f"No prebuilt target mapping for {args.runner_os}/{args.runner_arch}; falling back to source build.",
            file=sys.stderr,
        )
        return 10

    target, ext, exe_name = resolved
    archive_name = f"sniff-{tag}-{target}.{ext}"
    base_url = f"https://github.com/{args.repo}/releases/download/{tag}"

    try:
        sums_text = _fetch_bytes(f"{base_url}/SHA256SUMS").decode("utf-8")
        archive_bytes = _fetch_bytes(f"{base_url}/{archive_name}")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            print(
                f"Prebuilt asset {archive_name} not found on release {tag} (HTTP 404); falling back to source build.",
                file=sys.stderr,
            )
            return 10
        print(f"Failed downloading prebuilt binary ({exc.code}): {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Failed downloading prebuilt binary: {exc}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="sniff-dl-") as td:
        archive_path = Path(td) / archive_name
        archive_path.write_bytes(archive_bytes)
        dest_bin = args.dest_dir / exe_name
        verify_and_extract(archive_path, archive_name, sums_text, exe_name, dest_bin)

    print(str(dest_bin))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
