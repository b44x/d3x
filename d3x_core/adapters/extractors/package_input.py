"""Validation and safe unpacking of .apk / .xapk inputs (zip-slip and zip-bomb aware)."""

from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from d3x_core.domain.errors import InvalidPackageError

ZIP_MAGIC = b"PK\x03\x04"
ALLOWED_SUFFIXES = (".apk", ".xapk", ".apks")
MAX_ENTRIES = 200_000
MAX_COMPRESSION_RATIO = 200


@dataclass(slots=True)
class PreparedPackage:
    original: Path
    base_apk: Path
    sha256: str
    size_bytes: int
    split_apks: list[str] = field(default_factory=list)
    native_libs: list[str] = field(default_factory=list)


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk):
            digest.update(block)
    return digest.hexdigest()


def validate_header(head: bytes, file_name: str) -> None:
    """Cheap pre-flight check usable on the first bytes of an upload stream."""
    if not file_name.lower().endswith(ALLOWED_SUFFIXES):
        raise InvalidPackageError(f"Unsupported file type: {file_name!r}. Expected .apk or .xapk")
    if not head.startswith(ZIP_MAGIC):
        raise InvalidPackageError("File is not a ZIP container (bad magic bytes); not a valid APK/XAPK")


def _check_archive(zf: zipfile.ZipFile, max_unpacked: int) -> list[zipfile.ZipInfo]:
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise InvalidPackageError(f"Archive has too many entries ({len(infos)})")
    total = 0
    for info in infos:
        total += info.file_size
        if (
            info.compress_size
            and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO
            and info.file_size > 50 << 20
        ):
            raise InvalidPackageError(f"Suspicious compression ratio for entry {info.filename!r} (zip bomb?)")
    if total > max_unpacked:
        raise InvalidPackageError(f"Archive expands to {total >> 20} MiB which exceeds the configured limit")
    return infos


def _safe_member_path(dest: Path, member: str) -> Path:
    pure = PurePosixPath(member)
    if pure.is_absolute() or ".." in pure.parts:
        raise InvalidPackageError(f"Unsafe path in archive: {member!r}")
    target = (dest / pure).resolve()
    if not target.is_relative_to(dest.resolve()):
        raise InvalidPackageError(f"Unsafe path in archive: {member!r}")
    return target


def _native_libs(zf: zipfile.ZipFile) -> list[str]:
    return sorted({n for n in zf.namelist() if n.startswith("lib/") and n.endswith(".so")})


def prepare_package(path: Path, workdir: Path, *, max_unpacked: int) -> PreparedPackage:
    """Validate ``path`` and return the base APK to decode (unpacking XAPK bundles)."""
    if not path.is_file():
        raise InvalidPackageError(f"File not found: {path}")
    with path.open("rb") as fh:
        validate_header(fh.read(4), path.name)

    sha = sha256_file(path)
    size = path.stat().st_size
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise InvalidPackageError(f"Corrupted ZIP container: {exc}") from exc

    with zf:
        names = set(zf.namelist())
        _check_archive(zf, max_unpacked)

        if "AndroidManifest.xml" in names:
            return PreparedPackage(path, path, sha, size, native_libs=_native_libs(zf))

        apks = sorted(n for n in names if n.endswith(".apk") and "/" not in n.strip("/"))
        if not apks:
            raise InvalidPackageError("Neither AndroidManifest.xml nor embedded APKs found; not an APK/XAPK")

        base_name = _pick_base_apk(zf, names, apks)
        bundle_dir = workdir / "bundle"
        bundle_dir.mkdir(parents=True, exist_ok=True)
        native: set[str] = set()
        for member in apks:
            target = _safe_member_path(bundle_dir, member)
            with zf.open(member) as src, target.open("wb") as dst:
                while block := src.read(1 << 20):
                    dst.write(block)
            try:
                with zipfile.ZipFile(target) as inner:
                    native.update(f"{member}:{lib}" for lib in _native_libs(inner))
            except zipfile.BadZipFile as exc:
                raise InvalidPackageError(f"Embedded APK {member!r} is corrupted") from exc

        base_apk = _safe_member_path(bundle_dir, base_name)
        with zipfile.ZipFile(base_apk) as inner:
            if "AndroidManifest.xml" not in inner.namelist():
                raise InvalidPackageError(f"Base APK {base_name!r} has no AndroidManifest.xml")

        return PreparedPackage(
            original=path,
            base_apk=base_apk,
            sha256=sha,
            size_bytes=size,
            split_apks=[a for a in apks if a != base_name],
            native_libs=sorted(native),
        )


def _pick_base_apk(zf: zipfile.ZipFile, names: set[str], apks: list[str]) -> str:
    if "manifest.json" in names:
        try:
            meta = json.loads(zf.read("manifest.json").decode("utf-8", errors="replace"))
            pkg = str(meta.get("package_name", ""))
            for split in meta.get("split_apks", []) or []:
                if split.get("id") == "base" and split.get("file") in apks:
                    return str(split["file"])
            if f"{pkg}.apk" in apks:
                return f"{pkg}.apk"
        except (ValueError, AttributeError):
            pass
    for candidate in ("base.apk", "base-master.apk"):
        if candidate in apks:
            return candidate
    non_config = [a for a in apks if not a.startswith(("config.", "split_config"))]
    pool = non_config or apks
    return max(pool, key=lambda n: zf.getinfo(n).file_size)
