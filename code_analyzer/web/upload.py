"""A source tree arrives as one uploaded archive: received to disk, unpacked safely, kept.

The page sends a .zip / .tar / .tar.gz / .tar.bz2 / .tar.xz as the request body (a folder the
user picks is packed into a tar by the page itself), and ``receive`` + ``unpack`` turn it into
``<home>/sources/<name>-<id>/``, the only place an evaluation created over HTTP may read.

Unpacking trusts nothing in the archive:

* a member whose path is absolute or climbs out with ``..`` refuses the whole archive;
* symlinks, hard links, devices and FIFOs are skipped and counted, never created;
* sizes are counted from the bytes actually written, not from what the headers declare, and
  the total, the entry count and the disk's free space are all capped;
* files get 0644 (0755 when the archive marked them executable), directories 0755.

A single top-level directory (ignoring macOS ``__MACOSX`` / ``.DS_Store`` litter) becomes the
source root, so ``project.zip`` holding ``project/...`` and one holding the files directly give
the same relative paths -- version diffs and carried build contexts depend on that.
"""
from __future__ import annotations

import hashlib
import lzma
import re
import shutil
import stat
import tarfile
import uuid
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from ..errors import UserError

MAX_UPLOAD = 4 * 1024 ** 3          # the archive as sent
MAX_UNPACKED = 16 * 1024 ** 3       # everything it unpacks to
MAX_ENTRIES = 300_000
KEEP_FREE = 1024 ** 3               # never fill the disk past this
CHUNK = 1024 * 1024
SUFFIXES = (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tbz2", ".txz", ".tar", ".zip")
LITTER = {"__MACOSX", ".DS_Store"}


@dataclass
class Unpacked:
    source: Path                     # the directory an evaluation scans
    root: Path                       # what was created (source, or its parent when one top dir was stripped)
    name: str                        # the evaluation name derived from the archive's file name
    archive_sha256: str
    archive_bytes: int
    files: int = 0
    bytes: int = 0
    skipped: dict[str, int] = field(default_factory=dict)

    def record(self, filename: str) -> dict[str, object]:
        return {"archive": filename, "sha256": self.archive_sha256, "archive_bytes": self.archive_bytes,
                "files": self.files, "bytes": self.bytes, "skipped": dict(self.skipped)}


def sources_root(home: Path) -> Path:
    return home / "sources"


def evaluation_name(filename: str) -> str:
    """What the evaluation id is built from: ASCII letters, digits, ``.``, ``_``, ``-`` only."""
    base = Path(filename.replace("\\", "/")).name
    lowered = base.lower()
    for suffix in SUFFIXES:
        if lowered.endswith(suffix):
            base = base[: -len(suffix)]
            break
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", base).strip(".-_")[:60]
    return slug or "upload"


def receive(stream: BinaryIO, length: int, directory: Path) -> tuple[Path, str]:
    """Copy exactly ``length`` bytes of the request body to a file under ``directory``; return it and its sha256."""
    if length <= 0:
        raise UserError("the upload is empty (no Content-Length)")
    if length > MAX_UPLOAD:
        raise UserError(f"the archive is {length / 1024 ** 3:.1f} GiB; the limit is {MAX_UPLOAD // 1024 ** 3} GiB")
    directory.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(directory).free < length + KEEP_FREE:
        raise UserError("not enough free disk space on the server for this archive")
    target = directory / f".incoming-{uuid.uuid4().hex}"
    digest = hashlib.sha256()
    left = length
    try:
        with open(target, "wb") as handle:
            while left:
                chunk = stream.read(min(CHUNK, left))
                if not chunk:
                    raise UserError("the upload was cut off before it finished")
                handle.write(chunk)
                digest.update(chunk)
                left -= len(chunk)
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return target, digest.hexdigest()


def unpack(archive: Path, filename: str, directory: Path, *, sha256: str) -> Unpacked:
    """Unpack ``archive`` into a fresh ``directory/<name>-<id>/``.  On any failure nothing is left behind."""
    name = evaluation_name(filename)
    root = directory / f"{name}-{uuid.uuid4().hex[:8]}"
    root.mkdir(parents=True)
    result = Unpacked(source=root, root=root, name=name, archive_sha256=sha256, archive_bytes=archive.stat().st_size)
    try:
        with open(archive, "rb") as handle:
            head = handle.read(262)
        if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
            _unzip(archive, root, result)
        elif _is_tar(archive, head):
            _untar(archive, root, result)
        else:
            raise UserError("not a supported archive: upload a .zip, .tar, .tar.gz, .tar.bz2 or .tar.xz")
        if result.files == 0:
            raise UserError("the archive holds no regular files")
        result.source = _single_top(root)
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return result


# -- formats -------------------------------------------------------------------------------
def _is_tar(archive: Path, head: bytes) -> bool:
    if head[:2] == b"\x1f\x8b" or head[:3] == b"BZh" or head[:6] == b"\xfd7zXZ\x00" or head[257:262] == b"ustar":
        return True
    try:
        return tarfile.is_tarfile(archive)
    except OSError:
        return False


def _unzip(archive: Path, root: Path, result: Unpacked) -> None:
    try:
        bundle = zipfile.ZipFile(archive)
    except zipfile.BadZipFile as error:
        raise UserError(f"the zip archive is damaged: {error}") from None
    with bundle:
        for info in bundle.infolist():
            mode = info.external_attr >> 16
            kind = stat.S_IFMT(mode) if mode else 0
            relative = _relative(info.filename)
            if relative is None:
                continue
            if info.is_dir():
                _directory(root, relative, result)
            elif kind and kind not in (stat.S_IFREG,):
                _skip(result, "symlink" if kind == stat.S_IFLNK else "special")
            else:
                if info.flag_bits & 0x1:
                    raise UserError("the zip archive is password-protected; upload it unencrypted")
                with bundle.open(info) as member:
                    _write(root, relative, member, bool(mode & 0o111), result)


def _untar(archive: Path, root: Path, result: Unpacked) -> None:
    try:
        bundle = tarfile.open(archive, mode="r:*")
    except (tarfile.TarError, EOFError, OSError) as error:
        raise UserError(f"the tar archive cannot be read: {error}") from None
    with bundle:
        try:
            for member in bundle:
                relative = _relative(member.name)
                if relative is None:
                    continue
                if member.isdir():
                    _directory(root, relative, result)
                elif member.isreg():
                    stream = bundle.extractfile(member)
                    if stream is None:
                        _skip(result, "special")
                        continue
                    with stream:
                        _write(root, relative, stream, bool(member.mode & 0o111), result)
                else:
                    _skip(result, "symlink" if member.issym() else "hardlink" if member.islnk() else "special")
        except (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError) as error:
            raise UserError(f"the tar archive is damaged: {error}") from None


# -- members -------------------------------------------------------------------------------
def _relative(name: str) -> PurePosixPath | None:
    """The member's path inside the tree; None for litter; refuses anything that could land outside."""
    cleaned = name.replace("\\", "/")
    if cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned) or "\x00" in cleaned:
        raise UserError(f"the archive contains an absolute path ({name!r}); refusing it")
    parts = [part for part in cleaned.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise UserError(f"the archive contains a path that climbs out ({name!r}); refusing it")
    if not parts or any(part in LITTER or part.startswith("._") for part in parts):
        return None
    return PurePosixPath(*parts)


def _count(result: Unpacked) -> None:
    if result.files + sum(result.skipped.values()) >= MAX_ENTRIES:
        raise UserError(f"the archive holds more than {MAX_ENTRIES} entries")


def _skip(result: Unpacked, why: str) -> None:
    _count(result)
    result.skipped[why] = result.skipped.get(why, 0) + 1


def _directory(root: Path, relative: PurePosixPath, result: Unpacked) -> None:
    path = root.joinpath(*relative.parts)
    if path.exists() and not path.is_dir():
        raise UserError(f"the archive uses {relative} as both a file and a directory")
    path.mkdir(mode=0o755, parents=True, exist_ok=True)


def _write(root: Path, relative: PurePosixPath, stream: BinaryIO, executable: bool, result: Unpacked) -> None:
    _count(result)
    path = root.joinpath(*relative.parts)
    if path.is_symlink() or path.is_dir():
        raise UserError(f"the archive uses {relative} as both a file and a directory")
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    budget = MAX_UNPACKED - result.bytes
    written = 0
    with open(path, "wb") as handle:
        while True:
            chunk = stream.read(CHUNK)
            if not chunk:
                break
            written += len(chunk)
            if written > budget:
                raise UserError(f"the archive unpacks to more than {MAX_UNPACKED // 1024 ** 3} GiB")
            handle.write(chunk)
            if written % (256 * CHUNK) < len(chunk) and shutil.disk_usage(root).free < KEEP_FREE:
                raise UserError("the server's disk is nearly full; unpacking stopped")
    path.chmod(0o755 if executable else 0o644)
    result.files += 1
    result.bytes += written


def _single_top(root: Path) -> Path:
    entries = list(root.iterdir())
    if len(entries) == 1 and entries[0].is_dir() and not entries[0].is_symlink():
        return entries[0]
    return root
