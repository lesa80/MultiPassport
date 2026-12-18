"""Check extracted client artifacts without executing the application or installing it."""
import argparse
import re
import struct
from pathlib import Path
from zipfile import ZipFile


def check_paths(data: bytes, name: str) -> None:
    if re.search(rb"/(?:Users|home)/[a-zA-Z0-9_.-]+/(?:[a-zA-Z0-9_.-]+/)", data):
        raise ValueError(f"Review local build path in {name}")


def check_elf(data: bytes, name: str) -> None:
    # ELF64 little-endian, EM_AARCH64. Check every load segment, not only the ZIP offset.
    if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", data, 18)[0] != 183:
        raise ValueError(f"Expected ARM64 ELF in {name}")
    start, = struct.unpack_from("<Q", data, 32)
    size, count = struct.unpack_from("<HH", data, 54)
    found = False
    for index in range(count):
        kind, _, offset, address, _, _, _, align = struct.unpack_from("<II6Q", data, start + index * size)
        if kind == 1:
            if align < 16384 or align & (align - 1) or (address - offset) % 16384:
                raise ValueError(f"Unsupported 16 KiB alignment in {name}")
            found = True
    if not found:
        raise ValueError(f"No load segments in {name}")


def check_unsigned_apk(path: Path, apk: ZipFile) -> None:
    # Reject even damaged prior signatures. A failed signature check alone is insufficient.
    if any(re.fullmatch(r"META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|DSA|EC))", name, re.I)
           for name in apk.namelist()):
        raise ValueError("Unexpected JAR signature metadata")
    # https://source.android.com/docs/security/features/apksigning/v2
    with path.open("rb") as raw:
        raw.seek(apk.start_dir - 16)
        if raw.read(16) == b"APK Sig Block 42":
            raise ValueError("Unexpected APK signing block")


def check_client(path: Path, *, unsigned: bool = False) -> None:
    if path.is_dir() and not unsigned:
        for item in path.rglob("*"):
            if item.is_symlink():
                raise ValueError(f"Unexpected symlink in {item.name}")
            if item.is_file():
                check_paths(item.read_bytes(), item.name)
        return
    with ZipFile(path) as apk:
        if len(set(apk.namelist())) != len(apk.namelist()):
            raise ValueError("Duplicate ZIP entries")
        if unsigned:
            check_unsigned_apk(path, apk)
        if "lib/arm64-v8a/libgojni.so" not in apk.namelist():
            raise ValueError("Missing Go library")
        for item in apk.infolist():
            data = apk.read(item)
            check_paths(data, item.filename)
            if item.filename.endswith(".so"):
                check_elf(data, item.filename)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--unsigned", action="store_true")
    args = parser.parse_args()
    check_client(args.path, unsigned=args.unsigned)
