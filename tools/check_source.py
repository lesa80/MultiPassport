"""Check exactly the staged snapshot, without reading local build outputs or credentials."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED
import argparse
import re
import subprocess

from check_docs import check_docs

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = "android/gradle/wrapper/gradle-wrapper.jar"
# https://gradle.org/release-checksums/ (Gradle 8.11.1)
WRAPPER_SHA = "2db75c40782f5e8ba1fc278a5574bab070adccb2d21ca5a6e5ed840888448046"
DIST_SHA = "f397b287023acdba1e9f6fc5ea72d22dd63669d59ed4a289a29b1a76eee151c6"
REVIEWED_IMAGES = {
    "docs/images/clients.png": "3505f97ba7d848d0f79269e69d64c706db7cf6f7e90f48983efdfe04d7aa0b47",
    "docs/images/console.png": "b6ac8457ff249e0347ca9edc4f9c2eb870198486339468423133e03b126bf0a6",
}
SECRET = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|"
    rb"MP2\.[\w-]+\.[\w-]{43}\.[\w-]{32,}"
)


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=ROOT)


def checked_files() -> dict[str, tuple[int, bytes]]:
    git("diff", "--cached", "--check")
    files = {}
    for entry in git("ls-files", "--stage", "-z").split(b"\0"):
        if not entry:
            continue
        meta, name = entry.decode().split("\t", 1)
        mode, _, stage = meta.split()
        if mode not in ("100644", "100755") or stage != "0":
            raise ValueError(f"Unsupported index entry: {name!r}")
        files[name] = (int(mode, 8), b"")
    # Check the staged ignore rules even if someone staged a file with git add -f.
    with TemporaryDirectory() as tmp:
        export = Path(tmp)
        git("checkout-index", "--all", "--prefix=" + tmp + "/")
        ignored = git("--work-tree=" + tmp, "ls-files", "-ci", "--exclude-per-directory=.gitignore", "-z")
        if ignored:
            first = ignored.split(b"\0", 1)[0]
            raise ValueError(f"Ignored path in index: {first!r}")
        for name, (mode, _) in files.items():
            data = (export / name).read_bytes()
            if name == WRAPPER:
                if sha256(data).hexdigest() != WRAPPER_SHA:
                    raise ValueError("Unexpected Gradle wrapper")
            elif name in REVIEWED_IMAGES:
                if sha256(data).hexdigest() != REVIEWED_IMAGES[name]:
                    raise ValueError(f"Review changed documentation image: {name}")
            elif b"\0" in data or SECRET.search(data):
                raise ValueError(f"Review binary or credential in {name!r}")
            files[name] = mode, data
    for name in ("LICENSE", "BRANDING.md", "THIRD_PARTY.md", "licenses/inventory.json", "README.md", "README.ru.md", "SECURITY.md", WRAPPER):
        if name not in files:
            raise ValueError(f"Missing {name}")
    artwork = {p for p in files if p.endswith(".svg") or "/res/drawable/" in p}
    declared = set(re.findall(r"^- `([^`]+)`$", files["BRANDING.md"][1].decode(), re.MULTILINE))
    if not artwork or declared != artwork:
        raise ValueError(f"Review artwork policy: {artwork ^ declared}")
    props = files[WRAPPER.removesuffix(".jar") + ".properties"][1].decode().splitlines()
    if [s for s in props if s.startswith("distributionSha256Sum")] != ["distributionSha256Sum=" + DIST_SHA]:
        raise ValueError("Unexpected Gradle distribution checksum")
    return files


def archive(target: Path, files: dict[str, tuple[int, bytes]]) -> None:
    with ZipFile(target, "x", compression=ZIP_DEFLATED) as out:
        for name, (mode, data) in sorted(files.items()):
            info = ZipInfo("multipassport/" + name)
            info.create_system = 3
            info.external_attr = mode << 16
            out.writestr(info, data, compress_type=ZIP_DEFLATED, compresslevel=9)
    with ZipFile(target) as check:
        for name, (mode, data) in files.items():
            item = check.getinfo("multipassport/" + name)
            if check.read(item) != data or item.external_attr >> 16 != mode:
                raise ValueError(f"Archive mismatch in {name!r}")
    print(sha256(target.read_bytes()).hexdigest(), target.name, sep="  ")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zip", type=Path, help="Create a new source ZIP from the checked index")
    args = parser.parse_args()
    entries = checked_files()
    links = check_docs(entries)
    print(f"Verified {len(entries)} staged files and {links} local documentation links")
    if args.zip:
        archive(args.zip, entries)
