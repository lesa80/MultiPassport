"""Generate per-product notices offline from reviewed inputs, never from the network."""
import argparse
import hashlib
import json
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
LICENSES = ROOT / "licenses"
PRODUCTS = ("Linux", "macOS", "Android")


def require(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError("License review required: " + why)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def inventory() -> dict:
    data = json.loads((LICENSES / "inventory.json").read_text())
    for name, expected in data["inputs"].items():
        require(digest(ROOT / name) == expected, name)
    for name, expected in data["texts"].items():
        require(digest(LICENSES / name) == expected, name)
    lock = json.loads((ROOT / "web/package-lock.json").read_text())["packages"]
    for name, entry in data["web"].items():
        dep = lock["node_modules/" + name]
        require(entry["version"] == dep["version"] and entry["license"] == dep["license"], name)
    return data


def render(product: str, data: dict) -> str:
    groups = defaultdict(list)
    for module, info in data["go"].items():
        if product in info["targets"]:
            groups[info["text"]].append(module if module == "Go runtime" else module + " " + info["version"])
    groups["go-patents.txt"].append("Go patent grant")
    if product == "Linux":
        for name, info in data["web"].items():
            for file in info["texts"]:
                label = name + " " + info["version"]
                if file == "nayuki.txt":
                    label += " / QR Code Generator by Project Nayuki"
                if name == "lucide-react":
                    label += " / includes Feather"
                groups[file].append(label)
    if product == "Android":
        groups["Apache-2.0.txt"].extend(sorted(data["android"]))
    sections = ["MultiPassport · " + product, (ROOT / "LICENSE").read_text().strip(),
                (ROOT / "BRANDING.md").read_text().strip(), "Third-party software"]
    for filename, labels in sorted(groups.items()):
        require(filename in data["texts"] and bool(labels), filename)
        sections.append("\n".join(labels) + "\n\n" + (LICENSES / filename).read_text().strip())
    return "\n\n".join(sections) + "\n"


def check_binary(product: str, data: dict, files: list[Path]) -> None:
    actual = set()
    for path in files:
        lines = subprocess.check_output(["go", "version", "-m", path], text=True).splitlines()
        require(lines and ": go" in lines[0], str(path))
        for line in lines[1:]:
            parts = line.split()
            if parts and parts[0] == "dep" and not parts[1].startswith("multipassport.local/"):
                actual.add(tuple(parts[1:3]))
    expected = {(k, v["version"]) for k, v in data["go"].items()
                if k != "Go runtime" and product in v["targets"]}
    require(actual == expected, f"{product} Go modules {actual ^ expected}")


def verify(product: str, path: Path, text: str, data: dict) -> None:
    if product == "Android":
        with ZipFile(path) as apk, tempfile.TemporaryDirectory() as temp:
            require(apk.read("assets/NOTICES.txt") == text.encode(), "APK notices")
            require(not any(f.endswith(".ogg") for f in apk.namelist()), "unexpected audio")
            lib = Path(temp) / "libgojni.so"
            lib.write_bytes(apk.read("lib/arm64-v8a/libgojni.so"))
            check_binary(product, data, [lib])
    elif product == "macOS":
        require((path / "Contents/Resources/NOTICES.txt").read_bytes() == text.encode(), "macOS notices")
        check_binary(product, data, [path / "Contents/MacOS" / f for f in ("mpclient", "mpcapture")])
    else:
        check_binary(product, data, [path])
        js = (ROOT / "cmd/server/static/app.js").read_bytes()
        require(js in path.read_bytes() and b"Project Nayuki" in js and b"Feather" in js, "embedded panel")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("product", choices=PRODUCTS)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--output", type=Path)
    target.add_argument("--verify", type=Path)
    args = parser.parse_args()
    data = inventory()
    text = render(args.product, data)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(text.encode())
    else:
        verify(args.product, args.verify, text, data)


if __name__ == "__main__":
    main()
