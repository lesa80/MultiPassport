"""Build Windows Preview release assets in a new directory. No local device files."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
EXE = ROOT / "build/windows-preview/MultiPassport.exe"
FILES = {"EXE": "MultiPassport.exe", "NOTICES": "NOTICES.txt", "README": "README.txt"}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_installer(output: Path) -> None:
    script = (HERE / "install.ps1.in").read_text(encoding="ascii")
    for key, name in FILES.items():
        token = f"@{key}@"
        if script.count(token) != 1:
            raise ValueError(token)
        script = script.replace(token, digest(output / name))
    (output / "Install-MultiPassport.ps1").write_bytes(script.replace("\n", "\r\n").encode("ascii"))
    names = [*FILES.values(), "Install-MultiPassport.ps1"]
    sums = "".join(f"{digest(output / name)}  {name}\n" for name in names)
    (output / "SHA256SUMS").write_bytes(sums.encode("ascii"))


def notices(toolchain: Path) -> str:
    env = dict(os.environ, GOOS="windows", GOARCH="amd64", CGO_ENABLED="1")

    def go(*args: str) -> str:
        return subprocess.check_output(["go", *args], cwd=HERE, text=True, env=env)

    dirs = {}
    for line in go("list", "-deps", "-f", "{{if .Module}}{{.Module.Path}} {{.Module.Dir}}{{end}}", ".").splitlines():
        if line.strip():
            name, path = line.split(" ", 1)
            dirs[name] = Path(path)
    modules = {}
    for line in go("version", "-m", str(EXE)).splitlines():
        if line.strip().startswith("dep\t"):
            _, name, version, *_ = line.split()
            if not name.startswith("multipassport.local/v2"):
                modules[name] = version
    if "fyne.io/fyne/v2" not in modules:
        raise ValueError("Expected Fyne desktop executable")
    texts = [(ROOT / name).read_text(encoding="utf-8") for name in ("LICENSE", "BRANDING.md")]

    def add(label: str, directory: Path, recursive: bool = False) -> None:
        candidates = directory.rglob("*") if recursive else directory.iterdir()
        files = sorted(p for p in candidates if p.is_file() and "testdata" not in p.parts
                       and p.name.lower().startswith(("license", "licence", "patents", "copying", "notice"))
                       and p.suffix.lower() in ("", ".txt", ".md"))
        if not files:
            raise ValueError(f"Missing license for {label}")
        texts.append(label)
        for path in files:
            texts.append(str(path.relative_to(directory)) + "\n" + path.read_text(encoding="utf-8"))

    add("Go runtime", Path(go("env", "GOROOT").strip()))
    add("LLVM-MinGW", toolchain)
    texts.append((HERE / "WINTUN-LICENSE.txt").read_text(encoding="utf-8"))
    for name, version in sorted(modules.items()):
        add(name + " " + version, dirs[name], True)
    return "\n\n".join(texts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-mingw", required=True, type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    license_text = notices(args.llvm_mingw)
    args.output.mkdir()
    shutil.copyfile(EXE, args.output / EXE.name)
    (args.output / "NOTICES.txt").write_bytes(license_text.encode())
    guide = (HERE / "README.md").read_text(encoding="utf-8").split("## Сборка")[0]
    (args.output / "README.txt").write_bytes(guide.replace("\n", "\r\n").encode("utf-8-sig"))
    make_installer(args.output)
