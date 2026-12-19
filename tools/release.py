"""Prepare or audit a server release locally. No network, Git or signing credentials."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "multipassport-server"
ARCHES = ("amd64", "arm64")


def version(tag: str) -> str:
    match = re.fullmatch(r"v(\d+\.\d+\.\d+)(?:-(rc|preview)\.([1-9]\d*))?", tag, re.ASCII)
    baseline = json.loads((ROOT / "web/package.json").read_text())["version"]
    if not match or match[1] != baseline:
        raise ValueError(f"Use v{baseline}, v{baseline}-preview.N or v{baseline}-rc.N")
    return baseline + (f"~{match[2]}{match[3]}" if match[2] else "")


def checksum(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def public_key(path: Path) -> str:
    # Only embed OpenSSL's canonical public representation in the shell heredoc.
    return subprocess.check_output(
        ["openssl", "rsa", "-pubin", "-in", str(path), "-pubout"], text=True,
        stderr=subprocess.DEVNULL).strip()


def notes(repo: str, tag: str, installer: str, key: str) -> str:
    url = f"https://github.com/{repo}"
    script = f"{url}/releases/download/{tag}/install.sh"

    def with_option(flag: str) -> str:
        return ("""(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; """
                f"""curl -qfsSL --proto '=https' --proto-redir '=https' '{script}' -o "$f"; """
                f"""echo "{installer}  $f" | sha256sum -c -; bash "$f" {flag})""")

    upgrade = f"""Уже установлен сервер rc.2 или новее? Выполните `multipassport update --check`, затем `multipassport update`. При первом обновлении включите помощник командой `multipassport enable-updates`. Для rc.1 используйте [инструкцию по обновлению DEB]({url}/blob/{tag}/docs/setup.ru.md#обновление-и-удаление).

Команды ниже предназначены для новой установки. По умолчанию помощники выключены. Если нужны системные маршруты или установка обновлений из панели, добавьте перед последней скобкой `--network` или `--updates` соответственно. Для обеих функций можно указать оба флага. Установка обновлений потребует отдельного подтверждения.
"""
    return f"""## MultiPassport Server {tag}
{upgrade}

Ubuntu и Pop!_OS от 22.04 · amd64 и arm64. Для первой установки в терминале нужны curl, ca-certificates, OpenSSL и sudo. Выполните одну команду под обычным пользователем.

**Рабочий стол · графический мастер**

```bash
{with_option("--desktop")}
```

**SSH · консольный мастер без графических компонентов**

```bash
{with_option("--headless")}
```

**Проверка без установки**

```bash
{with_option("--check")}
```

Для работы без адресных правил нужны клиенты macOS от сборки 36 и Android от сборки 16. Для более старых клиентов выберите совместимость в мастере.

На рабочем столе можно скачать подходящий DEB, проверить его, установить и открыть MultiPassport Server из меню приложений.

[Установка, проверка подписи и обновление]({url}/blob/{tag}/docs/setup.ru.md) · [Изменения]({url}/blob/{tag}/CHANGELOG.md)

SHA-256 файла release-public.pem · `{key}`

В этот выпуск входят пакеты сервера. Клиенты macOS и Android собираются отдельно.
"""


def prepare(repo: str, tag: str, key: Path, packages: Path, output: Path, *, staged: bool = False) -> None:
    deb_version = version(tag)
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_][A-Za-z0-9._-]*", repo):
        raise ValueError("Expected GitHub OWNER/REPOSITORY")
    prefix = f"{PACKAGE}_{tag[1:]}"
    pem = public_key(key)
    output.mkdir(parents=True, exist_ok=False)
    for arch in ARCHES:
        target = f"{prefix}_{arch}.deb"
        source = packages / (target if staged else f"{PACKAGE}_{deb_version}_{arch}.deb")
        for field, value in (("Package", PACKAGE), ("Version", deb_version), ("Architecture", arch)):
            actual = subprocess.check_output(["dpkg-deb", "-f", str(source), field], text=True).strip()
            if actual != value:
                raise ValueError(f"{source.name}: unexpected {field}")
        shutil.copyfile(source, output / target)
    installer = (ROOT / "deploy/install.sh.in").read_text()
    for field, value in {"REPO": repo, "TAG": tag, "ASSET_PREFIX": prefix, "DEB_VERSION": deb_version,
                         "PUBLIC_KEY": pem}.items():
        installer = installer.replace(f"@{field}@", value)
    (output / "install.sh").write_text(installer)
    (output / "release-public.pem").write_text(pem + "\n")
    sums = "".join(f"{checksum(path)}  {path.name}\n" for path in sorted(output.iterdir()))
    (output / "SHA256SUMS").write_text(sums)
    (output / "NOTES.md").write_text(notes(repo, tag, checksum(output / "install.sh"),
                                          checksum(output / "release-public.pem")))


def verify(repo: str, tag: str, key: Path, output: Path) -> None:
    if output.is_symlink() or any(p.is_symlink() or not p.is_file() for p in output.iterdir()):
        raise ValueError("Unexpected directory or symlink")
    with tempfile.TemporaryDirectory() as tmp:
        expected = Path(tmp) / "expected"
        prepare(repo, tag, key, output, expected, staged=True)
        if {p.name: checksum(p) for p in expected.iterdir()} != {p.name: checksum(p) for p in output.iterdir()}:
            raise ValueError("Unexpected or modified release files")


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=["version", "prepare", "verify"])
    cli.add_argument("tag")
    cli.add_argument("--repo")
    cli.add_argument("--public-key", type=Path)
    cli.add_argument("--packages", type=Path, default=ROOT / "build/deb")
    cli.add_argument("--output", type=Path, default=ROOT / "build/release")
    args = cli.parse_args()
    if args.action == "version":
        print(version(args.tag))
    elif not args.repo or not args.public_key:
        cli.error("--repo and --public-key are required")
    elif args.action == "prepare":
        prepare(args.repo, args.tag, args.public_key, args.packages, args.output)
    else:
        verify(args.repo, args.tag, args.public_key, args.output)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
