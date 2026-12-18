"""Check local inline links and the current build labels from the staged files."""
import json
import posixpath
import re
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit


def headings(text: str) -> set[str]:
    # ATX headings as used in the project guides, including Cyrillic fragments.
    anchors = set()
    for heading in re.findall(r"^#{1,6}[ \t]+(.+)$", text, re.MULTILINE):
        base = re.sub(r"[^\w -]", "", heading.strip().lower()).replace(" ", "-")
        anchor = base
        n = 0
        while anchor in anchors:
            n += 1
            anchor = f"{base}-{n}"
        anchors.add(anchor)
    return anchors


def check_links(docs: dict[str, str], paths: set[str]) -> int:
    anchors = {path: headings(text) for path, text in docs.items()}
    folders = {str(folder) for p in paths for folder in PurePosixPath(p).parents}
    count = 0
    for path, text in docs.items():
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            url = urlsplit(target)
            if url.scheme or url.netloc:
                continue
            dest = posixpath.normpath(posixpath.join(posixpath.dirname(path), unquote(url.path))) if url.path else path
            if dest not in paths and dest not in folders:
                raise ValueError(f"{path}: missing link target {target}")
            if url.fragment and dest in anchors and unquote(url.fragment) not in anchors[dest]:
                raise ValueError(f"{path}: missing heading {target}")
            count += 1
    return count


def check_docs(files: dict[str, tuple[int, bytes]]) -> int:
    docs = {p: data.decode() for p, (_, data) in files.items() if p.endswith(".md")}
    mac = files["macclient/build.sh"][1].decode()
    android = files["android/app/build.gradle"][1].decode()

    def field(pattern: str, source: str) -> str:
        values = re.findall(pattern, source, re.MULTILINE)
        if len(values) != 1:
            raise ValueError(f"Expected one build field for {pattern!r}")
        return values[0]

    build = field(r"<key>CFBundleVersion</key><string>(\d+)</string>", mac)
    code = field(r"^\s*versionCode +(\d+)\s*$", android)
    version = field(r"^\s*versionName +'([^']+)'", android)
    server = json.loads(files["web/package.json"][1])["version"]
    expected = {
        "README.md": f"server {server}, macOS build {build} and Android build {code}.",
        "android/README.md": f"# MultiPassport для Android · {version} · сборка {code}\n",
        "macclient/README.md": f"Apple Silicon, сборка {build}.",
    }
    for path, label in expected.items():
        if label not in docs[path]:
            raise ValueError(f"{path}: expected current build label {label!r}")
    return check_links(docs, set(files))
