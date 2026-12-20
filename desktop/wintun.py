"""Prepare the unmodified x64 Wintun redistributable from the official ZIP."""
import hashlib
import io
from pathlib import Path
import sys
import urllib.request
import zipfile

URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
SHA = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
base = Path(__file__).resolve().parent
if len(sys.argv) == 2:
    data = Path(sys.argv[1]).read_bytes()
else:
    with urllib.request.urlopen(URL, timeout=30) as response:
        data = response.read(800000)
if hashlib.sha256(data).hexdigest() != SHA:
    raise SystemExit("Unexpected Wintun archive. Check https://www.wintun.net/")
with zipfile.ZipFile(io.BytesIO(data)) as package:
    (base / "wintun.dll").write_bytes(package.read("wintun/bin/amd64/wintun.dll"))
    (base / "WINTUN-LICENSE.txt").write_bytes(package.read("wintun/LICENSE.txt"))
