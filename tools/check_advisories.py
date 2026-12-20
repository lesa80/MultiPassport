"""Check public package coordinates against OSV. Never upload source, lockfiles or credentials."""
import argparse
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
Coordinate = tuple[str, str, str]


def packages(root: Path) -> list[Coordinate]:
    inventory = json.loads((root / "licenses/inventory.json").read_text())
    result: set[Coordinate] = set()
    for dependency in inventory["android"]:
        name, version = dependency.rsplit(":", 1)
        result.add(("Maven", name, version))
    lock = json.loads((root / "web/package-lock.json").read_text())
    for name, data in lock["packages"].items():
        if name:
            if not data.get("resolved", "").startswith("https://registry.npmjs.org/"):
                raise ValueError("Review non-registry dependency")
            result.add(("npm", name.split("node_modules/")[-1], data["version"]))
    for module in ("go.mod", "macclient/capture/go.mod", "android/mobile/go.mod", "desktop/go.mod"):
        for line in (root / module).read_text().splitlines():
            match = re.fullmatch(r"(?:require\s+)?(\S+)\s+v(\d\S*)", line.split("//")[0].strip())
            if match and not match[1].startswith("multipassport.local/"):
                result.add(("Go", match[1], match[2]))
    version = inventory["go"]["Go runtime"]["version"].removeprefix("go")
    result.update(("Go", name, version) for name in ("stdlib", "toolchain"))
    if {entry[0] for entry in result} != {"npm", "Maven", "Go"}:
        raise ValueError("Missing dependency inventory")
    return sorted(result)


def query(batch: list[Coordinate]) -> list[dict]:
    payload = {"queries": [{"package": {"ecosystem": eco, "name": name}, "version": ver}
                           for eco, name, ver in batch]}
    request = Request("https://api.osv.dev/v1/querybatch", data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=30) as response:
                return json.load(response)["results"]
        except (URLError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
    raise RuntimeError("OSV unavailable")


def findings(batch: list[Coordinate], results: list[dict]) -> list[str]:
    if len(results) != len(batch):
        raise ValueError("Incomplete OSV response")
    alerts = []
    for (eco, name, version), item in zip(batch, results):
        if not isinstance(item, dict) or set(item) - {"vulns", "next_page_token"}:
            raise ValueError("Unexpected OSV response")
        if item.get("next_page_token"):
            raise ValueError("Incomplete OSV results, review manually")
        for issue in item.get("vulns", []):
            alerts.append(f"{eco} {name} {version} https://osv.dev/vulnerability/{issue['id']}")
    return alerts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="Check inventory only")
    args = parser.parse_args()
    items = packages(ROOT)
    print(f"Public dependencies and toolchain entries: {len(items)}")
    if not args.offline:
        alerts = []
        for start in range(0, len(items), 200):
            batch = items[start:start + 200]
            alerts.extend(findings(batch, query(batch)))
        for alert in alerts:
            print(alert)
        print(f"OSV advisory matches: {len(alerts)}")
        sys.exit(bool(alerts))
