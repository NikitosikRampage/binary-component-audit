import json
from pathlib import Path

from fastmcp import FastMCP

ROOT = Path(__file__).resolve().parent
server = FastMCP("Binary Component Audit")


def load(name: str):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


@server.tool
def find_component(indicators: list[str]) -> dict:
    """Compare supplied version strings against the local signature catalog."""
    catalog = load("catalog.json")
    evidence = [text for text in indicators[:100] if any(m in text for m in catalog["markers"])]
    return {"ok": bool(evidence), "component": catalog["component"] if evidence else None, "matches": evidence}


@server.tool
def candidate_versions(component: str) -> dict:
    """Read published release fingerprints associated with one component."""
    catalog = load("catalog.json")
    if component.casefold() != catalog["component"].casefold():
        return {"ok": False, "error": "unknown_component"}
    return {"ok": True, "references": load("references.json"), "cves": [row["id"] for row in catalog["patches"]]}


@server.tool
def patch_metadata(cve: str) -> dict:
    """Return upstream advisory and release metadata for a cataloged CVE."""
    record = next((p for p in load("catalog.json")["patches"] if p["id"] == cve.upper()), None)
    if record is None:
        return {"ok": False, "error": "unknown_cve"}
    return {"ok": True, "patch": record}


if __name__ == "__main__":
    server.run(show_banner=False)
