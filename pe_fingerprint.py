import argparse
import hashlib
import json
import re
from pathlib import Path

import pefile

TOKEN = re.compile(rb"Electron/([0-9]+\.[0-9]+\.[0-9]+)\b")

def read_pe(path: str) -> dict:
    data = Path(path).read_bytes()
    image = pefile.PE(data=data, fast_load=True)
    try:
        code = next(section for section in image.sections if section.Name.rstrip(b"\0") == b".text")
        span = min(code.Misc_VirtualSize, code.SizeOfRawData)
        if span <= 0 or code.PointerToRawData + span > len(data):
            raise ValueError("Invalid .text bounds")
        hits = {}
        for match in TOKEN.finditer(data):
            rva = image.get_rva_from_offset(match.start())
            section = image.get_section_by_rva(rva)
            if section is not None and image.get_offset_from_rva(rva) == match.start():
                hits.setdefault(match.group(0).decode("ascii"), rva)
        marker, rva = next(iter(hits.items())) if len(hits) == 1 else (None, None)
        return dict(sha256=hashlib.sha256(data).hexdigest(),
                           text_sha256=hashlib.sha256(code.get_data(length=span)).hexdigest(),
                           rva=rva, version_string=marker)
    finally:
        image.close()

def compare_reference_hash(text_sha256: str, references: list[dict]) -> list[dict]:
    """Return all catalog entries with the same code-section hash."""
    return [entry for entry in references if entry["text_sha256"] == text_sha256]


def main():
    parser = argparse.ArgumentParser(description="Calculate PE and .text fingerprints.")
    parser.add_argument("sample", help="Path to a local PE file")
    parser.add_argument("--compare-references", action="store_true",
                        help="Include exact .text matches from the local catalog")
    args = parser.parse_args()
    try:
        observation = read_pe(args.sample)
    except (OSError, ValueError, StopIteration, pefile.PEFormatError) as error:
        parser.exit(2, f"PE analysis failed: {error or 'missing .text section'}\n")
    if args.compare_references:
        catalog = Path(__file__).with_name("references.json")
        try:
            references = json.loads(catalog.read_text(encoding="utf-8"))
            observation["reference_matches"] = compare_reference_hash(
                observation["text_sha256"], references
            )
        except (OSError, ValueError, TypeError, KeyError) as error:
            parser.exit(2, f"Reference catalog failed: {error}\n")
    print(json.dumps(observation, indent=2))


if __name__ == "__main__":
    main()
