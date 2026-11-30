#!/usr/bin/env python3
import argparse
import hashlib
import json
import shutil
from pathlib import Path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--roots", nargs="+", required=True)
    ap.add_argument("--sha256", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--report", required=True)
    args = ap.parse_args()

    target = args.sha256.lower()
    inventory = []
    matches = []
    for root_s in args.roots:
        root = Path(root_s)
        if not root.exists():
            inventory.append({"path": str(root), "error": "directory missing"})
            continue
        print("Scanning root:", root, "exists:", root.exists())
        for p in root.rglob("*"):
            if not p.is_file():
                continue
            try:
                size = p.stat().st_size
                if size > 30_000_000:
                    inventory.append({"path": str(p), "size": size, "sha256": "skipped-too-large", "pe_candidate": False})
                    continue
                h = hashlib.sha256()
                with p.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        h.update(chunk)
                digest = h.hexdigest()
                with p.open("rb") as stream:
                    magic = stream.read(2)
                row = {
                    "path": str(p),
                    "size": size,
                    "sha256": digest,
                    "pe_candidate": magic == b"MZ",
                }
                inventory.append(row)
                if digest == target:
                    matches.append(p)
            except OSError as exc:
                inventory.append({"path": str(p), "error": str(exc)})

    report = Path(args.report)
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    print("All extracted files:")
    for row in inventory:
        print(json.dumps(row, sort_keys=True))
    if len(matches) != 1:
        raise SystemExit(f"Expected exactly one executable with SHA-256 {target}; found {len(matches)}")
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(matches[0], out)
    actual = hashlib.sha256(out.read_bytes()).hexdigest()
    if actual != target:
        raise SystemExit("Copied source hash did not revalidate")
    print(f"Selected source: {matches[0]} -> {out}")
    print(f"Bytes: {out.stat().st_size}")
    print(f"SHA-256: {actual}")

if __name__ == "__main__":
    main()
