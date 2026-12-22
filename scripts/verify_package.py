"""
Standalone Evidence Package Verification Script.
Usage: python scripts/verify_package.py <path-to-exported-zip-or-dir>
"""
import hashlib
import json
import sys
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_package(target: Path) -> int:
    if not target.exists():
        print(f"[ERROR] Path not found: {target}")
        return 2

    files_data = {}
    if target.is_file() and target.suffix.lower() == ".zip":
        with zipfile.ZipFile(target, "r") as zf:
            for name in zf.namelist():
                files_data[name] = zf.read(name)
    elif target.is_dir():
        for p in target.iterdir():
            if p.is_file():
                files_data[p.name] = p.read_bytes()
    else:
        print("[ERROR] Target must be a .zip package or directory.")
        return 2

    if "manifest.json" not in files_data:
        print("[FAIL] manifest.json is missing from evidence package.")
        return 1

    manifest = json.loads(files_data["manifest.json"].decode("utf-8"))
    expected = manifest.get("files", {})
    tampered = []

    print(f"Verifying Evidence Package: {manifest.get('case_ref')} (Exported {manifest.get('export_time_utc')})")
    for fname, exp_hash in expected.items():
        if fname not in files_data:
            print(f"  [MISSING] {fname}")
            tampered.append(fname)
            continue
        actual = sha256_bytes(files_data[fname])
        if actual == exp_hash:
            print(f"  [OK]      {fname} ({actual[:16]}...)")
        else:
            print(f"  [TAMPERED] {fname} — expected {exp_hash[:16]}..., got {actual[:16]}...")
            tampered.append(fname)

    if tampered:
        print(f"\nRESULT: FAILED — {len(tampered)} file(s) failed integrity verification.")
        return 1

    print("\nRESULT: VERIFIED INTACT — All exported evidence files match SHA-256 manifest.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scripts/verify_package.py <package.zip | package_dir>")
        sys.exit(2)
    sys.exit(verify_package(Path(sys.argv[1])))
