"""
Standalone Evidence Package Verification Script.
Usage: python scripts/verify_package.py <path-to-exported-zip-or-dir>
"""
import hashlib
import hmac
import json
import os
import sys
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_auth_secret(explicit: str = "") -> str:
    if explicit:
        return explicit
    if os.getenv("AUTH_SECRET"):
        return os.environ["AUTH_SECRET"]
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("AUTH_SECRET=") and not line.startswith("#"):
                value = line.split("=", 1)[1].strip().strip('"').strip("'")
                if value:
                    return value
    secret_file = Path(__file__).resolve().parent.parent / "data" / "auth_secret"
    return secret_file.read_text(encoding="utf-8").strip() if secret_file.exists() else ""


def verify_package(target: Path, auth_secret: str = "") -> int:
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

    # Require manifest_hmac AND require AUTH_SECRET to verify it
    secret = _load_auth_secret(auth_secret)
    if not manifest.get("manifest_hmac"):
        print("[FAIL] manifest_hmac signature is missing from manifest.json.")
        return 1
    if not secret:
        print("[FAIL] AUTH_SECRET not found in environment or .env; cannot verify manifest signature.")
        return 1

    canonical = json.dumps(
        {
            "case_ref": manifest.get("case_ref"),
            "export_time_utc": manifest.get("export_time_utc"),
            "files": expected,
        },
        sort_keys=True,
    )
    expected_hmac = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(manifest["manifest_hmac"], expected_hmac):
        print("[FAIL] manifest_hmac signature verification failed!")
        return 1

    # Reject unlisted files present in the package
    for present_name in files_data:
        if present_name != "manifest.json" and present_name not in expected:
            print(f"  [UNLISTED] {present_name} is not in manifest.json")
            tampered.append(present_name)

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

    print("\nRESULT: VERIFIED INTACT — All exported evidence files and manifest signature verified.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scripts/verify_package.py <package.zip | package_dir>")
        sys.exit(2)
    sys.exit(verify_package(Path(sys.argv[1])))
