"""
Documented database & audit-anchor reset utility for local development.
Usage: python scripts/reset_db.py
"""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
TARGETS = [
    BASE_DIR / "data" / "honeypot.db",
    BASE_DIR / "data" / "audit_anchor.json",
    BASE_DIR / ".audit_anchor_backup.json",
]

if __name__ == "__main__":
    for p in TARGETS:
        if p.exists():
            p.unlink()
            print(f"Removed: {p}")
        else:
            print(f"Not present: {p}")
    print("Database and audit anchors reset cleanly. Restart the server to re-seed demo data.")
