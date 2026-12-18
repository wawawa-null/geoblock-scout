"""Full scout cycle: discover -> scan -> publish (bypass lists for RU).

Run from any directory: paths are resolved relative to this file.
The RU vantage host is read from $GEOSCOUT_RU_SSH or from the local
(git-ignored) ``.geoscout.env`` next to this script.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _load_local_env() -> None:
    if os.environ.get("GEOSCOUT_RU_SSH"):
        return
    env_file = ROOT / ".geoscout.env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def run() -> int:
    _load_local_env()
    if not os.environ.get("GEOSCOUT_RU_SSH"):
        print("GEOSCOUT_RU_SSH is not set: bypass verification needs a Russian host", file=sys.stderr)
        return 2
    out = ROOT / "out"
    print("--- Geoblock Scout: Smart DNS discovery & verification ---")
    subprocess.run(
        [
            sys.executable, "-m", "geoscout", "scan",
            "--config", str(ROOT / "config"),
            "--out", str(out),
            "--discover", "--max-resolvers", "100", "--workers", "32",
        ],
        check=True, cwd=ROOT,
    )
    subprocess.run(
        [
            sys.executable, "-m", "geoscout", "publish",
            "--config", str(ROOT / "config"),
            "--report", str(out / "report.json"),
            "--out", str(out),
        ],
        check=True, cwd=ROOT,
    )
    print("\nDone: out/doh.txt (smart DNS that open the services from RU)")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
