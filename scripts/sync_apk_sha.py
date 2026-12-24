#!/usr/bin/env python3
"""Update the APK SHA-256 line in README.md and README.zh-TW.md."""
import hashlib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rmg_version

ROOT = Path(__file__).resolve().parent.parent
READMES = [ROOT / "README.md", ROOT / "README.zh-TW.md"]
LINE = re.compile(r"^(SHA-256[:：]\s*`)([0-9a-f]{64})(`)$", re.M)


def main():
    apk = rmg_version.apk_path(ROOT)
    if not apk.is_file():
        raise SystemExit("missing APK: " + str(apk))
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    for readme in READMES:
        raw = readme.read_bytes()
        text = raw.decode("utf-8")
        if not LINE.search(text):
            raise SystemExit("SHA-256 line not found in " + readme.name)
        new, n = LINE.subn(lambda m: m.group(1) + digest + m.group(3), text)
        if n != 1:
            raise SystemExit("expected exactly one SHA-256 line in " + readme.name)
        if new != text:
            readme.write_bytes(new.encode("utf-8"))
            print(readme.name + ": updated")
        else:
            print(readme.name + ": unchanged")
    print("APK SHA-256: " + digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
