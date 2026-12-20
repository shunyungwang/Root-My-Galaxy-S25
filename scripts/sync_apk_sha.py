#!/usr/bin/env python3
"""Update the APK SHA-256 line in README.md and README.zh-TW.md."""
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APK = ROOT / "dist" / "RootMyGalaxy-S25-v2.0.0.apk"
READMES = [ROOT / "README.md", ROOT / "README.zh-TW.md"]
LINE = re.compile(r"^(SHA-256[:：]\s*`)([0-9a-f]{64})(`)$", re.M)


def main():
    if not APK.is_file():
        raise SystemExit("missing APK: " + str(APK))
    digest = hashlib.sha256(APK.read_bytes()).hexdigest()
    changed = False
    for readme in READMES:
        raw = readme.read_bytes()
        newline = "\r\n" if b"\r\n" in raw else "\n"
        text = raw.decode("utf-8")
        if not LINE.search(text):
            raise SystemExit("SHA-256 line not found in " + readme.name)
        new, n = LINE.subn(lambda m: m.group(1) + digest + m.group(3), text)
        if n != 1:
            raise SystemExit("expected exactly one SHA-256 line in " + readme.name)
        if new != text:
            readme.write_bytes(new.encode("utf-8"))
            changed = True
        print(("%s: updated" if new != text else "%s: unchanged") % readme.name)
    print("APK SHA-256: " + digest)
    return 0 if changed or True else 1


if __name__ == "__main__":
    sys.exit(main())
