#!/usr/bin/env python3
"""Read the single-source app version from the repository VERSION file.

VERSION has two lines: versionName (x.y.z) and versionCode (positive integer).
"""
import re
from pathlib import Path

NAME_RE = re.compile(r"^\d+\.\d+\.\d+$")
CODE_RE = re.compile(r"^[1-9]\d*$")


def read_version(root):
    root = Path(root)
    text = (root / "VERSION").read_text(encoding="utf-8")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if (len(lines) != 2 or not NAME_RE.fullmatch(lines[0])
            or not CODE_RE.fullmatch(lines[1])):
        raise ValueError(
            "VERSION must contain versionName (x.y.z) then versionCode "
            "(positive integer)")
    return lines[0], int(lines[1])


def apk_path(root, version_name=None):
    root = Path(root)
    if version_name is None:
        version_name, _ = read_version(root)
    return root / "dist" / ("RootMyGalaxy-S25-v%s.apk" % version_name)
