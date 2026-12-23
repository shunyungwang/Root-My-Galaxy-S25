#!/usr/bin/env python3
"""Check OneSU Manager v1.0 module version and official signing certificate.

Checks for a OneSU Kernelsu module:
  * do_get_info builds KSU version 32778 (so the manager shows 32778-6, not 16-6)
  * check_block compares the expected certificate size 0x358
  * the module contains package one.su.kernelsu
  * the module contains the official OneSU Manager v1.0 certificate SHA-256
  * the module does not contain the upstream Kbuild default certificate SHA-256

For a ksud binary, the embedded android15-6.6_kernelsu.ko is extracted from
the raw DEFLATE data and the same checks are run on it.
"""
import argparse
import struct
import sys
import zlib
from pathlib import Path

ONESU_PACKAGE = b"one.su.kernelsu"
OFFICIAL_CERT_SIZE = 0x358
OFFICIAL_CERT_SHA256 = (
    "bc0cca2c7592bccf4d6f1a382844160d2ad9e8c3eeda4090b50bdbeba0e52abc"
)
UPSTREAM_DEFAULT_CERT_SHA256 = (
    "14296df529682e1ada0a4a37f2cab5751f0951706051435394d597168f45dd8b"
)
EXPECTED_VERSION = 32778
EMBEDDED_MODULE_NAME = b"android15-6.6_kernelsu.ko"


def _parse_elf(data):
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not an ELF64 little-endian file")
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    if shentsize < 64 or shoff + shentsize * shnum > len(data):
        raise ValueError("bad ELF section table")
    sections = []
    for i in range(shnum):
        hdr = struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize)
        sections.append({
            "type": hdr[1], "addr": hdr[3], "offset": hdr[4], "size": hdr[5],
            "link": hdr[6], "entsize": hdr[9],
        })
    return sections


def _symbol_code(data, sections, name):
    target = name.encode("ascii")
    for sec in sections:
        if sec["type"] != 2 or sec["entsize"] < 24:
            continue
        link = sec["link"]
        if link >= len(sections):
            continue
        strsec = sections[link]
        strtab = data[strsec["offset"]:strsec["offset"] + strsec["size"]]
        end = sec["offset"] + sec["size"]
        for off in range(sec["offset"], end - sec["entsize"] + 1, sec["entsize"]):
            st_name, _info, _other, st_shndx, st_value, st_size = \
                struct.unpack_from("<IBBHQQ", data, off)
            if st_name == 0 or st_shndx == 0 or st_shndx >= len(sections):
                continue
            nul = strtab.find(b"\x00", st_name)
            if nul < 0 or strtab[st_name:nul] != target:
                continue
            sh = sections[st_shndx]
            if st_value < sh["addr"] or st_value - sh["addr"] >= sh["size"]:
                continue
            file_off = sh["offset"] + (st_value - sh["addr"])
            length = st_size if st_size else sh["size"] - (st_value - sh["addr"])
            if file_off + length > len(data):
                raise ValueError("symbol outside file: " + name)
            return data[file_off:file_off + length]
    raise ValueError("ELF symbol not found: " + name)


def _aarch64_constants(code):
    """Return constants built by 32-bit MOVZ/MOVK/MOVN and CMP/SUBS immediates."""
    values = set()
    regs = {}
    for off in range(0, len(code) - 3, 4):
        insn = struct.unpack_from("<I", code, off)[0]
        op = insn & 0x7F800000
        if op in (0x52800000, 0x72800000, 0x12800000):
            rd = insn & 0x1F
            imm16 = (insn >> 5) & 0xFFFF
            shift = ((insn >> 21) & 0x3) * 16
            if op == 0x52800000:          # MOVZ Wd, #imm16, LSL #shift
                val = (imm16 << shift) & 0xFFFFFFFF
            elif op == 0x72800000:        # MOVK Wd, #imm16, LSL #shift
                old = regs.get(rd, 0)
                val = ((old & ~(0xFFFF << shift)) | (imm16 << shift)) & 0xFFFFFFFF
            else:                          # MOVN Wd, #imm16, LSL #shift
                val = ~(imm16 << shift) & 0xFFFFFFFF
            regs[rd] = val
            values.add(val)
        elif op in (0x71000000, 0xF1000000):  # SUBS/CMP W/Xn, #imm12
            values.add((insn >> 10) & 0xFFF)
        elif (insn & 0x1F) != 31 and (insn & 0x0F000000) != 0:
            # Any other instruction that writes Rd invalidates tracked values.
            rd = insn & 0x1F
            regs.pop(rd, None)
    return values


def check_ko(data):
    """Return (version_errors, certificate_errors) for a kernelsu.ko image."""
    version_errors = []
    cert_errors = []
    try:
        sections = _parse_elf(data)
    except ValueError as exc:
        msg = "not a valid module ELF: %s" % exc
        return [msg], [msg]

    try:
        code = _symbol_code(data, sections, "do_get_info")
        if EXPECTED_VERSION not in _aarch64_constants(code):
            version_errors.append(
                "do_get_info does not build KSU version %d" % EXPECTED_VERSION)
    except ValueError as exc:
        version_errors.append(str(exc))

    if ONESU_PACKAGE not in data:
        cert_errors.append("package %s not found" % ONESU_PACKAGE.decode())
    if OFFICIAL_CERT_SHA256.encode("ascii") not in data:
        cert_errors.append(
            "official certificate SHA-256 %s not found" % OFFICIAL_CERT_SHA256)
    if UPSTREAM_DEFAULT_CERT_SHA256.encode("ascii") in data:
        cert_errors.append(
            "upstream default certificate SHA-256 %s is present"
            % UPSTREAM_DEFAULT_CERT_SHA256)
    try:
        code = _symbol_code(data, sections, "check_block")
        if OFFICIAL_CERT_SIZE not in _aarch64_constants(code):
            cert_errors.append(
                "check_block does not compare certificate size 0x%x"
                % OFFICIAL_CERT_SIZE)
    except ValueError as exc:
        cert_errors.append(str(exc))
    return version_errors, cert_errors


def extract_embedded_module(ksud_data):
    pos = ksud_data.find(EMBEDDED_MODULE_NAME)
    if pos < 0:
        raise ValueError("embedded module name %s not found"
                         % EMBEDDED_MODULE_NAME.decode())
    start = pos + len(EMBEDDED_MODULE_NAME)
    limit = min(len(ksud_data), start + 4096)
    for off in range(start, limit):
        try:
            dec = zlib.decompressobj(-15)
            out = dec.decompress(ksud_data[off:off + 2_000_000])
        except zlib.error:
            continue
        if (dec.eof and len(out) >= 64 and out[:4] == b"\x7fELF"
                and out[4] == 2 and out[5] == 1 and out[16] == 1):
            return out
    raise ValueError("could not extract raw DEFLATE module %s from ksud"
                     % EMBEDDED_MODULE_NAME.decode())


def check_ksud(data):
    """Return (version_errors, certificate_errors) for the embedded module."""
    try:
        ko = extract_embedded_module(data)
    except ValueError as exc:
        msg = str(exc)
        return [msg], [msg]
    return check_ko(ko)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("kind", choices=("module", "ksud"))
    ap.add_argument("path")
    args = ap.parse_args()
    data = Path(args.path).read_bytes()
    if args.kind == "module":
        version_errors, cert_errors = check_ko(data)
    else:
        version_errors, cert_errors = check_ksud(data)
    if version_errors or cert_errors:
        print("FAIL: OneSU %s check failed for %s" % (args.kind, args.path),
              file=sys.stderr)
        for err in version_errors + cert_errors:
            print("  - " + err, file=sys.stderr)
        return 1
    print("OK: OneSU %s %s: version %d, package one.su.kernelsu, "
          "certificate 0x%x %s"
          % (args.kind, args.path, EXPECTED_VERSION, OFFICIAL_CERT_SIZE,
             OFFICIAL_CERT_SHA256[:12]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
