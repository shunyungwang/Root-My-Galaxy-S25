#!/usr/bin/env python3
"""Small ELF64 helper: list undefined symbols of an aarch64 kernel module."""
import struct


def elf_undef_symbols(path):
    data = open(path, "rb").read()
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2:
        raise ValueError("not an ELF64 file: %s" % path)
    endian = "<" if data[5] == 1 else ">"
    shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
    shentsize, shnum = struct.unpack_from(endian + "HH", data, 0x3A)
    if shentsize < 64 or shoff + shentsize * shnum > len(data):
        raise ValueError("bad ELF section table: %s" % path)
    symtab = None
    for i in range(shnum):
        hdr = struct.unpack_from(endian + "IIQQQQIIQQ", data, shoff + i * shentsize)
        sh_type, sh_offset, sh_size, sh_link, sh_entsize = hdr[1], hdr[4], hdr[5], hdr[6], hdr[9]
        if sh_type == 2 and sh_entsize >= 24:
            symtab = (sh_offset, sh_size, sh_link, sh_entsize)
            break
    if symtab is None:
        raise ValueError("no symbol table (stripped module?): %s" % path)
    sym_off, sym_size, str_idx, entsize = symtab
    if str_idx >= shnum:
        raise ValueError("bad string table link: %s" % path)
    str_hdr = struct.unpack_from(endian + "IIQQQQIIQQ", data, shoff + str_idx * shentsize)
    str_off, str_size = str_hdr[4], str_hdr[5]
    strtab = data[str_off:str_off + str_size]
    names = set()
    for off in range(sym_off, sym_off + sym_size - entsize + 1, entsize):
        st_name, _info, _other, st_shndx = struct.unpack_from(endian + "IBBH", data, off)
        if st_shndx != 0 or st_name == 0:
            continue
        end = strtab.find(b"\x00", st_name)
        if end < 0:
            continue
        name = strtab[st_name:end].decode("utf-8", "replace")
        if name:
            names.add(name)
    return names
