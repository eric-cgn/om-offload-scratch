#!/usr/bin/env python3
"""Builds an Offload kernel module from kernels linked by arm-none-eabi-gcc.

Each argument before the last is ARCH=ELF, one build of the kernels for one architecture, and
the last argument is the module to write. The module holds one section for each build. Each
ELF has to be linked with kernels/kernel.ld and with -Wl,-q, so that it keeps its relocations.
Code and read-only data link at 0 and writable data at 20000000h. Every absolute address in
the image becomes a relocation, and the stored word becomes an offset into the part it points
to. docs/module-image.md describes the container, and docs/kernel-abi-tv6m.md describes the ARM
image that each section holds.
"""

import argparse
import struct
import sys

SIGNATURE = b"OMMD"
FORMAT_VERSION = 1
ABI_VERSION = 5
# The architectures whose sections hold an ARM image
ARM_ARCHES = ("tv6m", "tm33")
NAME_LEN = 28
DATA_BASE = 0x20000000
RECORD_BASE = 0x60000000

SHT_SYMTAB, SHT_NOBITS, SHT_REL, SHT_RELA = 2, 8, 9, 4
SHF_ALLOC = 2

R_ARM_NONE = 0
R_ARM_ABS32 = 2
R_ARM_TARGET1 = 38
# Relative relocations that need no change as long as both ends are in the same part
RELATIVE = {
    3: "R_ARM_REL32",
    10: "R_ARM_THM_CALL",
    11: "R_ARM_THM_PC8",
    30: "R_ARM_THM_JUMP24",
    42: "R_ARM_PREL31",
    51: "R_ARM_THM_JUMP19",
    53: "R_ARM_THM_ALU_PREL_11_0",
    54: "R_ARM_THM_PC12",
    102: "R_ARM_THM_JUMP11",
    103: "R_ARM_THM_JUMP8",
}

CODE, DATA = 0, 1


class ModuleError(Exception):
    pass


class Elf:
    def __init__(self, raw):
        self.raw = raw
        if raw[:4] != b"\x7fELF" or raw[4] != 1 or raw[5] != 1:
            raise ModuleError("the file isn't a 32-bit little-endian ELF")
        (machine,) = struct.unpack_from("<H", raw, 18)
        if machine != 40:
            raise ModuleError("the ELF isn't for ARM")
        shoff, = struct.unpack_from("<I", raw, 32)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", raw, 46)
        self.sections = []
        for i in range(shnum):
            f = struct.unpack_from("<IIIIIIIIII", raw, shoff + i * shentsize)
            self.sections.append(
                dict(name_off=f[0], type=f[1], flags=f[2], addr=f[3], offset=f[4],
                     size=f[5], link=f[6], info=f[7], align=f[8], entsize=f[9], index=i))
        strtab = self.sections[shstrndx]
        for s in self.sections:
            s["name"] = self.cstr(strtab["offset"] + s["name_off"])
        self.by_name = {s["name"]: s for s in self.sections}
        self.symbols = []
        for s in self.sections:
            if s["type"] == SHT_SYMTAB:
                names = self.sections[s["link"]]
                for i in range(s["size"] // 16):
                    name, value, size, info, other, shndx = struct.unpack_from(
                        "<IIIBBH", raw, s["offset"] + i * 16)
                    self.symbols.append(
                        dict(name=self.cstr(names["offset"] + name), value=value, shndx=shndx))

    def cstr(self, at):
        end = self.raw.index(b"\0", at)
        return self.raw[at:end].decode("ascii")

    def contents(self, s):
        if s["type"] == SHT_NOBITS:
            return bytes(s["size"])
        return self.raw[s["offset"]:s["offset"] + s["size"]]

    def relocations(self):
        """Gives each relocation as (target section, offset in it, type, symbol)."""
        for s in self.sections:
            if s["type"] == SHT_RELA:
                raise ModuleError("the ELF has RELA relocations, which this tool doesn't take")
            if s["type"] != SHT_REL:
                continue
            target = self.sections[s["info"]]
            for i in range(s["size"] // 8):
                offset, info = struct.unpack_from("<II", self.raw, s["offset"] + i * 8)
                yield target, offset - target["addr"], info & 0xFF, self.symbols[info >> 8]


def part_of(address):
    if address < DATA_BASE:
        return CODE
    if address < RECORD_BASE:
        return DATA
    return None


def arm_image(elf):
    text = elf.by_name.get(".text")
    data = elf.by_name.get(".data")
    bss = elf.by_name.get(".bss")
    code_bytes = bytearray(elf.contents(text)) if text else bytearray()
    data_bytes = bytearray(elf.contents(data)) if data else bytearray()
    if text and text["addr"] != 0:
        raise ModuleError(".text doesn't link at 0. Link with kernels/kernel.ld.")
    if data and data["size"] and data["addr"] != DATA_BASE:
        raise ModuleError(".data doesn't link at 20000000h. Link with kernels/kernel.ld.")
    zeroed = bss["size"] if bss else 0
    if bss and zeroed and bss["addr"] != DATA_BASE + len(data_bytes):
        raise ModuleError(".bss doesn't follow .data")
    parts = {CODE: code_bytes, DATA: data_bytes}
    loaded = {}
    for name in (".text", ".data", ".bss"):
        if name in elf.by_name:
            loaded[elf.by_name[name]["index"]] = name
    for s in elf.sections:
        if s["flags"] & SHF_ALLOC and s["size"] and s["index"] not in loaded \
                and not s["name"].startswith(".om."):
            raise ModuleError("the ELF has a section %s that the linker script doesn't place"
                              % s["name"])

    relocs = []
    records = {".om.exports": {}, ".om.imports": {}}
    for target, offset, rtype, sym in elf.relocations():
        if target["name"] in records:
            records[target["name"]][offset] = sym
            continue
        if not target["flags"] & SHF_ALLOC or rtype == R_ARM_NONE:
            continue
        if target["index"] not in loaded or target["type"] == SHT_NOBITS:
            raise ModuleError("a relocation applies to the section %s" % target["name"])
        place_part = part_of(target["addr"])
        place = target["addr"] - (0 if place_part == CODE else DATA_BASE) + offset
        if sym["shndx"] == 0:
            raise ModuleError("the symbol %s is undefined" % sym["name"])
        if sym["shndx"] >= 0xFF00:
            continue  # An absolute symbol stays where it is.
        to_part = part_of(elf.sections[sym["shndx"]]["addr"])
        if to_part is None:
            raise ModuleError("code or data points at the record %s" % sym["name"])
        if rtype in (R_ARM_ABS32, R_ARM_TARGET1):
            if place % 4:
                raise ModuleError("an address at %s+%xh isn't aligned to 4 bytes"
                                  % (target["name"], offset))
            buf = parts[place_part]
            (word,) = struct.unpack_from("<I", buf, place)
            base = 0 if to_part == CODE else DATA_BASE
            struct.pack_into("<I", buf, place, (word - base) & 0xFFFFFFFF)
            relocs.append(place | place_part << 30 | to_part << 31)
        elif rtype in RELATIVE:
            if place_part != to_part:
                raise ModuleError("%s at %s+%xh crosses from code to data"
                                  % (RELATIVE[rtype], target["name"], offset))
        else:
            raise ModuleError("the relocation type %d at %s+%xh isn't supported. Build with "
                              "-mword-relocations and without -fPIC." % (rtype, target["name"], offset))

    exports = []
    ex = elf.by_name.get(".om.exports")
    if ex:
        raw = elf.contents(ex)
        if len(raw) % 36:
            raise ModuleError(".om.exports has a partial record")
        for i in range(0, len(raw), 36):
            name = raw[i:i + NAME_LEN].rstrip(b"\0")
            entry, stack = struct.unpack_from("<II", raw, i + NAME_LEN)
            sym = records[".om.exports"].get(i + NAME_LEN)
            if sym is None or part_of(entry) != CODE or not entry & 1 or entry >= len(code_bytes):
                raise ModuleError("the export %s has no entry in the code" % name.decode())
            stack = (stack + 7) & ~7
            exports.append((name, entry, stack))
    if not exports:
        raise ModuleError("the module exports no kernels. Use OM_EXPORT.")
    imports = {}
    im = elf.by_name.get(".om.imports")
    if im:
        raw = elf.contents(im)
        if len(raw) % 36:
            raise ModuleError(".om.imports has a partial record")
        for i in range(0, len(raw), 36):
            index, version = struct.unpack_from("<II", raw, i)
            name = raw[i + 8:i + 8 + NAME_LEN].rstrip(b"\0")
            if index in imports:
                raise ModuleError("two imports have the index %d" % index)
            imports[index] = (name, version)
    if sorted(imports) != list(range(len(imports))):
        raise ModuleError("the import indexes leave a gap")
    for name, _, _ in exports:
        check_name(name)
    for name, _ in imports.values():
        check_name(name)
    names = [e[0] for e in exports]
    if len(set(names)) != len(names):
        raise ModuleError("two exports have the same name")

    while len(code_bytes) % 4:
        code_bytes.append(0)
    out = bytearray()
    out += struct.pack("<IIIHHII", len(code_bytes), len(data_bytes), zeroed, len(exports),
                       len(imports), len(relocs), 0)
    for name, entry, stack in exports:
        out += name.ljust(NAME_LEN, b"\0") + struct.pack("<II", entry, stack)
    for i in range(len(imports)):
        name, version = imports[i]
        out += name.ljust(NAME_LEN, b"\0") + struct.pack("<I", version)
    for r in sorted(relocs):
        out += struct.pack("<I", r)
    out += code_bytes + data_bytes
    return bytes(out)


def container(sections):
    """Wraps sections, each an architecture code and its bytes, in the module container."""
    out = bytearray()
    out += SIGNATURE + struct.pack("<HHHH", FORMAT_VERSION, ABI_VERSION, len(sections), 0)
    at = 12 + 12 * len(sections)
    for arch, body in sections:
        out += arch.encode("ascii") + struct.pack("<II", at, len(body))
        at += len(body)
    for _, body in sections:
        out += body
    return bytes(out)


def check_name(name):
    if not 1 <= len(name) <= NAME_LEN or b"\0" in name or any(b < 32 or b > 126 for b in name):
        raise ModuleError("the name %r isn't 1 to 28 printable ASCII characters" % name)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("builds", nargs="+", metavar="ARCH=ELF")
    ap.add_argument("module")
    args = ap.parse_args()
    sections = []
    for build in args.builds:
        arch, _, path = build.partition("=")
        if arch not in ARM_ARCHES or not path:
            sys.exit("ommod: %s isn't ARCH=ELF with ARCH one of %s" % (build, ", ".join(ARM_ARCHES)))
        if any(a == arch for a, _ in sections):
            sys.exit("ommod: there are two builds for %s" % arch)
        with open(path, "rb") as f:
            raw = f.read()
        try:
            sections.append((arch, arm_image(Elf(raw))))
        except ModuleError as e:
            sys.exit("ommod: %s: %s" % (path, e))
    with open(args.module, "wb") as f:
        f.write(container(sections))


if __name__ == "__main__":
    main()
