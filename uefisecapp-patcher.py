#!/usr/bin/env python3
"""
Inject BootNext and SecureBoot state into UefiSecApp to load a custom EFI application.

The patched UefiSecApp answers three UEFI variable reads itself (SecureBoot, BootNext
and the matching Boot#### option) and forwards every other request to the stock
handler. Nothing is written to RPMB: the boot option exists only for the current boot.
"""

import argparse
import hashlib
import struct
from pathlib import Path


GLOBAL_GUID = bytes.fromhex("61dfe48bca93d211aa0d00e098032b8c")
ENTRY_STUB = bytes.fromhex("5f2403d5600080520000b072c0035fd6")
TABLE_OFFSET = 0x1B8
BOOT_OPTION_SITE = 0xDC
FALLBACK_PROLOGUE_OFFSET = 0x184
FALLBACK_BRANCH_OFFSET = 0x188

# Position-independent AArch64 code. Name comparisons return in W16 so
# unmatched variables retain their request pointer in X0 on the fallback path.
# The variable table follows at TABLE_OFFSET.
PAYLOAD_CODE = bytes.fromhex(
    "f1031eaaef0300aacf0b00b4a20b00b43f700071630b00547f600071230b0054"
    "c90c0010e70d40b9ea0940b94b01072b820a00547f01016b480a0054e8412a8b"
    "ea1140b9eb1540b97f410071a10900544b410031620900547f01016b28090054"
    "ea412a8b4b3140a92d3940a97f010deb810800549f010eeb41080054ff580071"
    "c1000054ea0308aa2b410091cc0280523f000094d0020035ff48007121070054"
    "ea0308aa2ba100914c0280523800009470020035ea0308aa2bf100914c028052"
    "33000094d0000035ea0308aa2b4101914c0280522e0000945005003424b10191"
    "256940b9e6008052080000142499019125008052c60080520400001424910191"
    "45008052e60080520a0090524a0000b9ab6000114b0400b9460c00b90b038052"
    "4b1000b9451400b9ea1940b95f01056be3010054aa6000117f000a6b83010054"
    "5f0800b94a600091eb0304aaec03052a6d1540384d1500388c050071a1ffff54"
    "00008052fe0311aac0035fd6a00080520000b072400800b9fe0311aac0035fd6"
    "fe0311aa7f2303d5000000144d1540386e154038bf010e6ba10000548c050071"
    "61ffff5430008052c0035fd610008052c0035fd61f2003d5"
)


def fail(message):
    raise ValueError(message)


def branch(site, target):
    delta = target - site
    if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
        fail(f"AArch64 branch out of range: 0x{site:X} -> 0x{target:X}")
    return struct.pack("<I", 0x14000000 | ((delta // 4) & 0x3FFFFFF))


def boot_number(value):
    digits = value.upper().removeprefix("BOOT").removeprefix("0X")
    if not 1 <= len(digits) <= 4 or any(c not in "0123456789ABCDEF" for c in digits):
        raise argparse.ArgumentTypeError("expected 1-4 hexadecimal digits, e.g. 7A2F")
    return int(digits, 16)


def boot_option(path):
    path = path.replace("/", "\\")
    if not path.startswith("\\") or path.endswith("\\") or "\x00" in path or "\\\\" in path:
        fail("-p must be an absolute EFI file path such as \\EFI\\Boot\\BootMenu.efi")
    parts = path[1:].split("\\")
    if any(part in ("", ".", "..") for part in parts):
        fail("-p contains an empty or relative path component")
    encoded = (path + "\x00").encode("utf-16le")
    node_len = 4 + len(encoded)
    if node_len + 4 > 0xFFFF:
        fail("EFI file-path node exceeds 16-bit length")
    device_path = struct.pack("<BBH", 4, 4, node_len) + encoded + b"\x7f\xff\x04\x00"
    option = struct.pack("<IH", 1, len(device_path)) + b"\x00\x00" + device_path
    return path, option


def inspect(image):
    if len(image) < 64 or image[:6] != b"\x7fELF\x02\x01":
        fail("expected an ELF64 little-endian TA image")
    if struct.unpack_from("<H", image, 0x12)[0] != 183:
        fail("expected AArch64 machine type")
    phoff = struct.unpack_from("<Q", image, 0x20)[0]
    phsize, phnum = struct.unpack_from("<HH", image, 0x36)
    if phsize != 56 or not 1 <= phnum <= 128 or phoff + phsize * phnum > len(image):
        fail("invalid ELF program-header table")
    headers = [struct.unpack_from("<IIQQQQQQ", image, phoff + 56 * i) for i in range(phnum)]
    code = [h for h in headers if h[0] == 1 and h[1] & 1]
    meta = [h for h in headers if h[0] == 1 and h[1] == 0x4000004]
    hashes = [h for h in headers if h[0] == 0 and h[1] == 0x2000000]
    dynamic = [h for h in headers if h[0] == 2]
    if any(len(group) != 1 for group in (code, meta, hashes, dynamic)):
        fail("expected one executable, TA metadata, hash, and dynamic segment")
    code, meta, hashes, dynamic = code[0], meta[0], hashes[0], dynamic[0]
    for segment in (code, meta, hashes, dynamic):
        if segment[2] + segment[5] > len(image):
            fail("ELF segment exceeds input size")
    if b"n=qcom.tz.uefisecapp;" not in image[meta[2]:meta[2] + meta[5]]:
        fail("TA metadata does not identify UefiSecApp")
    signed = image[hashes[2]:hashes[2] + hashes[5]]
    digest = next(
        (
            name for name, algorithm in (("SHA-384", hashlib.sha384), ("SHA-256", hashlib.sha256))
            if algorithm(image[:phoff + phsize * phnum]).digest() in signed
            and algorithm(image[code[2]:code[2] + code[5]]).digest() in signed
        ),
        None,
    )
    if digest is None:
        fail("signed ELF or executable digest mismatch")

    def offset(va, size):
        for segment in headers:
            if segment[0] == 1 and segment[3] <= va and va + size <= segment[3] + segment[5]:
                return segment[2] + va - segment[3]
        fail(f"virtual range 0x{va:X}+0x{size:X} is not file-backed")

    tags = {}
    for at in range(dynamic[2], dynamic[2] + dynamic[5], 16):
        tag, value = struct.unpack_from("<qQ", image, at)
        if tag == 0:
            break
        tags[tag] = value
    if not all(tag in tags for tag in (5, 6, 10, 11)) or tags[11] != 24:
        fail("ELF dynamic symbol table is unavailable")
    if 4 in tags:
        count = struct.unpack_from("<I", image, offset(tags[4] + 4, 4))[0]
    elif tags[5] > tags[6] and (tags[5] - tags[6]) % 24 == 0:
        count = (tags[5] - tags[6]) // 24
    else:
        fail("ELF dynamic symbol count is unavailable")
    if not 1 <= count <= 65536:
        fail("invalid ELF dynamic symbol count")
    symtab, strtab = offset(tags[6], count * 24), offset(tags[5], tags[10])
    symbols = {}
    for i in range(count):
        name, _, _, section, value, size = struct.unpack_from(
            "<IBBHQQ", image, symtab + 24 * i
        )
        if section == 0 or name >= tags[10]:
            continue
        end = image.find(b"\0", strtab + name, strtab + tags[10])
        if end >= 0:
            symbols[image[strtab + name:end].decode("ascii", "replace")] = (value, size)
    required = ("ScmCmdProcessGetVariable", "TzSetVariableNoSync")
    if any(name not in symbols for name in required):
        fail("required UefiSecApp command symbols are absent")
    hook, _ = symbols[required[0]]
    region, region_size = symbols[required[1]]
    if region_size < len(ENTRY_STUB) + len(PAYLOAD_CODE) + 108:
        fail("variable-write function cannot contain the injected payload")
    if not (code[3] <= hook < code[3] + code[5]
            and code[3] <= region < region + region_size <= code[3] + code[5]):
        fail("command functions are outside the executable segment")
    first = image[offset(hook, 4):offset(hook, 4) + 4]
    if first == bytes.fromhex("5f2403d5"):
        hook += 4
        first = image[offset(hook, 4):offset(hook, 4) + 4]
    if first not in (bytes.fromhex("7f2303d5"), bytes.fromhex("3f2303d5")):
        fail("GetVariable entry prologue is incompatible with the hook")
    if region <= hook < region + region_size:
        fail("GetVariable hook overlaps the payload region")
    return {
        "code_off": code[2], "code_size": code[5], "code_va": code[3],
        "hash_off": hashes[2], "hook": hook, "region": region,
        "region_size": region_size, "first": first, "symbols": symbols, "digest": digest,
        "offset": offset,
    }


def build_table(number, option):
    table = bytearray(108)
    table[:16] = GLOBAL_GUID
    table[16:38] = "SecureBoot\x00".encode("utf-16le")
    table[40:58] = "BootNext\x00".encode("utf-16le")
    table[60:78] = f"Boot{number:04X}\x00".encode("utf-16le")
    table[80:98] = f"Boot{number:04x}\x00".encode("utf-16le")
    struct.pack_into("<H", table, 100, number)
    struct.pack_into("<I", table, 104, len(option))
    return table


def patch(image, layout, number, option):
    if len(PAYLOAD_CODE) != TABLE_OFFSET:
        fail("embedded AArch64 template length mismatch")
    code = bytearray(PAYLOAD_CODE)
    if code[FALLBACK_BRANCH_OFFSET:FALLBACK_BRANCH_OFFSET + 4] != b"\0\0\0\x14":
        fail("embedded AArch64 branch placeholder differs")
    code[FALLBACK_PROLOGUE_OFFSET:FALLBACK_PROLOGUE_OFFSET + 4] = layout["first"]
    payload_va = layout["region"] + len(ENTRY_STUB)
    code[FALLBACK_BRANCH_OFFSET:FALLBACK_BRANCH_OFFSET + 4] = branch(
        payload_va + FALLBACK_BRANCH_OFFSET, layout["hook"] + 4
    )
    payload = code + build_table(number, option) + option
    capacity = layout["region_size"] - len(ENTRY_STUB)
    if len(payload) > capacity:
        fail(f"payload 0x{len(payload):X} exceeds UefiSecApp code region 0x{capacity:X}")
    result = bytearray(image)
    region_file = layout["offset"](layout["region"], len(ENTRY_STUB) + len(payload))
    hook_file = layout["offset"](layout["hook"], 4)
    result[region_file:region_file + len(ENTRY_STUB)] = ENTRY_STUB
    result[region_file + len(ENTRY_STUB):region_file + len(ENTRY_STUB) + len(payload)] = payload
    result[hook_file:hook_file + 4] = branch(layout["hook"], payload_va)
    code_off, code_size = layout["code_off"], layout["code_size"]
    if result[:code_off] != image[:code_off] or result[code_off + code_size:] != image[code_off + code_size:]:
        fail("patch escaped executable PT_LOAD")
    return bytes(result), len(payload), hook_file, region_file + len(ENTRY_STUB)


def main():
    parser = argparse.ArgumentParser(
        description="Inject BootNext and SecureBoot state into UefiSecApp to load a custom EFI."
    )
    parser.add_argument("-i", "--input", type=Path, default=Path("uefisecapp.img"))
    parser.add_argument("-p", "--path", required=True, help="absolute EFI file path")
    parser.add_argument("-o", "--output", type=Path, default=Path("uefisecapp-patched.img"))
    parser.add_argument(
        "-n", type=boot_number, default=0x7777, metavar="HEX",
        help="Boot#### number in hex (default: 7777)",
    )
    args = parser.parse_args()
    try:
        if args.input.resolve() == args.output.resolve():
            fail("input and output paths must differ")
        path, option = boot_option(args.path)
        image = args.input.read_bytes()
        layout = inspect(image)
        patched, size, hook, destination = patch(image, layout, args.n, option)
        args.output.write_bytes(patched)
    except (OSError, ValueError, UnicodeError, struct.error) as exc:
        raise SystemExit(f"error: {exc}") from None
    print(
        f"image: ELF64/AArch64 UefiSecApp code=0x{layout['code_off']:X}"
        f"+0x{layout['code_size']:X} hash=0x{layout['hash_off']:X} "
        f"digest={layout['digest']} signed_digests=match"
    )
    print(
        f"patch: GetVariable=0x{hook:X}->0x{destination:X} "
        f"payload=0x{size:X} command_8019=unsupported"
    )
    print(
        f"summary: input={args.input} output={args.output} size={len(patched)} "
        f"BootNext=Boot{args.n:04X} EFI={path} SecureBoot=0 RPMB=untouched"
    )


if __name__ == "__main__":
    main()
