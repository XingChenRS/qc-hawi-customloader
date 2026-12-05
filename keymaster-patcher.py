#!/usr/bin/env python3
"""Keymaster Patcher - Bootloader Unlocker for Qualcomm Snapdragon 8E6 & 8EE6@Date: 2026-12-02"""

import argparse
import hashlib
import struct
from pathlib import Path


GATE_PREFIX = bytes.fromhex("ff8301d1fe2300f9f44f05a9")
READ_TAIL = bytes.fromhex("60060091e143019102008452")
WRITER_PREFIX = bytes.fromhex("ff4303d1fe5300f9f6570ba9f44f0ca9")
BL_PLACEHOLDER = bytes.fromhex("00000094")
RETURN_ZERO = bytes.fromhex("000080d2c0035fd6")

# Stubs
TEMPORARY = bytes.fromhex(
    "fe0f1ff80000009428008052683a0039"
    "fe0741f8c0035fd6"
)
ORDINARY = bytes.fromhex(
    "fe0f1ef800000094e00700f968024039"
    "e8020035681240f829c889d28948aaf2"
    "e929c9f289a8e5f21f0109eb01020054"
    "689240f8089d409249e889d2e989aaf2"
    "2904c0f21f0109eb21010054683a4039"
    "e800003528008052683a003960060091"
    "00000094400000b47f3a0039e00740f9"
    "fe0742f8c0035fd6"
)
CRITICAL = bytes.fromhex(
    "fe0f1ef800000094e00700f968024039"
    "68040035681240f829c889d28948aaf2"
    "e929c9f289a8e5f21f0109eb81030054"
    "689240f8089d409249e889d2e989aaf2"
    "2904c0f21f0109eba1020054683a4039"
    "693e40391f050071280200543f050071"
    "e80100540a01090aaa010035e8430039"
    "e947003928008052683a0039683e0039"
    "6006009100000094a00000b4e8434039"
    "683a0039e8474039683e0039e00740f9"
    "fe0742f8c0035fd6"
)


def fail(message):
    raise ValueError(message)


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def bl_target(data, offset):
    word = u32(data, offset)
    if word & 0xFC000000 != 0x94000000:
        fail(f"expected BL at code RVA 0x{offset:X}")
    delta = word & 0x03FFFFFF
    if delta & 0x02000000:
        delta -= 0x04000000
    return offset + 4 * delta


def bl(site, target):
    delta = target - site
    if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
        fail(f"BL target out of range: 0x{site:X} -> 0x{target:X}")
    return struct.pack("<I", 0x94000000 | ((delta // 4) & 0x03FFFFFF))


def unique_match(code, prefix, check, label):
    hits = []
    offset = 0
    while (offset := code.find(prefix, offset)) != -1:
        if offset % 4 == 0 and check(offset):
            hits.append(offset)
        offset += 1
    if len(hits) != 1:
        fail(f"{label} signature matches {len(hits)} locations; expected 1")
    return hits[0]


def inspect_image(image):
    if (
        len(image) < 0x240
        or image[:6] != b"\x7fELF\x02\x01"
        or struct.unpack_from("<H", image, 0x12)[0] != 183
    ):
        fail("expected little-endian AArch64 ELF64 Keymaster image")
    phoff = struct.unpack_from("<Q", image, 0x20)[0]
    phentsize, phnum = struct.unpack_from("<HH", image, 0x36)
    if phoff != 0x40 or phentsize != 56 or phnum != 9:
        fail("unexpected ELF program-header layout")
    headers_end = phoff + phentsize * phnum
    headers = [
        struct.unpack_from("<IIQQQQQQ", image, phoff + i * phentsize)
        for i in range(phnum)
    ]
    code_headers = [h for h in headers if h[0] == 1 and h[1] == 5 and h[3] == 0]
    hash_headers = [h for h in headers if h[0] == 0 and h[1] == 0x2000000]
    meta_headers = [h for h in headers if h[0] == 1 and h[1] == 0x4000004]
    if len(code_headers) != 1 or len(hash_headers) != 1 or len(meta_headers) != 1:
        fail("Keymaster code, metadata, or signed hash segment is missing")
    code_off, code_size = code_headers[0][2], code_headers[0][5]
    hash_off, hash_size = hash_headers[0][2], hash_headers[0][5]
    meta_off, meta_size = meta_headers[0][2], meta_headers[0][5]
    if (
        code_off != 0x10000
        or hash_size < 0x160
        or max(code_off + code_size, hash_off + hash_size, meta_off + meta_size) > len(image)
    ):
        fail("ELF segment file ranges differ from the audited layout")
    if (
        image[code_off:code_off + 4] != b"\x7fELF"
        or not image[meta_off:meta_off + meta_size].startswith(b"n=keymaster64;")
    ):
        fail("inner ELF or Keymaster metadata signature differs")
    if hashlib.sha384(image[:headers_end]).digest() != image[hash_off + 0x130:hash_off + 0x160]:
        fail("signed ELF header digest mismatch")

    code = image[code_off:code_off + code_size]
    gate = unique_match(
        code,
        GATE_PREFIX,
        lambda i: code[i + 16:i + 20] == bytes.fromhex("e02700f9")
        and code[i + 0xF8:i + 0xFC] == bytes.fromhex("fd7bbaa9"),
        "security gate",
    )
    tail = unique_match(
        code,
        READ_TAIL,
        lambda i: code[i + 16:i + 24] == bytes.fromhex("7f020039e0030091")
        and code[i + 28:i + 36] == bytes.fromhex("ff0b4091ff430191")
        and code[i + 40:i + 48] == bytes.fromhex("fd7bc3a8c0035fd6")
        and code[i + 0x30:i + 0x40] == WRITER_PREFIX
        and code[i - 0x7C:i - 0x78] == bytes.fromhex("fd7bbda9"),
        "8 KiB read/write path",
    )
    copy_site, close_site, writer = tail + 0xC, tail + 0x18, tail + 0x30
    copy_target = bl_target(code, copy_site)
    close_target = bl_target(code, close_site)
    if code[copy_target:copy_target + 16] != bytes.fromhex(
        "5f4000f123070054ec0300cb88094092"
    ):
        fail("read-copy helper differs")
    if code[close_target:close_target + 8] != bytes.fromhex("fe4fbfa9f30300aa"):
        fail("storage-close helper differs")
    family = {(0x1492C, 0x21B30): "op16", (0x1493C, 0x21CB0): "xiaomi"}.get(
        (gate, tail), "pattern-compatible"
    )
    return (
        family, code_off, code_size, hash_off, gate,
        copy_site, copy_target, close_site, close_target, writer,
    )


def template_for(mode, template):
    if mode == "temporary":
        if template is not None:
            fail("--template applies only to permanent mode")
        return bytearray(TEMPORARY), 4
    if template == "ordinary":
        return bytearray(ORDINARY), 0x60
    code = bytearray(CRITICAL)
    if template == "relock":
        for offset, original, replacement in (
            (0x64, "0a01090a", "0a01092a"),  # AND -> OR: any unlocked byte.
            (0x68, "aa010035", "aa010034"),  # CBNZ -> CBZ: two locked bytes.
            (0x74, "28008052", "08008052"),  # Write zero to two bytes.
        ):
            before = bytes.fromhex(original)
            if code[offset:offset + 4] != before:
                fail("relock template instruction mismatch")
            code[offset:offset + 4] = bytes.fromhex(replacement)
    return code, 0x84


def patch(image, mode, template, source):
    (
        family, code_off, code_size, hash_off, gate,
        copy_site, copy_target, close_site, close_target, writer,
    ) = inspect_image(image)
    stub, writer_call = template_for(mode, template)
    cave = gate + 8
    if len(stub) > 0xF0 or cave + len(stub) > code_size:
        fail("stub exceeds the audited gate body")
    calls = [4] if mode == "temporary" else [4, writer_call]
    if any(stub[i:i + 4] != BL_PLACEHOLDER for i in calls):
        fail("template BL placeholder mismatch")
    if sum(stub[i:i + 4] == BL_PLACEHOLDER for i in range(0, len(stub), 4)) != len(calls):
        fail("template BL placeholder count mismatch")
    stub[4:8] = bl(cave + 4, copy_target if mode == "temporary" else close_target)
    hook = copy_site if mode == "temporary" else close_site
    if mode == "permanent":
        stub[writer_call:writer_call + 4] = bl(cave + writer_call, writer)

    output = bytearray(image)
    output[code_off + gate:code_off + gate + 8] = RETURN_ZERO
    output[code_off + cave:code_off + cave + len(stub)] = stub
    output[code_off + hook:code_off + hook + 4] = bl(hook, cave)
    if (
        output[:code_off] != image[:code_off]
        or output[code_off + code_size:] != image[code_off + code_size:]
    ):
        fail("patch escaped executable PT_LOAD")
    changed = sum(a != b for a, b in zip(image, output))
    label = mode if mode == "temporary" else f"permanent/{template or 'critical'}"
    effect = {
        "temporary": "return[0xD]=1,rpmb=unchanged",
        "ordinary": "rpmb[0xD]=1",
        "critical": "rpmb[0xD]=1,[0xE]=1",
        "relock": "rpmb[0xD]=0,[0xE]=0",
    }["temporary" if mode == "temporary" else template or "critical"]
    print(
        f"image: source={source} family={family} ELF64/AArch64 "
        f"code=0x{code_off:X}+0x{code_size:X} "
        f"hash_segment=0x{hash_off:X} header_sha384=match"
    )
    print(
        f"paths: gate=0x{code_off + gate:X} "
        f"copy=0x{code_off + copy_site:X}->0x{code_off + copy_target:X} "
        f"close=0x{code_off + close_site:X}->0x{code_off + close_target:X} "
        f"writer=0x{code_off + writer:X}"
    )
    print(
        f"patch: mode={label} effect={effect} cave=0x{code_off + cave:X}+0x{len(stub):X} "
        f"hook=0x{code_off + hook:X} changed_bytes={changed}"
    )
    return bytes(output)


def main():
    parser = argparse.ArgumentParser(description="Keymaster Patcher - Bootloader Unlocker for Qualcomm Snapdragon 8E6 & 8EE6")
    parser.add_argument(
        "image", nargs="?", type=Path, default=Path("keymaster.img"),
        help="input image (default: keymaster.img)",
    )
    parser.add_argument(
        "-o", type=Path, default=Path("keymaster-patched.img"), metavar="OUTPUT",
        help="output image (default: keymaster-patched.img)",
    )
    parser.add_argument(
        "-m", "--mode", choices=("temporary", "permanent"), default="permanent",
        help="patch mode (default: permanent)",
    )
    parser.add_argument(
        "-t", "--template", choices=("ordinary", "critical", "relock"),
        help="permanent state template (default: critical)",
    )
    args = parser.parse_args()
    try:
        if args.image.resolve() == args.o.resolve():
            fail("input and output paths must differ")
        result = patch(args.image.read_bytes(), args.mode, args.template, args.image)
        args.o.parent.mkdir(parents=True, exist_ok=True)
        args.o.write_bytes(result)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"error: {exc}") from None
    print(f"output: {args.o} size={len(result)} sha256={hashlib.sha256(result).hexdigest()}")


if __name__ == "__main__":
    main()
