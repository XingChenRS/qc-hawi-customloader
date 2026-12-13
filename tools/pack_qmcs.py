#!/usr/bin/env python3
"""Pack a directory tree into a RedMagic 30 MiB 4K-sector FAT12 qmcs image.

Matches the exact BPB / geometry of the proven-working `qmcs-BootMenu.img`:
  - Total size: 31,457,280 bytes (7,680 sectors * 4,096 bytes/sector)
  - Cluster size: 32,768 bytes (8 sectors/cluster)
  - Reserved sectors: 1, FATs: 2 (1 sector each), Root entries: 512 (4 sectors)
  - Valid VFAT LFN + 8.3 short names + `.` / `..` subdirectory links
  - Built-in round-trip SHA-256 verification of every packed file
"""

import argparse
import hashlib
import os
import re
import struct
import sys

SECTOR_SIZE = 4096
SECTORS_PER_CLUSTER = 8
CLUSTER_SIZE = SECTOR_SIZE * SECTORS_PER_CLUSTER  # 32,768 bytes
RESERVED_SECTORS = 1
NUM_FATS = 2
SECTORS_PER_FAT = 1
ROOT_ENTRIES = 512
TOTAL_SECTORS = 7680
IMAGE_SIZE = TOTAL_SECTORS * SECTOR_SIZE  # 31,457,280 bytes (30 MiB)

ROOT_DIR_SECTORS = (ROOT_ENTRIES * 32 + SECTOR_SIZE - 1) // SECTOR_SIZE  # 4
FIRST_DATA_SECTOR = RESERVED_SECTORS + NUM_FATS * SECTORS_PER_FAT + ROOT_DIR_SECTORS  # 7
MAX_CLUSTERS = (TOTAL_SECTORS - FIRST_DATA_SECTOR) // SECTORS_PER_CLUSTER  # 959

ATTR_DIR = 0x10
ATTR_ARCHIVE = 0x20
ATTR_LFN = 0x0F

# Fixed valid DOS timestamp (2026-12-04 16:00:00)
DOS_TIME = (16 << 11) | (0 << 5) | 0
DOS_DATE = ((2026 - 1980) << 9) | (12 << 5) | 4


def default_boot_sector() -> bytes:
    bs = bytearray(SECTOR_SIZE)
    bs[0:3] = b"\xeb\x3c\x90"
    bs[3:11] = b"BSD4.4  "
    struct.pack_into(
        "<HBHBHHBHHHII",
        bs,
        11,
        SECTOR_SIZE,
        SECTORS_PER_CLUSTER,
        RESERVED_SECTORS,
        NUM_FATS,
        ROOT_ENTRIES,
        TOTAL_SECTORS,
        0xF0,  # media descriptor
        SECTORS_PER_FAT,
        63,    # sectors per track
        64,    # heads
        0,     # hidden sectors
        0,     # total sectors 32
    )
    bs[36] = 0x00
    bs[37] = 0x00
    bs[38] = 0x29
    struct.pack_into("<I", bs, 39, 0x1A810FB2)
    bs[43:54] = b"NO NAME    "
    bs[54:62] = b"FAT12   "
    bs[510:512] = b"\x55\xaa"
    return bytes(bs)


def lfn_checksum(short11: bytes) -> int:
    s = 0
    for b in short11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def sanitize_short_part(s: str) -> str:
    return re.sub(r"[^A-Z0-9$%'\-_@~`!(){}^#&]", "_", s.upper())


def make_short_name(name: str, used: set) -> tuple[bytes, bool]:
    """Return (11-byte 8.3 name, needs_lfn)."""
    clean_upper = name.upper()
    if "." in name:
        base, ext = name.rsplit(".", 1)
    else:
        base, ext = name, ""

    sbase = sanitize_short_part(base)
    sext = sanitize_short_part(ext)[:3]
    exact_83 = (
        len(base) <= 8
        and len(ext) <= 3
        and sbase == base.upper()
        and sext == ext.upper()
        and "." not in base
        and len(base) > 0
    )

    if exact_83:
        cand = (sbase.ljust(8) + sext.ljust(3)).encode("ascii")
        if cand not in used:
            used.add(cand)
            needs_lfn = (name != clean_upper)
            return cand, needs_lfn

    prefix = (sbase or "FILE")[:6]
    for n in range(1, 10000):
        tail = f"~{n}"
        stem = prefix[: 8 - len(tail)] + tail
        cand = (stem.ljust(8) + sext.ljust(3)).encode("ascii")
        if cand not in used:
            used.add(cand)
            return cand, True
    raise RuntimeError(f"Cannot allocate 8.3 short name for {name!r}")


def build_lfn_entries(name: str, short11: bytes) -> bytes:
    chk = lfn_checksum(short11)
    chars = [ord(c) for c in name]
    if len(chars) % 13 != 0:
        chars.append(0x0000)
        while len(chars) % 13 != 0:
            chars.append(0xFFFF)
    chunks = [chars[i : i + 13] for i in range(0, len(chars), 13)]
    out = bytearray()
    total = len(chunks)
    for idx in range(total, 0, -1):
        ord_byte = idx | (0x40 if idx == total else 0)
        c = chunks[idx - 1]
        ent = bytearray(32)
        ent[0] = ord_byte
        struct.pack_into("<5H", ent, 1, *c[0:5])
        ent[11] = ATTR_LFN
        ent[12] = 0
        ent[13] = chk
        struct.pack_into("<6H", ent, 14, *c[5:11])
        struct.pack_into("<H", ent, 26, 0)
        struct.pack_into("<2H", ent, 28, *c[11:13])
        out += ent
    return bytes(out)


def build_short_entry(short11: bytes, attr: int, first_cluster: int, size: int) -> bytes:
    ent = bytearray(32)
    ent[0:11] = short11
    ent[11] = attr
    struct.pack_into(
        "<HHHHHHHI",
        ent,
        14,
        DOS_TIME,
        DOS_DATE,
        DOS_DATE,
        0,  # high cluster (FAT12 = 0)
        DOS_TIME,
        DOS_DATE,
        first_cluster & 0xFFFF,
        size & 0xFFFFFFFF,
    )
    return bytes(ent)


class Fat12Builder:
    def __init__(self, boot_sector: bytes):
        assert len(boot_sector) == SECTOR_SIZE
        self.img = bytearray(IMAGE_SIZE)
        self.img[0:SECTOR_SIZE] = boot_sector
        self.fat = [0] * (MAX_CLUSTERS + 2)
        self.fat[0] = 0xFF0
        self.fat[1] = 0xFFF
        self.next_cluster = 2

    def alloc_clusters(self, count: int) -> list[int]:
        if count == 0:
            return []
        if self.next_cluster + count - 1 >= MAX_CLUSTERS + 2:
            raise RuntimeError("qmcs FAT12 image out of space")
        chain = list(range(self.next_cluster, self.next_cluster + count))
        self.next_cluster += count
        for i in range(len(chain) - 1):
            self.fat[chain[i]] = chain[i + 1]
        self.fat[chain[-1]] = 0xFFF
        return chain

    def write_cluster(self, cluster: int, payload: bytes):
        assert 2 <= cluster < MAX_CLUSTERS + 2
        off = (FIRST_DATA_SECTOR + (cluster - 2) * SECTORS_PER_CLUSTER) * SECTOR_SIZE
        self.img[off : off + len(payload)] = payload

    def write_file_data(self, data: bytes) -> int:
        if not data:
            return 0
        nclus = (len(data) + CLUSTER_SIZE - 1) // CLUSTER_SIZE
        chain = self.alloc_clusters(nclus)
        for idx, clus in enumerate(chain):
            chunk = data[idx * CLUSTER_SIZE : (idx + 1) * CLUSTER_SIZE]
            self.write_cluster(clus, chunk)
        return chain[0]

    def build_directory(self, host_dir: str, is_root: bool, self_cluster: int, parent_cluster: int) -> bytes:
        buf = bytearray()
        used = set()
        if not is_root:
            buf += build_short_entry(b".          ", ATTR_DIR, self_cluster, 0)
            buf += build_short_entry(b"..         ", ATTR_DIR, parent_cluster, 0)

        entries = sorted(os.listdir(host_dir), key=lambda s: (not os.path.isdir(os.path.join(host_dir, s)), s.lower()))
        for name in entries:
            full = os.path.join(host_dir, name)
            short11, needs_lfn = make_short_name(name, used)
            if needs_lfn:
                buf += build_lfn_entries(name, short11)
            if os.path.isdir(full):
                # Reserve directory cluster(s) after building child directory bytes
                dir_clus = self.alloc_clusters(1)[0]
                child_bytes = self.build_directory(full, False, dir_clus, 0 if is_root else self_cluster)
                if len(child_bytes) > CLUSTER_SIZE:
                    extra = (len(child_bytes) + CLUSTER_SIZE - 1) // CLUSTER_SIZE - 1
                    extra_chain = self.alloc_clusters(extra)
                    chain = [dir_clus] + extra_chain
                    for i in range(len(chain) - 1):
                        self.fat[chain[i]] = chain[i + 1]
                    self.fat[chain[-1]] = 0xFFF
                    for idx, c in enumerate(chain):
                        self.write_cluster(c, child_bytes[idx * CLUSTER_SIZE : (idx + 1) * CLUSTER_SIZE])
                else:
                    self.write_cluster(dir_clus, child_bytes)
                buf += build_short_entry(short11, ATTR_DIR, dir_clus, 0)
            else:
                file_data = open(full, "rb").read()
                first_clus = self.write_file_data(file_data)
                buf += build_short_entry(short11, ATTR_ARCHIVE, first_clus, len(file_data))
        return bytes(buf)

    def finalize(self, root_host_dir: str) -> bytes:
        root_bytes = self.build_directory(root_host_dir, True, 0, 0)
        root_cap = ROOT_ENTRIES * 32
        if len(root_bytes) > root_cap:
            raise RuntimeError(f"Root directory overflow ({len(root_bytes)} > {root_cap})")
        root_off = (RESERVED_SECTORS + NUM_FATS * SECTORS_PER_FAT) * SECTOR_SIZE
        self.img[root_off : root_off + len(root_bytes)] = root_bytes

        # Encode FAT12 table
        fat_bytes = bytearray(SECTORS_PER_FAT * SECTOR_SIZE)
        for i in range(0, len(self.fat), 2):
            v0 = self.fat[i] & 0xFFF
            v1 = (self.fat[i + 1] & 0xFFF) if (i + 1 < len(self.fat)) else 0
            off = (i * 3) // 2
            if off + 2 < len(fat_bytes):
                fat_bytes[off] = v0 & 0xFF
                fat_bytes[off + 1] = ((v0 >> 8) & 0x0F) | ((v1 & 0x0F) << 4)
                fat_bytes[off + 2] = (v1 >> 4) & 0xFF

        for f in range(NUM_FATS):
            foff = (RESERVED_SECTORS + f * SECTORS_PER_FAT) * SECTOR_SIZE
            self.img[foff : foff + len(fat_bytes)] = fat_bytes

        return bytes(self.img)


def verify_image(img_path: str, src_root: str) -> bool:
    data = open(img_path, "rb").read()
    assert len(data) == IMAGE_SIZE, f"unexpected size {len(data)}"
    bps, spc, rsvd, nfats, root_ent, tot16, media, spf = struct.unpack_from("<HBHBHHBH", data, 11)
    assert (bps, spc, rsvd, nfats, root_ent, tot16, spf) == (
        SECTOR_SIZE,
        SECTORS_PER_CLUSTER,
        RESERVED_SECTORS,
        NUM_FATS,
        ROOT_ENTRIES,
        TOTAL_SECTORS,
        SECTORS_PER_FAT,
    )
    fat1 = data[rsvd * bps : (rsvd + spf) * bps]
    fat2 = data[(rsvd + spf) * bps : (rsvd + 2 * spf) * bps]
    assert fat1 == fat2, "FAT1 and FAT2 mismatch"

    root_off = (rsvd + nfats * spf) * bps
    data_off = root_off + root_ent * 32

    def read_fat12(cluster: int) -> int:
        idx = (cluster * 3) // 2
        val = struct.unpack_from("<H", fat1, idx)[0]
        return (val >> 4) if (cluster & 1) else (val & 0xFFF)

    def read_chain(start: int) -> bytes:
        if start == 0:
            return b""
        out = bytearray()
        c = start
        seen = set()
        while 2 <= c < 0xFF8:
            assert c not in seen, f"FAT cycle at cluster {c}"
            seen.add(c)
            off = data_off + (c - 2) * spc * bps
            out += data[off : off + spc * bps]
            c = read_fat12(c)
        return bytes(out)

    extracted = {}

    def walk(buf: bytes, rel_prefix: str = ""):
        lfn = []
        for i in range(0, len(buf), 32):
            ent = buf[i : i + 32]
            if ent[0] == 0:
                break
            if ent[0] == 0xE5:
                lfn = []
                continue
            attr = ent[11]
            if attr == ATTR_LFN:
                chars = ent[1:11] + ent[14:26] + ent[28:32]
                s = chars.decode("utf-16-le", "ignore").split("\x00")[0]
                lfn.append((ent[0] & 0x1F, ent[13], s))
                continue
            short11 = ent[0:11]
            name83 = short11[0:8].decode("ascii").rstrip()
            ext83 = short11[8:11].decode("ascii").rstrip()
            short = name83 + ("." + ext83 if ext83 else "")
            if lfn:
                expected_chk = lfn_checksum(short11)
                for _, chk, _ in lfn:
                    assert chk == expected_chk, f"LFN checksum mismatch for {short}"
                lfn.sort(key=lambda x: x[0])
                name = "".join(x[2] for x in lfn)
                lfn = []
            else:
                name = short
            if name in (".", ".."):
                continue
            clus = struct.unpack_from("<H", ent, 26)[0]
            size = struct.unpack_from("<I", ent, 28)[0]
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if attr & ATTR_DIR:
                walk(read_chain(clus), rel)
            else:
                payload = read_chain(clus)[:size]
                extracted[rel] = payload

    walk(data[root_off : root_off + root_ent * 32])

    expected = {}
    for dirpath, _, filenames in os.walk(src_root):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, src_root).replace("\\", "/")
            expected[rel] = open(full, "rb").read()

    assert set(extracted.keys()) == set(expected.keys()), (
        f"file list mismatch: img={sorted(extracted.keys())} vs src={sorted(expected.keys())}"
    )
    for rel in sorted(expected.keys()):
        a, b = expected[rel], extracted[rel]
        assert a == b, f"content mismatch on {rel}"
        h = hashlib.sha256(a).hexdigest()[:12]
        print(f"  [OK] /{rel:34s} {len(a):9d} bytes  sha256={h}")
    return True


def main():
    ap = argparse.ArgumentParser(description="Pack directory into RedMagic 4K-sector FAT12 qmcs image.")
    ap.add_argument("src_dir", help="Staging root directory (e.g. redmagic/qmcs_root)")
    ap.add_argument("out_img", help="Output .img path (e.g. redmagic/qmcs-bds.img)")
    ap.add_argument(
        "--template",
        default=None,
        help="Optional existing qmcs .img to copy sector 0 boot sector from",
    )
    args = ap.parse_args()

    if args.template and os.path.exists(args.template):
        bs = open(args.template, "rb").read(SECTOR_SIZE)
    else:
        bs = default_boot_sector()

    builder = Fat12Builder(bs)
    raw = builder.finalize(args.src_dir)
    with open(args.out_img, "wb") as f:
        f.write(raw)
    print(f"Packed {args.out_img} ({len(raw):,} bytes, {builder.next_cluster - 2}/{MAX_CLUSTERS} clusters used)")
    verify_image(args.out_img, args.src_dir)
    print("Verification PASSED.")


if __name__ == "__main__":
    main()
