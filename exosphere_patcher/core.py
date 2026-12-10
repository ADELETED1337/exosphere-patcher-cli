# Exosphere Patcher CLI - Atmosphere package3 -> exosphere.bin patcher core
# Copyright (c) 2026
#
# SPDX-License-Identifier: GPL-2.0-only

from __future__ import annotations

import os
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

import lz4.block

LOADER_BASE_ADDR = 0x40030000
DEVICE_ID_56_MASK = 0x00FFFFFFFFFFFFFF


class PatchError(RuntimeError):
    """Raised when extracting, locating, patching, or verifying exosphere fails."""


@dataclass
class Package3Info:
    ams_major: int = 0
    ams_minor: int = 0
    ams_micro: int = 0
    hos_major: int = 0
    hos_minor: int = 0
    hos_micro: int = 0
    git_rev: int = 0
    exo_off: int = 0
    exo_size: int = 0

    @property
    def ams_version(self) -> str:
        return f"{self.ams_major}.{self.ams_minor}.{self.ams_micro}"

    @property
    def hos_version(self) -> str:
        return f"{self.hos_major}.{self.hos_minor}.{self.hos_micro}"


@dataclass
class LoaderLayout:
    lz4_file_off: int = 0
    lz4_size: int = 0
    max_dst_size: int = 0
    x3_movz_file_off: int = 0
    x3_movk_file_off: int = 0xFFFFFFFF
    x3_is_64bit: bool = True


@dataclass
class PatchResult:
    patched_exo: bytes
    pkg_info: Optional[Package3Info]
    fn_off: int
    old_lz4_size: int
    new_lz4_size: int
    decompressed_size: int
    target_id_56: int
    already_patched: bool


@dataclass
class InspectResult:
    source_kind: str  # "package3", "zip", or "exosphere"
    pkg_info: Optional[Package3Info]
    exo_size: int
    lz4_file_off: int
    lz4_size: int
    decompressed_size: int
    fn_off: int
    is_patched: bool
    device_id_56: Optional[int]


def _read_le32(data: bytes | bytearray | memoryview, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _write_le32(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<I", buf, off, val & 0xFFFFFFFF)


def _sign_extend(val: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    mask = (1 << bits) - 1
    val &= mask
    return (val ^ sign_bit) - sign_bit


def parse_device_id_text(raw_text: str) -> Optional[int]:
    """Parse a hex DeviceId string and mask to 56 bits.

    Accepts formats such as:
      - "0x0011223344556677"
      - "11223344556677"
      - "6311223344556677"
      - "NX6311223344556677-0"
    """
    token = raw_text.strip().split()[0] if raw_text.strip() else ""
    if not token:
        return None
    if token[:2].lower() == "nx":
        token = token[2:]
    if "-" in token:
        token = token.split("-", 1)[0]
    if token[:2].lower() == "0x":
        token = token[2:]
    if not token or len(token) > 16:
        return None
    try:
        val = int(token, 16)
    except ValueError:
        return None
    id_56 = val & DEVICE_ID_56_MASK
    return id_56 if id_56 != 0 else None


def format_device_id(id_56: int) -> str:
    return f"0x{id_56 & DEVICE_ID_56_MASK:014X}"


def extract_device_id_from_cal0(data: bytes) -> Optional[int]:
    """Extract the 56-bit DeviceId from a decrypted CAL0 PRODINFO image.

    Supports both EccB233DeviceCertificate (0x480 + 0xC4 = 0x544) and
    Rsa2048DeviceCertificate (0x3FC0..0x4200, used on OLED / newer units).
    """
    if len(data) < 0x610 or data[:4] != b"CAL0":
        return None

    def try_parse_nx_tag_at(off: int) -> Optional[int]:
        if off + 20 > len(data):
            return None
        if data[off : off + 2] != b"NX" or data[off + 18 : off + 19] != b"-":
            return None
        hex_bytes = data[off + 2 : off + 18]
        try:
            hex_str = hex_bytes.decode("ascii")
        except UnicodeDecodeError:
            return None
        if not all(c in "0123456789abcdefABCDEF" for c in hex_str):
            return None
        return parse_device_id_text(hex_str)

    # 1. EccB233DeviceCertificate subject ("NX0011223344556677-X" at 0x480 + 0xC4)
    found = try_parse_nx_tag_at(0x480 + 0xC4)
    if found is not None:
        return found

    # 2. Rsa2048DeviceCertificate (0x3FC0..0x4200 on newer/OLED units)
    if len(data) >= 0x4200:
        for off in range(0x3FC0, 0x4200 - 19):
            found = try_parse_nx_tag_at(off)
            if found is not None:
                return found

    return None


def extract_package3_from_zip(zip_path: Path | str) -> bytes:
    """Extract atmosphere/package3 from an official Atmosphere release zip."""
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for name in zf.namelist():
                norm = name.replace("\\", "/").lstrip("/")
                if norm.lower() == "atmosphere/package3" or norm.lower().endswith("/atmosphere/package3"):
                    return zf.read(name)
            # Fallback: plain package3 at root
            for name in zf.namelist():
                norm = name.replace("\\", "/").lstrip("/")
                if norm.lower() == "package3":
                    return zf.read(name)
    except zipfile.BadZipFile as exc:
        raise PatchError(f"Invalid zip archive: {exc}") from exc
    raise PatchError("atmosphere/package3 not found inside zip archive")


def extract_exosphere_from_package3(pkg3: bytes) -> Tuple[bytes, Package3Info]:
    """1. Extract embedded exosphere.bin from an Atmosphere package3 (PK31 + FSS0)."""
    if len(pkg3) < 0x800:
        raise PatchError("package3 is too small (< 0x800 bytes)")
    if pkg3[:4] != b"PK31":
        raise PatchError("PK31 magic not found in package3")

    meta_off = _read_le32(pkg3, 0x04)
    if meta_off + 0x20 > len(pkg3) or pkg3[meta_off : meta_off + 4] != b"FSS0":
        raise PatchError("FSS0 header not found in package3")

    cnt_off = _read_le32(pkg3, meta_off + 0x0C)
    cnt_count = _read_le32(pkg3, meta_off + 0x10)

    info = Package3Info(
        hos_micro=pkg3[meta_off + 0x15],
        hos_minor=pkg3[meta_off + 0x16],
        hos_major=pkg3[meta_off + 0x17],
        ams_micro=pkg3[meta_off + 0x19],
        ams_minor=pkg3[meta_off + 0x1A],
        ams_major=pkg3[meta_off + 0x1B],
        git_rev=_read_le32(pkg3, meta_off + 0x1C),
    )

    if cnt_count > 64 or cnt_off + cnt_count * 0x20 > len(pkg3):
        raise PatchError("Invalid FSS0 content table bounds")

    for i in range(cnt_count):
        e_off = cnt_off + i * 0x20
        c_off = _read_le32(pkg3, e_off + 0x00)
        c_size = _read_le32(pkg3, e_off + 0x04)
        c_type = pkg3[e_off + 0x08]
        c_name_raw = pkg3[e_off + 0x10 : e_off + 0x20]
        c_name = c_name_raw.split(b"\x00", 1)[0].decode("ascii", errors="ignore")

        if c_type == 1 and c_name == "exosphere":
            if c_size < 0x400 or c_off + c_size > len(pkg3):
                raise PatchError("Invalid exosphere segment bounds in package3")
            exo = pkg3[c_off : c_off + c_size]
            if exo[-4:] != b"LENY":
                raise PatchError("Missing trailing LENY marker in exosphere segment")
            info.exo_off = c_off
            info.exo_size = c_size
            return exo, info

    raise PatchError("exosphere content entry not found in package3")


def locate_loader_program_lz4(exo: bytes | bytearray) -> LoaderLayout:
    """2. Locate SecmonProgramLz4 inside loader_stub by decoding UncompressAndExecute()."""
    if len(exo) < 0x500 or exo[-4:] != b"LENY":
        raise PatchError("Invalid exosphere binary (size or LENY footer)")

    scan_end = min(len(exo) - 4, 0x800)

    regs = [0] * 32
    x3_movz_off = 0xFFFFFFFF
    x3_movk_off = 0xFFFFFFFF
    x3_is_64 = True

    for off in range(0, scan_end - 3, 4):
        insn = _read_le32(exo, off)
        pc = LOADER_BASE_ADDR + off

        # Reset register state on function prologue: stp x29, x30, [sp, #-imm]!
        if (insn & 0xFFC07FFF) == 0xA9807BFD:
            regs = [0] * 32
            x3_movz_off = 0xFFFFFFFF
            x3_movk_off = 0xFFFFFFFF
            continue

        # MOVZ Rd/Wd, #imm16, LSL #(hw*16)
        if (insn & 0x7F800000) == 0x52800000:
            sf = (insn >> 31) != 0
            hw = (insn >> 21) & 0x3
            imm16 = (insn >> 5) & 0xFFFF
            rd = insn & 0x1F
            if not sf and hw >= 2:
                continue
            regs[rd] = (imm16 << (hw * 16)) & 0xFFFFFFFFFFFFFFFF
            if rd == 3 and hw == 0:
                x3_movz_off = off
                x3_movk_off = 0xFFFFFFFF
                x3_is_64 = sf
            continue

        # MOVK Rd/Wd, #imm16, LSL #(hw*16)
        if (insn & 0x7F800000) == 0x72800000:
            sf = (insn >> 31) != 0
            hw = (insn >> 21) & 0x3
            imm16 = (insn >> 5) & 0xFFFF
            rd = insn & 0x1F
            if not sf and hw >= 2:
                continue
            mask = ~(0xFFFF << (hw * 16))
            regs[rd] = ((regs[rd] & mask) | (imm16 << (hw * 16))) & 0xFFFFFFFFFFFFFFFF
            if not sf:
                regs[rd] &= 0xFFFFFFFF
            if rd == 3 and hw == 1:
                x3_movk_off = off
            continue

        # ADRP Rd, page
        if (insn & 0x9F000000) == 0x90000000:
            immlo = (insn >> 29) & 0x3
            immhi = (insn >> 5) & 0x7FFFF
            rel = _sign_extend((immhi << 2) | immlo, 21) << 12
            rd = insn & 0x1F
            regs[rd] = ((pc & ~0xFFF) + rel) & 0xFFFFFFFFFFFFFFFF
            continue

        # ADD Rd, Rn, #imm12
        if (insn & 0x7F800000) == 0x11000000:
            sh = (insn >> 22) & 0x1
            imm12 = (insn >> 10) & 0xFFF
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if rn < 31 and rd < 31:
                regs[rd] = (regs[rn] + (imm12 << (12 if sh else 0))) & 0xFFFFFFFFFFFFFFFF
            continue

        # BL Uncompress(dst=x0, dst_size=x1, src=x2, src_size=x3)
        if (insn & 0xFC000000) == 0x94000000:
            if (
                (regs[0] >> 16) == 0x7C01
                and regs[2] > LOADER_BASE_ADDR + 0x200
                and regs[3] >= 0x1000
                and x3_movz_off != 0xFFFFFFFF
            ):
                file_off = regs[2] - LOADER_BASE_ADDR
                if file_off + regs[3] <= len(exo) - 4:
                    return LoaderLayout(
                        lz4_file_off=file_off,
                        lz4_size=regs[3],
                        max_dst_size=regs[1],
                        x3_movz_file_off=x3_movz_off,
                        x3_movk_file_off=x3_movk_off,
                        x3_is_64bit=x3_is_64,
                    )

    raise PatchError("Could not locate SecmonProgramLz4 inside loader_stub")


def ams_lz4_decompress(src: bytes | memoryview, max_dst_size: int) -> bytearray:
    """3. Exact replica of Atmosphere's secmon_loader_uncompress.cpp."""
    out = bytearray()
    src_len = len(src)
    src_off = 0

    while True:
        if src_off >= src_len:
            raise PatchError("Truncated LZ4 stream at control byte")
        control = src[src_off]
        src_off += 1

        lit_len = control >> 4
        if lit_len >= 0xF:
            while True:
                if src_off >= src_len:
                    raise PatchError("Invalid LZ4 literal length")
                ext = src[src_off]
                src_off += 1
                lit_len += ext
                if ext != 0xFF:
                    break

        if src_off + lit_len > src_len:
            raise PatchError("LZ4 literal read out of bounds")
        if max_dst_size > 0 and len(out) + lit_len > max_dst_size:
            raise PatchError("LZ4 literal exceeds TZRAM buffer capacity")

        out.extend(src[src_off : src_off + lit_len])
        src_off += lit_len

        if src_off >= src_len:
            break

        if src_off + 2 > src_len:
            raise PatchError("Truncated LZ4 match offset")
        wide_offset = src[src_off] | (src[src_off + 1] << 8)
        src_off += 2

        if wide_offset == 0 or wide_offset > len(out):
            raise PatchError("LZ4 backward offset out of range")

        match_extra = control & 0xF
        if match_extra >= 0xF:
            while True:
                if src_off >= src_len:
                    raise PatchError("Invalid LZ4 match length")
                ext = src[src_off]
                src_off += 1
                match_extra += ext
                if ext != 0xFF:
                    break

        match_len = match_extra + 4
        if max_dst_size > 0 and len(out) + match_len > max_dst_size:
            raise PatchError("LZ4 match exceeds TZRAM buffer capacity")

        if wide_offset >= match_len:
            start = len(out) - wide_offset
            out.extend(out[start : start + match_len])
        else:
            for _ in range(match_len):
                out.append(out[-wide_offset])

    return out


def decode_patched_stub(code: bytes | bytearray, off: int = 0) -> Optional[int]:
    """Decode our 5-instruction MOVZ/MOVK/MOVK/MOVK/RET GetDeviceId() stub."""
    if off + 20 > len(code):
        return None
    w0, w1, w2, w3, w4 = struct.unpack_from("<5I", code, off)
    if (
        (w0 & 0xFFE0001F) == 0xD2800000
        and (w1 & 0xFFE0001F) == 0xF2A00000
        and (w2 & 0xFFE0001F) == 0xF2C00000
        and (w3 & 0xFFE0001F) == 0xF2E00000
        and w4 == 0xD65F03C0
    ):
        return (
            (((w0 >> 5) & 0xFFFF) << 0)
            | (((w1 >> 5) & 0xFFFF) << 16)
            | (((w2 >> 5) & 0xFFFF) << 32)
            | (((w3 >> 5) & 0xFFFF) << 48)
        )
    return None


def locate_get_device_id(prog: bytes | bytearray) -> Tuple[int, int, Optional[int]]:
    """Locate ams::fuse::GetDeviceId() via dual caller+callee instruction lock.

    Returns (fn_off, ret_idx, existing_patched_id_or_None).
    """
    prog_len = len(prog)

    # Scan for `and xN, xM, #0x00ffffffffffffff` in DecryptDeviceUniqueData
    for off in range(24, prog_len - 15, 4):
        insn = _read_le32(prog, off)
        if (insn & 0xFFFFFC00) != 0x9240DC00:
            continue

        for d in range(-24, 12, 4):
            call_off = off + d
            if call_off < 0 or call_off + 4 > prog_len:
                continue

            bl_insn = _read_le32(prog, call_off)
            if (bl_insn & 0xFC000000) != 0x94000000:
                continue

            rel26 = _sign_extend(bl_insn & 0x03FFFFFF, 26) * 4
            fn_off = call_off + rel26
            if fn_off < 0 or fn_off + 20 > prog_len:
                continue

            existing_id = decode_patched_stub(prog, fn_off)
            if existing_id is not None:
                return fn_off, 4, existing_id

            fuse_reg_hits = 0
            has_lot1_reg = False
            ret_idx = 0
            scan_lim = min((prog_len - fn_off) // 4, 48)

            for k in range(scan_lim):
                w = _read_le32(prog, fn_off + k * 4)
                if w == 0xD65F03C0:  # ret
                    ret_idx = k
                    break
                ldr_masked = w & 0xFFFFFC00
                if ldr_masked in (
                    0xB9420400,  # FUSE_OPT_FAB_CODE     (+0x204)
                    0xB9420800,  # FUSE_OPT_LOT_CODE_0   (+0x208)
                    0xB9421000,  # FUSE_OPT_WAFER_ID     (+0x210)
                    0xB9421400,  # FUSE_OPT_X_COORDINATE (+0x214)
                    0xB9421800,  # FUSE_OPT_Y_COORDINATE (+0x218)
                ):
                    fuse_reg_hits += 1
                elif ldr_masked == 0xB9420C00:  # FUSE_OPT_LOT_CODE_1 (+0x20C -> GetEcid only)
                    has_lot1_reg = True

            if ret_idx >= 5 and fuse_reg_hits >= 3 and not has_lot1_reg:
                return fn_off, ret_idx, None

    raise PatchError("Could not verify ams::fuse::GetDeviceId() signature in program image")


def patch_get_device_id_in_program(prog: bytearray, target_id_56: int) -> Tuple[int, bool]:
    """4. Patch ams::fuse::GetDeviceId() in-place to return the target 56-bit DeviceId."""
    target_id_56 &= DEVICE_ID_56_MASK
    if target_id_56 == 0:
        raise PatchError("Target 56-bit DeviceId cannot be zero")

    fn_off, ret_idx, existing_id = locate_get_device_id(prog)
    already_patched = existing_id == target_id_56

    w0 = 0xD2800000 | (((target_id_56 >> 0) & 0xFFFF) << 5)
    w1 = 0xF2A00000 | (((target_id_56 >> 16) & 0xFFFF) << 5)
    w2 = 0xF2C00000 | (((target_id_56 >> 32) & 0xFFFF) << 5)
    w3 = 0xF2E00000 | (((target_id_56 >> 48) & 0xFFFF) << 5)
    w4 = 0xD65F03C0

    _write_le32(prog, fn_off + 0, w0)
    _write_le32(prog, fn_off + 4, w1)
    _write_le32(prog, fn_off + 8, w2)
    _write_le32(prog, fn_off + 12, w3)
    _write_le32(prog, fn_off + 16, w4)

    for k in range(5, ret_idx + 1):
        _write_le32(prog, fn_off + k * 4, 0xD503201F)  # nop

    return fn_off, already_patched


def build_patched_exosphere_from_exo(
    exo_bytes: bytes,
    target_id_56: int,
    pkg_info: Optional[Package3Info] = None,
) -> PatchResult:
    """5. Patch an exosphere binary, recompress with LZ4-HC, and run full self-verification."""
    target_id_56 &= DEVICE_ID_56_MASK
    if target_id_56 == 0:
        raise PatchError("Target 56-bit DeviceId cannot be zero")

    patched_exo = bytearray(exo_bytes)
    layout = locate_loader_program_lz4(patched_exo)
    old_lz4_size = layout.lz4_size

    prog = ams_lz4_decompress(
        memoryview(patched_exo)[layout.lz4_file_off : layout.lz4_file_off + layout.lz4_size],
        layout.max_dst_size,
    )

    fn_off, already_patched = patch_get_device_id_in_program(prog, target_id_56)

    compressed = lz4.block.compress(
        bytes(prog),
        mode="high_compression",
        compression=12,
        store_size=False,
    )
    new_lz4_size = len(compressed)

    if new_lz4_size <= 0:
        raise PatchError("LZ4-HC compression failed")

    # Compute available slot size: always at least layout.lz4_size; if re-patching a
    # previously shrunk exosphere.bin, any zero-filled slack up to LENY is also safe.
    slot_end = layout.lz4_file_off + layout.lz4_size
    if new_lz4_size > layout.lz4_size:
        trailing_end = len(patched_exo) - 4
        if all(b == 0 for b in patched_exo[slot_end:trailing_end]):
            max_slot = trailing_end - layout.lz4_file_off
        else:
            max_slot = layout.lz4_size
    else:
        max_slot = layout.lz4_size

    if new_lz4_size > max_slot:
        raise PatchError(
            f"Patched LZ4 stream ({new_lz4_size} B) exceeds SecmonProgramLz4 slot ({max_slot} B)"
        )

    if new_lz4_size > 0xFFFF and layout.x3_movk_file_off == 0xFFFFFFFF:
        raise PatchError("LZ4 size > 64 KiB without MOVK instruction in loader_stub")

    patched_exo[layout.lz4_file_off : layout.lz4_file_off + new_lz4_size] = compressed
    if new_lz4_size < layout.lz4_size:
        pad_start = layout.lz4_file_off + new_lz4_size
        pad_end = layout.lz4_file_off + layout.lz4_size
        patched_exo[pad_start:pad_end] = bytes(pad_end - pad_start)

    movz_base = 0xD2800003 if layout.x3_is_64bit else 0x52800003
    _write_le32(patched_exo, layout.x3_movz_file_off, movz_base | ((new_lz4_size & 0xFFFF) << 5))
    if layout.x3_movk_file_off != 0xFFFFFFFF:
        movk_base = 0xF2A00003 if layout.x3_is_64bit else 0x72A00003
        _write_le32(
            patched_exo,
            layout.x3_movk_file_off,
            movk_base | (((new_lz4_size >> 16) & 0xFFFF) << 5),
        )

    # Full in-RAM round-trip verification before touching disk
    try:
        verify_layout = locate_loader_program_lz4(patched_exo)
    except PatchError as exc:
        raise PatchError(f"Self-test failed (loader_stub relocation): {exc}") from exc

    if verify_layout.lz4_size != new_lz4_size:
        raise PatchError("Self-test failed: updated x3 immediate mismatch")

    try:
        verify_prog = ams_lz4_decompress(
            memoryview(patched_exo)[
                verify_layout.lz4_file_off : verify_layout.lz4_file_off + verify_layout.lz4_size
            ],
            verify_layout.max_dst_size,
        )
    except PatchError as exc:
        raise PatchError(f"Self-test failed (LZ4 decompression): {exc}") from exc

    if verify_prog != prog:
        raise PatchError("Self-test failed: decompressed program image mismatch")

    check_id = decode_patched_stub(verify_prog, fn_off)
    if check_id != target_id_56:
        raise PatchError("Self-test failed: patched GetDeviceId() value mismatch")

    return PatchResult(
        patched_exo=bytes(patched_exo),
        pkg_info=pkg_info,
        fn_off=fn_off,
        old_lz4_size=old_lz4_size,
        new_lz4_size=new_lz4_size,
        decompressed_size=len(prog),
        target_id_56=target_id_56,
        already_patched=already_patched,
    )


def build_patched_exosphere_from_package3(pkg3: bytes, target_id_56: int) -> PatchResult:
    """Extract exosphere from package3, patch GetDeviceId(), and self-verify."""
    exo, info = extract_exosphere_from_package3(pkg3)
    return build_patched_exosphere_from_exo(exo, target_id_56, pkg_info=info)


def inspect_binary(path: Path | str) -> InspectResult:
    """Inspect a package3, Atmosphere zip, or exosphere.bin and report patch status."""
    p = Path(path)
    raw = p.read_bytes()

    pkg_info: Optional[Package3Info] = None
    if zipfile.is_zipfile(p):
        source_kind = "zip"
        pkg3 = extract_package3_from_zip(p)
        exo, pkg_info = extract_exosphere_from_package3(pkg3)
    elif raw[:4] == b"PK31":
        source_kind = "package3"
        exo, pkg_info = extract_exosphere_from_package3(raw)
    elif len(raw) >= 0x500 and raw[-4:] == b"LENY":
        source_kind = "exosphere"
        exo = raw
    else:
        raise PatchError("Unrecognized input file (expected package3, Atmosphere .zip, or exosphere.bin)")

    layout = locate_loader_program_lz4(exo)
    prog = ams_lz4_decompress(
        memoryview(exo)[layout.lz4_file_off : layout.lz4_file_off + layout.lz4_size],
        layout.max_dst_size,
    )
    fn_off, _, existing_id = locate_get_device_id(prog)

    return InspectResult(
        source_kind=source_kind,
        pkg_info=pkg_info,
        exo_size=len(exo),
        lz4_file_off=layout.lz4_file_off,
        lz4_size=layout.lz4_size,
        decompressed_size=len(prog),
        fn_off=fn_off,
        is_patched=existing_id is not None,
        device_id_56=existing_id,
    )


def ensure_hekate_ini_secmon(ini_content: str) -> Tuple[str, bool]:
    """6. Ensure secmon=atmosphere/exosphere.bin is present in sysMMC CFW entries of hekate_ipl.ini."""
    crlf = "\r\n" in ini_content
    lines = ini_content.replace("\r\n", "\n").split("\n")

    sections = []
    for i, line in enumerate(lines):
        if line.startswith("[") and "]" in line:
            if sections:
                sections[-1][1] = i
            sections.append([i, len(lines), line])

    modified = False
    for start_idx, end_idx, header in reversed(sections):
        if header.strip() == "[config]":
            continue

        has_pkg3 = False
        has_secmon = False
        is_stock = False
        is_emummc = False
        is_sysmmc = "sysmmc" in header.lower()
        pkg3_line_idx = start_idx

        for i in range(start_idx + 1, end_idx):
            stripped = lines[i].strip()
            if stripped.startswith("fss0=atmosphere/package3"):
                has_pkg3 = True
                pkg3_line_idx = i
            elif stripped.startswith("secmon="):
                has_secmon = True
            elif stripped.startswith("stock=1"):
                is_stock = True
            elif stripped.startswith("emummcforce=1"):
                is_emummc = True
            elif stripped.startswith("emummc_force_disable=1"):
                is_sysmmc = True

        if has_pkg3 and is_sysmmc and not is_stock and not is_emummc and not has_secmon:
            lines.insert(pkg3_line_idx + 1, "secmon=atmosphere/exosphere.bin")
            modified = True

    if not modified:
        return ini_content, False

    nl = "\r\n" if crlf else "\n"
    return nl.join(lines), True


def write_file_atomic(target: Path, data: bytes) -> None:
    """Write bytes atomically via a temporary sibling file."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
    except Exception:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        raise
