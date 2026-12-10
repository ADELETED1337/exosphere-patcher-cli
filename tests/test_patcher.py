# Unit tests for Exosphere Patcher CLI (self-contained, zero external fixtures)
# SPDX-License-Identifier: GPL-2.0-only

from __future__ import annotations

import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import lz4.block

from exosphere_patcher.cli import main as cli_main
from exosphere_patcher.core import (
    PatchError,
    build_patched_exosphere_from_exo,
    build_patched_exosphere_from_package3,
    ensure_hekate_ini_secmon,
    extract_device_id_from_cal0,
    inspect_binary,
    parse_device_id_text,
)

TEST_ID_56 = 0x0011223344556677
ALT_ID_56 = 0x00AABBCCDDEEFF11


def _build_synthetic_package3() -> bytes:
    """Construct a valid minimal PK31 + FSS0 + loader_stub + LZ4-compressed Secmon program."""
    # Fill with deterministic incompressible data so LZ4 stream size is >= 0x1000 (like real exosphere)
    prog = bytearray(0x4000)
    state = 0x12345678
    for i in range(0, len(prog), 4):
        state = (1664525 * state + 1013904223) & 0xFFFFFFFF
        struct.pack_into("<I", prog, i, state)
    # Clear code region around caller & callee with NOPs
    for i in range(0x300, 0x900, 4):
        struct.pack_into("<I", prog, i, 0xD503201F)  # nop

    # Place stock GetDeviceId() at +0x800
    fn_off = 0x800
    stock_fn = [
        0x90000000,  # adrp x0, 0
        0xF9400001,  # ldr  x1, [x0]
        0xB9420420,  # ldr  w0, [x1, #516]  (+0x204 FAB)
        0xB9420824,  # ldr  w4, [x1, #520]  (+0x208 LOT0)
        0xB9421022,  # ldr  w2, [x1, #528]  (+0x210 WAFER)
        0xB9421420,  # ldr  w0, [x1, #532]  (+0x214 X)
        0xB9421827,  # ldr  w7, [x1, #536]  (+0x218 Y)
        0xD65F03C0,  # ret
    ]
    for idx, w in enumerate(stock_fn):
        struct.pack_into("<I", prog, fn_off + idx * 4, w)

    # Caller at +0x400: bl +0x400; rev x19, x21; and x19, x19, #0x00ffffffffffffff
    caller_off = 0x400
    struct.pack_into("<I", prog, caller_off + 0, 0x94000100)
    struct.pack_into("<I", prog, caller_off + 4, 0xDAC00EB3)
    struct.pack_into("<I", prog, caller_off + 8, 0x9240DE73)

    comp = lz4.block.compress(bytes(prog), mode="high_compression", compression=12, store_size=False)
    slot_lz4_sz = len(comp)

    lz4_off = 0x1000
    exo = bytearray(lz4_off + slot_lz4_sz + 0x100)
    # UncompressAndExecute prologue at 0x1B8:
    # stp x29, x30, [sp, #-16]!
    # movz x3, #slot_lz4_sz
    # movz x1, #0xd800
    # adrp x2, 0x40031000
    # add  x2, x2, #0
    # movz x0, #0x0800
    # movk x0, #0x7c01, lsl #16
    # bl   +0x100
    struct.pack_into("<I", exo, 0x1B8, 0xA9BF7BFD)
    struct.pack_into("<I", exo, 0x1BC, 0xD2800003 | ((slot_lz4_sz & 0xFFFF) << 5))
    struct.pack_into("<I", exo, 0x1C0, 0xD29B0001)
    struct.pack_into("<I", exo, 0x1C4, 0xB0000002)
    struct.pack_into("<I", exo, 0x1C8, 0x91000042)
    struct.pack_into("<I", exo, 0x1CC, 0xD2810000)
    struct.pack_into("<I", exo, 0x1D0, 0xF2AF8020)
    struct.pack_into("<I", exo, 0x1D4, 0x94000040)

    exo[lz4_off : lz4_off + slot_lz4_sz] = comp
    exo[-4:] = b"LENY"

    # Build PK31 + FSS0 container
    exo_off = 0x1000
    pkg3 = bytearray(exo_off + len(exo))
    pkg3[0:4] = b"PK31"
    struct.pack_into("<I", pkg3, 0x04, 0x800)  # meta_off

    meta_off = 0x800
    pkg3[meta_off : meta_off + 4] = b"FSS0"
    struct.pack_into("<I", pkg3, meta_off + 0x0C, 0x900)  # cnt_off
    struct.pack_into("<I", pkg3, meta_off + 0x10, 1)      # cnt_count
    pkg3[meta_off + 0x15 : meta_off + 0x18] = bytes([0, 6, 23])  # HOS 23.6.0
    pkg3[meta_off + 0x19 : meta_off + 0x1C] = bytes([3, 12, 1])  # AMS 1.12.3
    struct.pack_into("<I", pkg3, meta_off + 0x1C, 0xCAFEBABE)

    # FSS0 entry 0 -> exosphere (type 1)
    e_off = 0x900
    struct.pack_into("<I", pkg3, e_off + 0x00, exo_off)
    struct.pack_into("<I", pkg3, e_off + 0x04, len(exo))
    pkg3[e_off + 0x08] = 1
    pkg3[e_off + 0x10 : e_off + 0x19] = b"exosphere"

    pkg3[exo_off : exo_off + len(exo)] = exo
    return bytes(pkg3)


class TestExospherePatcher(unittest.TestCase):
    def test_parse_device_id_text(self) -> None:
        self.assertEqual(parse_device_id_text("NX6211223344556677-0\n"), TEST_ID_56)
        self.assertEqual(parse_device_id_text("0x0011223344556677"), TEST_ID_56)
        self.assertEqual(parse_device_id_text("6311223344556677"), TEST_ID_56)
        self.assertEqual(parse_device_id_text("11223344556677"), TEST_ID_56)
        self.assertIsNone(parse_device_id_text("invalid"))
        self.assertIsNone(parse_device_id_text("0x0"))
        self.assertIsNone(parse_device_id_text(""))

    def test_extract_device_id_from_cal0(self) -> None:
        cal0 = bytearray(0x4400)
        cal0[0:4] = b"CAL0"
        cal0[0x544 : 0x544 + 20] = b"NX6211223344556677-0"
        self.assertEqual(extract_device_id_from_cal0(bytes(cal0)), TEST_ID_56)

        # Clear EccB233 and test OLED Rsa2048DeviceCertificate region
        cal0[0x544 : 0x544 + 20] = bytes(20)
        cal0[0x4084 : 0x4084 + 20] = b"NX63AABBCCDDEEFF11-0"
        self.assertEqual(extract_device_id_from_cal0(bytes(cal0)), ALT_ID_56)

        # Reject invalid magic
        cal0[0:4] = b"NOPE"
        self.assertIsNone(extract_device_id_from_cal0(bytes(cal0)))

    def test_patch_package3_and_repatch_exo(self) -> None:
        pkg3 = _build_synthetic_package3()
        res = build_patched_exosphere_from_package3(pkg3, TEST_ID_56)
        self.assertIsNotNone(res.pkg_info)
        assert res.pkg_info is not None
        self.assertEqual(res.pkg_info.ams_version, "1.12.3")
        self.assertEqual(res.pkg_info.hos_version, "23.6.0")
        self.assertEqual(res.fn_off, 0x800)
        self.assertFalse(res.already_patched)
        self.assertEqual(res.target_id_56, TEST_ID_56)

        # Re-patch already patched exosphere.bin with a different DeviceId
        res2 = build_patched_exosphere_from_exo(res.patched_exo, ALT_ID_56)
        self.assertEqual(res2.fn_off, 0x800)
        self.assertFalse(res2.already_patched)
        self.assertEqual(res2.target_id_56, ALT_ID_56)

        # Re-patch with same ID flags already_patched=True
        res3 = build_patched_exosphere_from_exo(res2.patched_exo, ALT_ID_56)
        self.assertTrue(res3.already_patched)

    def test_reject_zero_device_id(self) -> None:
        pkg3 = _build_synthetic_package3()
        with self.assertRaises(PatchError):
            build_patched_exosphere_from_package3(pkg3, 0)

    def test_hekate_ini_secmon(self) -> None:
        ini = (
            "[config]\r\n"
            "autoboot=0\r\n\r\n"
            "[CFW - sysMMC (Online Legit + Mod)]\r\n"
            "fss0=atmosphere/package3\r\n"
            "atmosphere=1\r\n"
            "emummc_force_disable=1\r\n\r\n"
            "[CFW - emuMMC (Offline)]\r\n"
            "fss0=atmosphere/package3\r\n"
            "emummcforce=1\r\n\r\n"
            "[Stock - sysMMC]\r\n"
            "fss0=atmosphere/package3\r\n"
            "stock=1\r\n"
            "emummc_force_disable=1\r\n"
        )
        updated, changed = ensure_hekate_ini_secmon(ini)
        self.assertTrue(changed)
        self.assertIn("fss0=atmosphere/package3\r\nsecmon=atmosphere/exosphere.bin\r\n", updated)
        # Exactly one insertion (sysMMC CFW only, not emuMMC or Stock)
        self.assertEqual(updated.count("secmon=atmosphere/exosphere.bin"), 1)

        # Idempotent second run
        updated2, changed2 = ensure_hekate_ini_secmon(updated)
        self.assertFalse(changed2)
        self.assertEqual(updated2, updated)

    def test_cli_sd_zip_and_verify(self) -> None:
        pkg3 = _build_synthetic_package3()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Test zip + PRODINFO via CLI
            zpath = root / "atmosphere-1.12.3.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("atmosphere/package3", pkg3)

            cal0 = bytearray(0x4400)
            cal0[0:4] = b"CAL0"
            cal0[0x544 : 0x544 + 20] = b"NX6211223344556677-0"
            cal_path = root / "donor_prodinfo.bin"
            cal_path.write_bytes(cal0)

            exo_out = root / "out_exo.bin"
            rc = cli_main([str(zpath), "--prodinfo", str(cal_path), "-o", str(exo_out)])
            self.assertEqual(rc, 0)
            self.assertTrue(exo_out.is_file())

            info = inspect_binary(exo_out)
            self.assertTrue(info.is_patched)
            self.assertEqual(info.device_id_56, TEST_ID_56)

            # 2. Test verify CLI exit code
            self.assertEqual(cli_main(["--verify", str(exo_out)]), 0)
            self.assertEqual(cli_main(["--verify", str(zpath)]), 0)

            # 3. Test fake Switch SD card auto-patching + hekate_ipl.ini repair
            sd = root / "SD"
            (sd / "atmosphere").mkdir(parents=True)
            (sd / "bootloader").mkdir(parents=True)
            (sd / "atmosphere" / "package3").write_bytes(pkg3)
            (sd / "bootloader" / "hekate_ipl.ini").write_text(
                "[CFW - sysMMC]\nfss0=atmosphere/package3\nemummc_force_disable=1\n",
                encoding="utf-8",
            )

            rc = cli_main([str(sd), "--device-id", "NX63AABBCCDDEEFF11-0"])
            self.assertEqual(rc, 0)
            sd_exo = sd / "atmosphere" / "exosphere.bin"
            self.assertTrue(sd_exo.is_file())
            self.assertEqual(inspect_binary(sd_exo).device_id_56, ALT_ID_56)
            self.assertIn(
                "secmon=atmosphere/exosphere.bin",
                (sd / "bootloader" / "hekate_ipl.ini").read_text(encoding="utf-8"),
            )
            self.assertTrue((sd / "switch" / "exosphere_patcher" / "device_id.txt").is_file())


if __name__ == "__main__":
    unittest.main()
