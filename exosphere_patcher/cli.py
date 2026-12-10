# Exosphere Patcher CLI - Windows & cross-platform CLI / interactive UI
# Copyright (c) 2026
#
# SPDX-License-Identifier: GPL-2.0-only

from __future__ import annotations

import argparse
import ctypes
import io
import json
import os
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import List, Optional, Tuple

from . import __version__
from .core import (
    PatchError,
    PatchResult,
    build_patched_exosphere_from_exo,
    build_patched_exosphere_from_package3,
    ensure_hekate_ini_secmon,
    extract_device_id_from_cal0,
    extract_package3_from_zip,
    format_device_id,
    inspect_binary,
    parse_device_id_text,
    write_file_atomic,
)

ATMOSPHERE_RELEASES_API = "https://api.github.com/repos/Atmosphere-NX/Atmosphere/releases"
USER_AGENT = f"exosphere-patcher-cli/{__version__}"


# ---------------------------------------------------------------------------
# Console helpers (Windows VT100 colors + Explorer double-click detection)
# ---------------------------------------------------------------------------


def _enable_windows_ansi() -> bool:
    if os.name != "nt":
        return sys.stdout.isatty()
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
            if kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                return True
    except Exception:
        pass
    return False


_USE_COLOR = False


def _c(code: str, text: str) -> str:
    if not _USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def _ok(msg: str) -> None:
    print(f"{_c('92;1', '[OK]')} {msg}")


def _info(msg: str) -> None:
    print(f"{_c('96;1', '[*]')} {msg}")


def _warn(msg: str) -> None:
    print(f"{_c('93;1', '[!]')} {msg}")


def _err(msg: str) -> None:
    print(f"{_c('91;1', '[ERR]')} {msg}", file=sys.stderr)


def _launched_from_explorer() -> bool:
    """Return True if running in a dedicated Windows console spawned by Explorer."""
    if os.name != "nt":
        return False
    try:
        kernel32 = ctypes.windll.kernel32
        procs = (ctypes.c_uint32 * 4)()
        count = kernel32.GetConsoleProcessList(procs, 4)
        return count == 1
    except Exception:
        return False


def _app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path.cwd()


def _clean_user_path(raw: str) -> Path:
    cleaned = raw.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ('"', "'"):
        cleaned = cleaned[1:-1]
    return Path(cleaned).expanduser()


# ---------------------------------------------------------------------------
# SD card detection & DeviceId resolution
# ---------------------------------------------------------------------------


def detect_switch_sd_drives() -> List[Path]:
    """Scan drive letters D:..Z: on Windows for a Switch SD card containing atmosphere/package3."""
    found: List[Path] = []
    if os.name != "nt":
        return found
    for code in range(ord("D"), ord("Z") + 1):
        root = Path(f"{chr(code)}:\\")
        try:
            if (root / "atmosphere" / "package3").is_file():
                found.append(root)
        except OSError:
            continue
    return found


def is_sd_root(path: Path) -> bool:
    return path.is_dir() and (path / "atmosphere" / "package3").is_file()


def local_cache_file() -> Path:
    return _app_dir() / "device_id.txt"


def save_device_id_cache(path: Path, id_56: int) -> None:
    write_file_atomic(path, (format_device_id(id_56) + "\n").encode("ascii"))


def resolve_device_id(
    cli_device_id: Optional[str],
    cli_prodinfo: Optional[Path],
    sd_root: Optional[Path] = None,
) -> Tuple[Optional[int], Optional[str]]:
    """Resolve the 56-bit target DeviceId from explicit CLI flags or local/SD cache files."""
    if cli_device_id:
        parsed = parse_device_id_text(cli_device_id)
        if parsed is None:
            raise PatchError(
                f"Invalid DeviceId '{cli_device_id}' (expected hex like 0x0011223344556677 or NX...)"
            )
        return parsed, "--device-id"

    if cli_prodinfo:
        if not cli_prodinfo.is_file():
            raise PatchError(f"PRODINFO file not found: {cli_prodinfo}")
        with open(cli_prodinfo, "rb") as f:
            head = f.read(0x4400)
        parsed = extract_device_id_from_cal0(head)
        if parsed is None:
            raise PatchError(f"Could not extract DeviceId from decrypted CAL0 PRODINFO: {cli_prodinfo}")
        return parsed, str(cli_prodinfo)

    # Auto-search known device_id.txt locations
    id_candidates: List[Path] = [local_cache_file()]
    if Path.cwd().resolve() != _app_dir().resolve():
        id_candidates.append(Path.cwd() / "device_id.txt")
    if sd_root is not None:
        id_candidates.append(sd_root / "switch" / "exosphere_patcher" / "device_id.txt")

    for cand in id_candidates:
        if cand.is_file():
            try:
                parsed = parse_device_id_text(cand.read_text(encoding="utf-8", errors="ignore"))
                if parsed is not None:
                    return parsed, str(cand)
            except OSError:
                continue

    # Auto-search decrypted CAL0 PRODINFO locations
    cal_candidates: List[Path] = [
        _app_dir() / "PRODINFO",
        _app_dir() / "donor_prodinfo.bin",
    ]
    if sd_root is not None:
        cal_candidates.extend(
            [
                sd_root / "switch" / "exosphere_patcher" / "PRODINFO",
                sd_root / "PRODINFO",
            ]
        )

    for cand in cal_candidates:
        if cand.is_file():
            try:
                with open(cand, "rb") as f:
                    head = f.read(0x4400)
                parsed = extract_device_id_from_cal0(head)
                if parsed is not None:
                    return parsed, str(cand)
            except OSError:
                continue

    return None, None


# ---------------------------------------------------------------------------
# GitHub release download (--latest / --release)
# ---------------------------------------------------------------------------


def download_atmosphere_package3(tag: Optional[str] = None) -> Tuple[bytes, str]:
    """Download an official Atmosphere release zip from GitHub and extract atmosphere/package3."""
    if tag:
        api_url = f"{ATMOSPHERE_RELEASES_API}/tags/{tag}"
    else:
        api_url = f"{ATMOSPHERE_RELEASES_API}/latest"

    _info(f"Querying GitHub API ({tag or 'latest'})...")
    req = urllib.request.Request(api_url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            release = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise PatchError(f"Failed to contact GitHub API: {exc}") from exc

    rel_tag = release.get("tag_name", tag or "unknown")
    assets = release.get("assets", [])
    zip_asset = next(
        (a for a in assets if str(a.get("name", "")).lower().startswith("atmosphere-") and str(a.get("name", "")).lower().endswith(".zip")),
        None,
    )
    if not zip_asset:
        raise PatchError(f"No Atmosphere .zip asset found in release {rel_tag}")

    dl_url = zip_asset["browser_download_url"]
    name = zip_asset["name"]
    size_mb = zip_asset.get("size", 0) / (1024 * 1024)
    _info(f"Downloading {name} ({size_mb:.1f} MB)...")

    dl_req = urllib.request.Request(dl_url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(dl_req, timeout=60) as resp:
            zbytes = resp.read()
    except urllib.error.URLError as exc:
        raise PatchError(f"Failed to download {name}: {exc}") from exc

    with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
        for entry in zf.namelist():
            norm = entry.replace("\\", "/").lstrip("/").lower()
            if norm == "atmosphere/package3" or norm.endswith("/atmosphere/package3"):
                return zf.read(entry), rel_tag

    raise PatchError(f"atmosphere/package3 not found in downloaded archive {name}")


# ---------------------------------------------------------------------------
# Core workflows
# ---------------------------------------------------------------------------


def _print_patch_summary(res: PatchResult, out_path: Path, id_source: str) -> None:
    print()
    if res.pkg_info is not None:
        _ok(
            f"Atmosphere {res.pkg_info.ams_version} (HOS {res.pkg_info.hos_version}, "
            f"rev {res.pkg_info.git_rev:08x})"
        )
    _ok(f"DeviceId    : {format_device_id(res.target_id_56)} (from {id_source})")
    _ok(f"GetDeviceId : offset +0x{res.fn_off:X} patched & self-verified in RAM")
    _ok(
        f"LZ4-HC      : {res.old_lz4_size} B -> {res.new_lz4_size} B "
        f"(uncompressed {res.decompressed_size} B)"
    )
    _ok(f"Output      : {out_path} ({len(res.patched_exo)} bytes)")


def run_patch_input(
    input_path: Optional[Path],
    output_path: Optional[Path],
    target_id_56: int,
    id_source: str,
    fix_hekate: bool,
    save_sd_cache: bool,
    latest: bool = False,
    release_tag: Optional[str] = None,
) -> Path:
    sd_root: Optional[Path] = None

    if latest or release_tag:
        pkg3, _ = download_atmosphere_package3(release_tag)
        res = build_patched_exosphere_from_package3(pkg3, target_id_56)
        final_out = output_path or (_app_dir() / "exosphere.bin")
    else:
        assert input_path is not None
        if not input_path.exists():
            raise PatchError(f"Input path does not exist: {input_path}")

        if is_sd_root(input_path):
            sd_root = input_path
            pkg3_path = sd_root / "atmosphere" / "package3"
            _info(f"Switch SD card detected: {sd_root}")
            res = build_patched_exosphere_from_package3(pkg3_path.read_bytes(), target_id_56)
            final_out = output_path or (sd_root / "atmosphere" / "exosphere.bin")
        elif input_path.is_dir():
            raise PatchError(f"Directory does not contain atmosphere/package3: {input_path}")
        elif zipfile.is_zipfile(input_path):
            _info(f"Extracting atmosphere/package3 from {input_path.name}...")
            pkg3 = extract_package3_from_zip(input_path)
            res = build_patched_exosphere_from_package3(pkg3, target_id_56)
            final_out = output_path or (input_path.parent / "exosphere.bin")
        else:
            raw = input_path.read_bytes()
            if raw[:4] == b"PK31":
                res = build_patched_exosphere_from_package3(raw, target_id_56)
                final_out = output_path or (input_path.parent / "exosphere.bin")
            elif len(raw) >= 0x500 and raw[-4:] == b"LENY":
                res = build_patched_exosphere_from_exo(raw, target_id_56)
                default_out = (
                    input_path.with_name("exosphere_patched.bin")
                    if input_path.name.lower() == "exosphere.bin"
                    else input_path.parent / "exosphere.bin"
                )
                final_out = output_path or default_out
            else:
                raise PatchError(
                    f"Unsupported input file '{input_path.name}' "
                    "(expected package3, atmosphere-*.zip, exosphere.bin, or SD card root)"
                )

    write_file_atomic(final_out, res.patched_exo)
    _print_patch_summary(res, final_out, id_source)

    # Optionally update SD hekate_ipl.ini & cache device_id.txt on SD
    if sd_root is not None:
        if fix_hekate:
            ini_path = sd_root / "bootloader" / "hekate_ipl.ini"
            if ini_path.is_file():
                ini_text = ini_path.read_text(encoding="utf-8", errors="ignore")
                new_ini, changed = ensure_hekate_ini_secmon(ini_text)
                if changed:
                    write_file_atomic(ini_path, new_ini.encode("utf-8"))
                    _ok(f"hekate_ipl.ini updated with secmon=atmosphere/exosphere.bin ({ini_path})")
                else:
                    _ok("hekate_ipl.ini already configured (no change needed)")
            else:
                _warn(f"hekate_ipl.ini not found at {ini_path}")

        if save_sd_cache:
            sd_cache = sd_root / "switch" / "exosphere_patcher" / "device_id.txt"
            if not sd_cache.is_file():
                save_device_id_cache(sd_cache, target_id_56)
                _ok(f"Cached DeviceId on SD for on-console updater: {sd_cache}")

    return final_out


def run_verify(path: Path) -> None:
    if is_sd_root(path):
        exo_path = path / "atmosphere" / "exosphere.bin"
        if exo_path.is_file():
            path = exo_path
        else:
            path = path / "atmosphere" / "package3"

    info = inspect_binary(path)
    print()
    _info(f"File        : {path}")
    _info(f"Type        : {info.source_kind}")
    if info.pkg_info is not None:
        _info(
            f"Atmosphere  : {info.pkg_info.ams_version} "
            f"(HOS {info.pkg_info.hos_version}, rev {info.pkg_info.git_rev:08x})"
        )
    _info(
        f"Exosphere   : {info.exo_size} B (LZ4 {info.lz4_size} B @ +0x{info.lz4_file_off:X}, "
        f"uncompressed {info.decompressed_size} B)"
    )
    if info.is_patched and info.device_id_56 is not None:
        _ok(f"GetDeviceId : PATCHED -> {format_device_id(info.device_id_56)} (at +0x{info.fn_off:X})")
    else:
        _warn(f"GetDeviceId : STOCK (unpatched hardware fuse read at +0x{info.fn_off:X})")


# ---------------------------------------------------------------------------
# Interactive Windows UX
# ---------------------------------------------------------------------------


def _prompt_device_id(sd_root: Optional[Path] = None) -> Tuple[int, str]:
    while True:
        print()
        print("Enter your 56-bit donor DeviceId (hex, NX...-0), or drag & drop a decrypted PRODINFO file:")
        raw = input(_c("96;1", "> ")).strip()
        if not raw:
            continue

        maybe_path = _clean_user_path(raw)
        if maybe_path.is_file():
            with open(maybe_path, "rb") as f:
                head = f.read(0x4400)
            extracted = extract_device_id_from_cal0(head)
            if extracted is not None:
                _ok(f"Extracted DeviceId {format_device_id(extracted)} from {maybe_path.name}")
                _offer_save_local_id(extracted)
                return extracted, str(maybe_path)
            _err("File is not a valid decrypted CAL0 PRODINFO.")
            continue

        parsed = parse_device_id_text(raw)
        if parsed is not None:
            _ok(f"Parsed DeviceId: {format_device_id(parsed)}")
            _offer_save_local_id(parsed)
            return parsed, "interactive input"

        _err("Invalid DeviceId format. Example: 0x0011223344556677 or NX6311223344556677-0")


def _offer_save_local_id(id_56: int) -> None:
    cache = local_cache_file()
    ans = input(f"Save DeviceId to {cache.name} for future updates? [Y/n]: ").strip().lower()
    if ans in ("", "y", "yes", "o", "oui"):
        save_device_id_cache(cache, id_56)
        _ok(f"Saved to {cache}")


def _print_banner() -> None:
    print(_c("96;1", "=" * 62))
    print(_c("96;1", f"  Exosphere Patcher CLI v{__version__}  (Windows / Cross-Platform)"))
    print(_c("96;1", "  Zero-offset Atmosphere package3 -> exosphere.bin patcher"))
    print(_c("96;1", "=" * 62))


def run_interactive() -> int:
    _print_banner()

    while True:
        sd_drives = detect_switch_sd_drives()
        saved_id, saved_src = resolve_device_id(None, None, sd_drives[0] if sd_drives else None)

        print()
        if saved_id is not None:
            _ok(f"Active DeviceId : {format_device_id(saved_id)} ({saved_src})")
        else:
            _warn("Active DeviceId : not configured yet")

        if sd_drives:
            drives_str = ", ".join(str(d) for d in sd_drives)
            _ok(f"Switch SD card  : {drives_str}")
        else:
            _info("Switch SD card  : none auto-detected")

        print()
        print("  [1] Patch Switch SD card directly (exosphere.bin + hekate_ipl.ini)")
        print("  [2] Download latest official Atmosphere from GitHub & generate exosphere.bin")
        print("  [3] Patch a local file (package3, atmosphere-*.zip, or exosphere.bin)")
        print("  [4] Verify / inspect an existing exosphere.bin or package3")
        print("  [5] Configure / change saved DeviceId (or import from PRODINFO)")
        print("  [0] Exit")
        print()

        choice = input(_c("96;1", "Select an option [1-5, 0]: ")).strip()
        if choice in ("0", "q", "quit", "exit"):
            return 0

        try:
            if choice == "1":
                if sd_drives:
                    if len(sd_drives) == 1:
                        sd_path = sd_drives[0]
                    else:
                        for idx, d in enumerate(sd_drives, 1):
                            print(f"    ({idx}) {d}")
                        sel = input("Choose SD drive number: ").strip()
                        sd_path = sd_drives[int(sel) - 1]
                else:
                    raw = input("Enter SD card root path (e.g. E:\\): ")
                    sd_path = _clean_user_path(raw)

                dev_id, src = resolve_device_id(None, None, sd_path)
                if dev_id is None:
                    dev_id, src = _prompt_device_id(sd_path)
                run_patch_input(
                    input_path=sd_path,
                    output_path=None,
                    target_id_56=dev_id,
                    id_source=src or "config",
                    fix_hekate=True,
                    save_sd_cache=True,
                )

            elif choice == "2":
                dev_id, src = resolve_device_id(None, None, sd_drives[0] if sd_drives else None)
                if dev_id is None:
                    dev_id, src = _prompt_device_id()
                default_out = (
                    sd_drives[0] / "atmosphere" / "exosphere.bin"
                    if len(sd_drives) == 1
                    else _app_dir() / "exosphere.bin"
                )
                raw_out = input(f"Output path [Enter for {default_out}]: ").strip()
                out_path = _clean_user_path(raw_out) if raw_out else default_out
                run_patch_input(
                    input_path=None,
                    output_path=out_path,
                    target_id_56=dev_id,
                    id_source=src or "config",
                    fix_hekate=False,
                    save_sd_cache=False,
                    latest=True,
                )

            elif choice == "3":
                raw = input("Drag & drop (or paste) package3 / atmosphere.zip / exosphere.bin: ")
                in_path = _clean_user_path(raw)
                dev_id, src = resolve_device_id(None, None, in_path if is_sd_root(in_path) else None)
                if dev_id is None:
                    dev_id, src = _prompt_device_id()
                run_patch_input(
                    input_path=in_path,
                    output_path=None,
                    target_id_56=dev_id,
                    id_source=src or "config",
                    fix_hekate=True,
                    save_sd_cache=True,
                )

            elif choice == "4":
                raw = input("Drag & drop (or paste) exosphere.bin / package3 / atmosphere.zip: ")
                run_verify(_clean_user_path(raw))

            elif choice == "5":
                _prompt_device_id()

            else:
                _warn("Unknown option.")

        except (PatchError, ValueError, IndexError, OSError) as exc:
            _err(str(exc))


# ---------------------------------------------------------------------------
# Argument parser & main entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="exosphere-patcher-cli",
        description=(
            "Patch ams::fuse::GetDeviceId() directly from Atmosphere package3, "
            "release .zip, exosphere.bin, or Switch SD card into a verified exosphere.bin."
        ),
    )
    p.add_argument(
        "input",
        nargs="?",
        help="Path to package3, atmosphere-*.zip, exosphere.bin, or Switch SD card root (e.g. E:\\)",
    )
    p.add_argument(
        "-d",
        "--device-id",
        help="Target 56-bit DeviceId (e.g. 0x0011223344556677 or NX6311223344556677-0)",
    )
    p.add_argument(
        "-p",
        "--prodinfo",
        type=Path,
        help="Path to decrypted CAL0 PRODINFO file to extract DeviceId from",
    )
    p.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Output path for patched exosphere.bin (default: alongside input or SD/atmosphere/exosphere.bin)",
    )
    p.add_argument(
        "--latest",
        action="store_true",
        help="Download latest official Atmosphere release from GitHub and patch its package3",
    )
    p.add_argument(
        "--release",
        metavar="TAG",
        help="Download a specific Atmosphere release tag from GitHub (e.g. 1.12.2)",
    )
    p.add_argument(
        "--verify",
        action="store_true",
        help="Inspect input file (exosphere.bin / package3 / zip) without modifying anything",
    )
    p.add_argument(
        "--no-hekate-fix",
        action="store_true",
        help="Do not touch bootloader/hekate_ipl.ini when targeting a Switch SD card",
    )
    p.add_argument(
        "--save-id",
        action="store_true",
        help="Save resolved DeviceId to device_id.txt next to the executable",
    )
    p.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return p


def main(argv: Optional[List[str]] = None) -> int:
    global _USE_COLOR
    _USE_COLOR = _enable_windows_ansi()

    from_explorer = argv is None and _launched_from_explorer()
    exit_code = 0

    try:
        parser = build_parser()
        args = parser.parse_args(argv)

        # No arguments -> launch interactive Windows menu
        if not args.input and not args.latest and not args.release:
            exit_code = run_interactive()
            return exit_code

        if args.verify:
            if not args.input:
                parser.error("--verify requires an input path")
            run_verify(_clean_user_path(args.input))
            return 0

        input_path = _clean_user_path(args.input) if args.input else None
        sd_root = input_path if (input_path is not None and is_sd_root(input_path)) else None

        dev_id, id_source = resolve_device_id(args.device_id, args.prodinfo, sd_root)
        if dev_id is None:
            if sys.stdin.isatty():
                dev_id, id_source = _prompt_device_id(sd_root)
            else:
                raise PatchError(
                    "No DeviceId provided. Pass --device-id <hex>, --prodinfo <CAL0>, "
                    "or place a device_id.txt next to the executable."
                )

        if args.save_id:
            save_device_id_cache(local_cache_file(), dev_id)
            _ok(f"Saved DeviceId to {local_cache_file()}")

        run_patch_input(
            input_path=input_path,
            output_path=args.output,
            target_id_56=dev_id,
            id_source=id_source or "config",
            fix_hekate=not args.no_hekate_fix,
            save_sd_cache=True,
            latest=args.latest,
            release_tag=args.release,
        )
        return 0

    except KeyboardInterrupt:
        print("\nCancelled.")
        exit_code = 130
        return exit_code
    except PatchError as exc:
        _err(str(exc))
        exit_code = 1
        return exit_code
    finally:
        if from_explorer:
            try:
                print()
                input("Press Enter to exit...")
            except EOFError:
                pass
