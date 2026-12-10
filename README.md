# Exosphere Patcher CLI

[![Build Windows CLI](https://github.com/ADELETED1337/exosphere-patcher-cli/actions/workflows/build.yml/badge.svg)](https://github.com/ADELETED1337/exosphere-patcher-cli/actions/workflows/build.yml)
[![License: GPL v2](https://img.shields.io/badge/License-GPL_v2-blue.svg)](LICENSE)

**Exosphere Patcher CLI** is a standalone Windows (and cross-platform) PC companion to [exosphere-patcher](https://github.com/ADELETED1337/exosphere-patcher). It patches `ams::fuse::GetDeviceId()` directly from an official Atmosphère `package3`, release `.zip`, `exosphere.bin`, or Switch SD card into a version-matched, RAM-verified `exosphere.bin` — **no Atmosphere recompilation or Switch boot required**.

---

## Why?

When running a Nintendo Switch with a transplanted/recovered `PRODINFO` partition (see [Averne's writeup](https://averne.github.io/posts/250529_busehac-mount/busehac-mount.html#addendum-flashing-another-consoles-prodinfo)), Atmosphère's Secure Monitor (`exosphere`) must return the matching 56-bit `DeviceId` and be loaded via `secmon=atmosphere/exosphere.bin` in Hekate.

If your console can no longer boot CFW (for example, right after a new Horizon OS update while waiting for a fresh Atmosphère release), you can't run the on-console `.nro` first. **Exosphere Patcher CLI** lets you generate the exact patched `exosphere.bin` directly on your Windows PC in under a second — and even update your SD card and `hekate_ipl.ini` automatically.

---

## Features

- **Zero Hardcoded Offsets (Future-Proof):**
  - Dynamically parses `PK31` + `FSS0` from `package3` (or extracts `atmosphere/package3` straight from an official `atmosphere-*.zip`).
  - Tracks AArch64 instructions across `ams::secmon::loader::UncompressAndExecute()` to locate `SecmonProgramLz4` and its compressed size immediate (`x3`).
  - Decompresses with an exact replica of Atmosphère's `secmon_loader_uncompress.cpp`.
  - Locates `ams::fuse::GetDeviceId()` via dual caller (`DecryptDeviceUniqueData` `0x00FFFFFFFFFFFFFF` mask) + callee (Tegra fuse register offsets `+0x204..+0x218`, excluding `LOT_CODE_1`) verification.
  - Injects the 56-bit return stub, recompresses with **LZ4-HC max (`level 12`)**, and runs a full in-RAM round-trip decompression + instruction verification before writing atomically.
- **Simple Windows UX (Double-Click, Drag & Drop, or CLI):**
  - Double-click `exosphere-patcher-cli.exe` for a clean interactive menu with **automatic Switch SD card detection** (`D:\`–`Z:\`).
  - Drag & drop a `package3`, an `atmosphere-*.zip`, an `exosphere.bin`, or your SD card drive onto `exosphere-patcher-cli.exe`.
  - Download & patch the **latest official Atmosphère release** directly from GitHub (`--latest`).
  - Extract your 56-bit `DeviceId` automatically from a decrypted `CAL0` `PRODINFO` (supports both `EccB233` and OLED `Rsa2048` certificates) or remember it in `device_id.txt`.
  - Automatically ensures `secmon=atmosphere/exosphere.bin` is present under sysMMC CFW entries in `bootloader/hekate_ipl.ini` (leaving `emuMMC` and `Stock` untouched).
  - Built-in `--verify` inspector to check whether any `exosphere.bin` is stock or patched and display the embedded `DeviceId`.

---

## Usage (EN / FR)

### Windows Quick Start (No Python required)
Download `exosphere-patcher-cli.exe` from [Releases](https://github.com/ADELETED1337/exosphere-patcher-cli/releases):
- **Interactive mode:** Double-click `exosphere-patcher-cli.exe` and follow the menu (auto-detects your Switch SD card).
- **Drag & drop:** Drag `package3`, `atmosphere-*.zip`, or your SD card onto `exosphere-patcher-cli.exe`.

### CLI Examples

```powershell
# 1. Patch your Switch SD card directly (writes atmosphere\exosphere.bin & repairs hekate_ipl.ini)
.\exosphere-patcher-cli.exe E:\ --device-id 0x0011223344556677 --save-id

# 2. Extract DeviceId from a decrypted donor PRODINFO and patch an official Atmosphere zip
.\exosphere-patcher-cli.exe .\atmosphere-1.12.2.zip --prodinfo .\donor_prodinfo.bin -o .\exosphere.bin

# 3. Download latest official Atmosphere from GitHub and generate exosphere.bin (uses saved device_id.txt)
.\exosphere-patcher-cli.exe --latest -o E:\atmosphere\exosphere.bin

# 4. Patch a standalone package3 file
.\exosphere-patcher-cli.exe .\package3 --device-id NX6311223344556677-0 -o .\exosphere.bin

# 5. Verify whether an exosphere.bin is stock or patched (and check embedded DeviceId)
.\exosphere-patcher-cli.exe --verify E:\atmosphere\exosphere.bin
```

### Utilisation rapide (Français)
1. Télécharge `exosphere-patcher-cli.exe` depuis les [Releases](https://github.com/ADELETED1337/exosphere-patcher-cli/releases) (ou lance `python exosphere_patcher_cli.py`).
2. Double-clique sur `exosphere-patcher-cli.exe` :
   - **Option 1** : patche directement ta carte SD Switch détectée (`atmosphere\exosphere.bin` + vérification de `bootloader\hekate_ipl.ini`).
   - **Option 2** : télécharge la dernière release officielle d'Atmosphère depuis GitHub et génère directement `exosphere.bin`.
   - **Option 3** : patche un fichier local (`package3`, `atmosphere-*.zip` ou `exosphere.bin`).
   - **Option 4** : vérifie un `exosphere.bin` existant (stock vs patché + DeviceId intégré).
3. Au premier lancement, entre ton `DeviceId` (ou glisse ton `PRODINFO` décrypté) et sauvegarde-le dans `device_id.txt` : les prochaines mises à jour se feront en 1 clic !

---

## Running from Source & Building Locally

Requires Python 3.10+:

```powershell
pip install -r requirements.txt

# Run unit tests
python -m unittest discover -s tests -v

# Run CLI
python exosphere_patcher_cli.py --help

# Build standalone Windows .exe
pip install pyinstaller
pyinstaller --onefile --console --clean --name exosphere-patcher-cli exosphere_patcher_cli.py
```

---

## Credits & License

- **[Atmosphère-NX](https://github.com/Atmosphere-NX/Atmosphere)** for `exosphere`, `PK31`/`FSS0`, and `secmon_loader_uncompress.cpp`.
- **[Averne](https://averne.github.io/posts/250529_busehac-mount/busehac-mount.html#addendum-flashing-another-consoles-prodinfo)** for documenting the 56-bit `GetDeviceId()` behavior and `secmon` setup.
- Licensed under **GNU General Public License v2.0** ([LICENSE](LICENSE)).
