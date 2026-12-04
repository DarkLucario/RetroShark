<p align="center">
  <img src="assets/retroshark.svg" alt="RetroShark logo" width="260">
</p>

# RetroShark
![Version](https://img.shields.io/badge/version-0.1.0-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Android%2011%2B%20(root)-brightgreen)

RetroShark is a floating overlay that searches and edits the memory of emulators and native games on rooted Android devices. Find a value such as coins or stat points, narrow it down as it changes, then edit or freeze it, all without leaving the game.

![App Screenshot](docs/screenshot.png)

> **AI-assisted disclaimer:** RetroShark was built with substantial help from AI coding assistants. AI tools helped write and review much of the code, documentation, release notes and promo material. The maintainer directed the work, and tested the results on a real device. Expect bugs, check results before relying on them, and report problems on the Issue Tracker.

Tested on DS (melonDS), 3DS (Azahar), GBA (RetroArch), PSP (PPSSPP), PS2 (NetherSX2), GameCube (Dolphin), original Xbox (hakuX) and native Android games.

## Prerequisites
* A **rooted** Android 11+ device (arm64-v8a or armeabi-v7a)
* Permission to draw over other apps (Android asks the first time RetroShark opens its overlay)

To build from source on Windows (PowerShell):
* JDK 17+ (`javac`, `jar`, `keytool` on PATH)
* Android SDK with platform `android-35` and build-tools (aapt, d8, zipalign, apksigner)
* Android NDK `27.2.12479018`
* Rust with targets `aarch64-linux-android` and `armv7-linux-androideabi`
* Python 3 (icon generation and APK packaging)

## Installation
1. Download `RetroShark.apk` from the [Releases Page](https://github.com/DarkLucario/RetroShark/releases) and install it:
   ```powershell
   adb install -r RetroShark.apk
   ```
   (Or copy the APK to the device and open it.)
2. Open RetroShark, grant root access in your root manager, and allow the overlay permission.

To build the APK yourself instead:
```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -AndroidSdk "$env:LOCALAPPDATA\Android\Sdk" -AndroidNdk "$env:LOCALAPPDATA\Android\Sdk\ndk\27.2.12479018"
```
The APK is written to `build/RetroShark.apk`. After one full build, Java-only changes can use `-PackageOnly`. With no `-SigningKey`, the script creates a local test key at `apk-build/debug.keystore`; do not commit or share it. For your own releases, create a key once with `tools\new_release_key.ps1` and build with `-ReleaseKey path\to\key.p12`.

## Usage
1. Start your game, then tap the floating RetroShark icon and pick the game's process. The header shows the game as `<game> [<region>] [<id>]`.
2. **Search** for the current value (for example, 250 Dev Points).
3. Change the value in game, then **Refine** with the new value. Repeat until only a few results remain.
4. Tap a result to **Edit** it; turn on **Freeze** in the edit window to hold the value. Writes are checked against the process and read back to confirm.

More features:
* Data types Byte, Word, Dword, Qword, Float, Double, XOR, text and byte patterns; fuzzy and range searches
* Hex/ASCII memory editor with inline editing
* Saved lists, profiles, and cheat import (CWCheat, PNACH, Action Replay, Gecko, GameShark, RetroArch `.cht` and more)
* Speed control (0.1x to 1000x), Lua 5.4 scripts, controller-first navigation and dual-screen support

The full list is in [RELEASE-FEATURES.md](RELEASE-FEATURES.md), and an in-app guide is under Help.

### Source layout
* `android/`, `android-res/`, `AndroidManifest.xml`: app code and resources
* `src/`: Rust native library and the root memory helper (`src/bin/retroshark-memory.rs`)
* `native/speed-rs/`: speed agent and controller (arm64 and armv7)
* `assets/`: icon source, in-app guide, third-party licence texts
* `references/`: test oracle tables used by the Rust self-tests
* `tools/`: icon generator and release-key helper

The Rust build remaps the cargo home and project folder (`--remap-path-prefix`), so no local paths end up in the native library.

## Contributing & Support
* Found a bug? Open an issue on the [Issue Tracker](https://github.com/DarkLucario/RetroShark/issues). Include the emulator, game, device and Android version.
* Want to contribute? Fork the repository and open a pull request. Never commit signing keys or build output.

RetroShark is an independent project. It is not affiliated with or endorsed by GameGuardian; that name appears only where RetroShark reads or writes GameGuardian-compatible scripts, list files and logs. Only use it on games you own, and not in online or competitive play.

## License
Distributed under the MIT License. See `LICENSE` for more information. Third-party components keep their own licences, whose texts are in `assets/licenses/`.
