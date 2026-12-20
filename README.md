<p align="center">
  <img src="assets/retroshark.svg" alt="RetroShark logo" width="260">
</p>

# RetroShark
![Version](https://img.shields.io/badge/version-0.3-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Android%2011%2B%20(root)-brightgreen)

RetroShark is an Android overlay for searching, editing and freezing values in games you own. It supports touch controls, controller navigation, hotkeys, and single- or dual-screen layouts.

Version 0.3 moves the remaining planned application logic into Rust. Java still provides Android screens, system services and platform integrations. See the [changelog](CHANGELOG.md) for the migration scope and [build guide](BUILDING.md) for source builds.

> **AI-assisted development** — AI coding assistants contributed to the implementation, tests and documentation. Verify results before relying on them.

### Highlights

* Narrow searches as a value changes, then save results in per-game profiles.
* Import supported cheat formats and edit saved lists from the overlay.
* Choose horizontal or vertical toolbars and place the overlay on either display on compatible devices.

## Prerequisites
* A **rooted** Android 11+ device (`arm64-v8a` or `armeabi-v7a`), **or** a non-rooted handheld with a built-in **Run script as Root** setting (such as the AYN Thor or AYN Odin — see [Non-Rooted Setup](#non-rooted-setup-ayn-thor--odin--run-script-as-root) below).
* Permission to draw over other apps (Android asks the first time RetroShark opens its overlay). Also you may want to turn off notifications in magisk to prevent a constant flood of notifications from the searches.

To build from source on Windows:
* JDK 17+ (`javac`, `jar`, `keytool` on PATH)
* Android SDK with platform `android-36` and build-tools `36.0.0` (aapt, d8, zipalign, apksigner)
* Android NDK `27.2.12479018`
* Rust with targets `aarch64-linux-android` and `armv7-linux-androideabi`

## Installation
1. Download `RetroShark.apk` from the [releases page](../../releases) and install it:
   ```powershell
   adb install -r RetroShark.apk
   ```
   (Or copy the APK to the device and open it.)
2. Open RetroShark, grant root access in your root manager, and allow the overlay permission.

### Non-Rooted Setup (AYN Thor / Odin — "Run script as Root")
Some handhelds are **not rooted** but have a built-in **Run script as Root** option in Settings. On those you need **one small script file**, and no Magisk or `su`. Other non-rooted phones and tablets are not supported, because RetroShark needs root access to read another app's memory.

**First-time setup**
1. Install `RetroShark.apk` (v0.2 or newer).
2. Download **`retroshark-root-bridge.sh`** from the [releases page](../../releases) into the device's `Download` folder, or push it with ADB:
   ```powershell
   adb push retroshark-root-bridge.sh /sdcard/Download/
   ```
3. On the handheld, open **Settings → Thor settings** (or **Odin settings**) → **Run script as Root** and pick `retroshark-root-bridge.sh`.
4. Settings closes by itself after a second or two. That means the root bridge is running.
5. Open RetroShark and allow the overlay permission. Your running apps and games are now listed.

**Good to know**
* **Run the script again after every restart** of the device, and after updating RetroShark. Running it twice does no harm.
* Keep the file as it is. The settings screen runs each line of a script separately, so it has to stay **one line**. It unpacks the real script and the memory helper from the installed APK, so there is nothing else to copy.
* To stop the bridge, run `retroshark-root-bridge-stop.sh` the same way, or restart the device.
* Only the RetroShark app can connect to the bridge, and SELinux stays on.
* Delete any `retroshark-root-bridge` files left over from v0.1.1.

**If it does not work**
| What you see | What to do |
|---|---|
| Settings stays open | The bridge did not start. Check that RetroShark v0.2 or newer is installed, then run the script again. |
| "Thor root bridge unavailable" in RetroShark | Run the script again, then tap the refresh button at the top right. |
| An edit hangs at "Preparing Value…" | An old bridge is still running. Run the v0.2 script once. |

This setup was tested on an AYN Thor. The Odin has the same option but has not been tested.

To build the APK yourself instead:
```powershell
cargo run --locked --release --bin retroshark-tools -- build --android-sdk "$env:LOCALAPPDATA\Android\Sdk" --android-ndk "$env:LOCALAPPDATA\Android\Sdk\ndk\27.2.12479018"
```
The APK is written to `build/RetroShark.apk`. After a full build, Java-only changes can add `--package-only`. The development build creates a local test key at `apk-build/debug.keystore`; do not commit or share it. For a release key, run `cargo run --locked --release --bin retroshark-tools -- new-release-key`, then build with `--release-key path\to\key.p12`.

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

* Experimental Cheat Engine support includes `.CT` tables, pointer scanning, Auto Assembler, debugging and data structures.

The full list is in [RELEASE-FEATURES.md](RELEASE-FEATURES.md), changes are in [CHANGELOG.md](CHANGELOG.md), and an in-app guide is under Help.

### Source layout
* `native/logic-rs/` contains the portable logic and host tests. `src/logic_jni.rs` connects the Android app to that crate.
* `android/`, `android-res/`, `AndroidManifest.xml`: app code and resources
* `src/`: Rust native library and the root memory helper (`src/bin/retroshark-memory.rs`)
* `native/speed-rs/`: speed agent and controller (arm64 and armv7)
* `assets/`: icon source, in-app guide, third-party licence texts
* `references/`: test oracle tables used by the Rust self-tests
* `tools/`: root bridge scripts for non-rooted AYN devices

The Rust build remaps the cargo home and project folder (`--remap-path-prefix`), so no local paths end up in the native library.

## Contributing
* Report bugs on the [issue tracker](../../issues). Remove personal information, device identifiers, file paths and saved data from examples before posting.
* Want to contribute? Fork the repository and open a pull request. Never commit signing keys or build output.

RetroShark is an independent project. It is not affiliated with or endorsed by GameGuardian; that name appears only where RetroShark reads or writes GameGuardian-compatible scripts, list files and logs. Only use it on games you own, and not in online or competitive play.

## License
Distributed under the MIT License. See `LICENSE` for more information. Third-party components keep their own licences, whose texts are in `assets/licenses/`.
