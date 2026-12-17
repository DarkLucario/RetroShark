<p align="center">
  <img src="assets/retroshark.svg" alt="RetroShark logo" width="260">
</p>

# RetroShark
![Version](https://img.shields.io/badge/version-0.2-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Android%2011%2B%20(root)-brightgreen)
<a href="https://buymeacoffee.com/darklucario"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-support-FFDD00?logo=buymeacoffee&logoColor=black" alt="Buy Me a Coffee"></a>

RetroShark is a floating overlay that searches and edits the memory of emulators and native games on rooted Android devices. Find a value such as coins or stat points, narrow it down as it changes, then edit or freeze it, all without leaving the game.

> **AI-assisted disclaimer:** RetroShark was built with substantial help from AI coding assistants. AI tools helped write and review much of the code, documentation, release notes and promo material. The maintainer directed the work, and tested the results on a real device. Expect bugs, check results before relying on them, and report problems on the Issue Tracker.

![App Screenshot](docs/process-picker.png)

Tested on GBA (RetroArch - Dragon Ball Z Buu's Fury), DS (melonDS - Mario & Luigi Partners in Time), 3DS (Azahar - Mario & Luigi Super Star Saga + Bowser's Minions), PSP (PPSSPP - Metal Gear Solid Portable Ops), PS2 (NetherSX2 - NFL Street 2), GameCube (Dolphin - NFL Street 2), original Xbox (hakuX - NFL Street 2), Steam (DroidDeck - Brotato). (Untested: M64Plus FZ Pro (N64), DuckStation (PSX), Eden (Switch). Although untested, most memory editing is pretty universal, so its likely to work well in the untested environments. Also there are certain special cases, such as DroidDeck spawning two separate processes, one for itself and one for the game, same for M64Plus FZ Pro(I bought the pro for emulation so as a plus I get to use it for teseting.) I ran out of easy to test games for a few platforms so I'm going to go find some easy ones hopefully early next week since the semester ends on Tuesday. NFL Street 2 running on several different platforms became a really good baseline for finding a few differences for how emulators plot their memory maps. Very interesting and it did raise some major check points that slowed me down when it came to tracking down bugs between them. Overall, I feel like it really help tighten up the overall build as a whole. I hope you guys enjoy it!

Retroshark is an app that I was inspired to build from the nostalgia from my childhood for things like code breaker, gameshark, action replay, nitepr, cwcheat, game guardian, cheat engine, pkhex, etc. 

This app was specifically developed and tested on the Ayn Thor, so it supports various features for a dual screen handheld, and you can use either screen at will. This is essentially android tune of a standard cheat engine and memory browser.
* It automatically tracks and identifies your emulators and the games that those emulators are currently running while hiding system processes so the user can easily identify their game quickly. 
* You can save individual search results once you identify a value and create a per game profile that automatically loads saved addresses and values. 
* You can import already existing cheat formats for several consoles as well, and you can edit and modify them in the application. 
* Speedhack is built in for those extra slow tower defense games. 
* In the settings you can edit the overlay so the toolbars are either veritcal or horizontal.
* Fear not single screen android handheld and phone users, I have not forgotten you. Since the top screen on an Ayn Thor can mimick a single screen handheld device, I've made sure the app can function on an individual screen. For phone users, this doesn't help if you're playing ds or 3ds in portrait mode, so I've begun testing portrait orientation on my Red Magic 10 Pro.
* Touchscreen free. For devices with built in controls, I did my best to make sure you can navigate the entire application without touching the screen. 
* Hotkeys. These can help jump back and forth without touching the screen. 

## Prerequisites
* A **rooted** Android 11+ device (`arm64-v8a` or `armeabi-v7a`), **or** a non-rooted handheld with a built-in **Run script as Root** setting (such as the AYN Thor or AYN Odin — see [Non-Rooted Setup](#non-rooted-setup-ayn-thor--odin--run-script-as-root) below).
* Permission to draw over other apps (Android asks the first time RetroShark opens its overlay). Also you may want to turn off notifications in magisk to prevent a constant flood of notifications from the searches.

To build from source on Windows:
* JDK 17+ (`javac`, `jar`, `keytool` on PATH)
* Android SDK with platform `android-36` and build-tools `36.0.0` (aapt, d8, zipalign, apksigner)
* Android NDK `27.2.12479018`
* Rust with targets `aarch64-linux-android` and `armv7-linux-androideabi`

## Installation
1. Download `RetroShark.apk` from the [Releases Page](https://github.com/DarkLucario/RetroShark/releases) and install it:
   ```powershell
   adb install -r RetroShark.apk
   ```
   (Or copy the APK to the device and open it.)
2. Open RetroShark, grant root access in your root manager, and allow the overlay permission.

### Non-Rooted Setup (AYN Thor / Odin — "Run script as Root")
Some handhelds are **not rooted** but have a built-in **Run script as Root** option in Settings. On those you need **one small script file**, and no Magisk or `su`. Other non-rooted phones and tablets are not supported, because RetroShark needs root access to read another app's memory.

**First-time setup**
1. Install `RetroShark.apk` (v0.2 or newer).
2. Download **`retroshark-root-bridge.sh`** from the [Releases Page](https://github.com/DarkLucario/RetroShark/releases) into the device's `Download` folder, or push it with ADB:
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

* New in v0.2, still experimental: Cheat Engine `.CT` tables, pointer scanner, Auto Assembler, debugger and data-structure tools

The full list is in [RELEASE-FEATURES.md](RELEASE-FEATURES.md), changes are in [CHANGELOG.md](CHANGELOG.md), and an in-app guide is under Help.

### Source layout
* `android/`, `android-res/`, `AndroidManifest.xml`: app code and resources
* `src/`: Rust native library and the root memory helper (`src/bin/retroshark-memory.rs`)
* `native/speed-rs/`: speed agent and controller (arm64 and armv7)
* `assets/`: icon source, in-app guide, third-party licence texts
* `references/`: test oracle tables used by the Rust self-tests
* `tools/`: root bridge scripts for non-rooted AYN devices

The Rust build remaps the cargo home and project folder (`--remap-path-prefix`), so no local paths end up in the native library.

## Contributing & Support
* Found a bug? Open an issue on the [Issue Tracker](https://github.com/DarkLucario/RetroShark/issues). Include the emulator, game, device and Android version.
* Want to contribute? Fork the repository and open a pull request. Never commit signing keys or build output.

RetroShark is an independent project. It is not affiliated with or endorsed by GameGuardian; that name appears only where RetroShark reads or writes GameGuardian-compatible scripts, list files and logs. Only use it on games you own, and not in online or competitive play.

## License
Distributed under the MIT License. See `LICENSE` for more information. Third-party components keep their own licences, whose texts are in `assets/licenses/`.
