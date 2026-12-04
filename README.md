# RetroShark source (0.1.0)

RetroShark is an Android overlay for inspecting and editing the memory of games and emulators on rooted devices. The app is Java (`android/`); the native library and the root memory helper are Rust (`src/`, `src/bin/retroshark-memory.rs`); the speed engine is a separate Rust workspace (`native/speed-rs/`).

RetroShark is an independent project. It is not affiliated with or endorsed by GameGuardian; that name appears only where RetroShark reads or writes GameGuardian-compatible scripts, list files and logs.

## Requirements (Windows, PowerShell)

- JDK 17 or newer (`javac`, `jar`, `keytool` on PATH)
- Android SDK with platform `android-35` and build-tools (aapt, d8, zipalign, apksigner)
- Android NDK `27.2.12479018`
- Rust with targets `aarch64-linux-android` and `armv7-linux-androideabi`
- Python 3 (icon generation and APK packaging)

## Build

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -AndroidSdk "$env:LOCALAPPDATA\Android\Sdk" -AndroidNdk "$env:LOCALAPPDATA\Android\Sdk\ndk\27.2.12479018"
```

The APK is written to `build/RetroShark.apk`. After one full build, Java-only changes can use `-PackageOnly`.

## Signing

- With no `-SigningKey`, the script creates a local debug key at `apk-build/debug.keystore` the first time it runs. That key is only for testing. Do not commit or share it.
- For a release, create your own key once with `tools\new_release_key.ps1` (keytool asks for the password; the key is saved in your user folder, outside the project), then build with `-ReleaseKey path\to\key.p12`. apksigner asks for the password, or reads it from the `RETROSHARK_KEY_PASS` environment variable. Keep the key and password backed up: updates must be signed with the same key.

## Privacy

The main Rust build remaps the cargo home and project folder (`--remap-path-prefix`), so no local paths end up in the native library.

## Layout

- `android/`, `android-res/`, `AndroidManifest.xml`: app code and resources
- `assets/`: icon source, in-app guide, third-party licence texts
- `src/`: Rust native library and memory helper
- `native/speed-rs/`: speed agent and controller (arm64 and armv7)
- `references/`: test oracle tables used by the Rust self-tests
- `tools/build_launcher_icon.py`: generates the launcher icon from `assets/retroshark.svg`

## License

RetroShark is released under the MIT License; see `LICENSE`. Third-party components keep their own licences, whose texts are in `assets/`.
