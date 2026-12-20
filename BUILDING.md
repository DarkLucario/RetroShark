# Build RetroShark

The build driver and helper tools are implemented in Rust in `src/bin/retroshark-tools.rs`.
Install Rust, JDK 17+, Android SDK platform 36/build-tools 36.0.0, and Android NDK 27.2.12479018.

Run the portable logic tests from the repository root with `cargo test --locked --manifest-path native/logic-rs/Cargo.toml`. The Android helper requires an Android target. Running every binary test directly on Windows can fail on Linux-specific symbols.

Build the arm64 app and package the speed components for arm64 and armv7.

```powershell
cargo run --locked --release --bin retroshark-tools -- build --android-sdk "$env:LOCALAPPDATA\Android\Sdk" --android-ndk "$env:LOCALAPPDATA\Android\Sdk\ndk\27.2.12479018"
```

Package only after the native artifacts have already been built:

```powershell
cargo run --locked --release --bin retroshark-tools -- build --package-only --android-sdk "$env:LOCALAPPDATA\Android\Sdk"
```

For a release APK, supply `--release-key <path>` and optionally `--key-alias <alias>`. The key
password is prompted by `apksigner`; it is not passed as a command-line argument. The normal
development build uses the local test key in `apk-build/debug.keystore`.

Build just the Rust speed agents/controllers with `build-speed`; add `--install` to copy the two
ABIs into the locations used by APK packaging:

```powershell
cargo run --locked --release --bin retroshark-tools -- build-speed --android-sdk "$env:LOCALAPPDATA\Android\Sdk" --install
```

Create a release signing key with `new-release-key`. It asks `keytool` interactively for a password
and refuses to overwrite an existing key:

```powershell
cargo run --locked --release --bin retroshark-tools -- new-release-key
```
