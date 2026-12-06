# RetroShark speed engine — Rust port

Rust port of `native/speed` (agent v5, ABI 4). Same command line, stdout protocol, error texts and
shared-memory layout as the C/C++ version, so the Java client and an already-injected C agent keep
working with it. The Rust version is the default engine packaged by the Rust `retroshark-tools` CLI.

| Crate | Replaces | Output |
|---|---|---|
| `agent/` (`#![no_std]` cdylib) | `agent.c`, `scale.h`, `protocol.h` | `libretroshark_speed.so` |
| `controller/` (std binary, `libc`) | `controller.cpp`, `protocol.h` | `libretroshark_speed_control.so` |

## Build

    cargo run --locked --release --bin retroshark-tools -- build-speed --android-sdk "$env:LOCALAPPDATA\Android\Sdk"

By default, outputs go to `build\speed-arm64-rs` and `build\speed-arm-rs`. Add `--install` to
populate `build\speed-arm64` and `build\speed-arm` for APK packaging. To build the C/C++ fallback,
run `tools\build_speed.ps1`, then package those selected outputs with
`cargo run --locked --release --bin retroshark-tools -- build --package-only --android-sdk <sdk>`.

## Test on the Thor (same procedure as the C version)

    adb push build\speed-arm64-rs\libretroshark_speed_control.so /data/local/tmp/ds-rs-control
    adb push build\speed-arm64-rs\libretroshark_speed.so /data/local/tmp/ds-rs-agent.so
    adb shell chmod 755 /data/local/tmp/ds-rs-control
    adb shell -T /data/local/tmp/ds-rs-control selftest /data/local/tmp/ds-rs-agent.so

Expect the same TEST lines as the C build and a final `PASS speed selftest`. Repeat with the
`speed-arm-rs` pair for ARM32 (SR-08 runs both). These fixtures own their target children and need no root.
Also run the concurrent-hook regression for each ABI:

    adb shell -T /data/local/tmp/ds-rs-control selftest-contention /data/local/tmp/ds-rs-agent.so

Expect `PASS speed contention selftest`. It drives four timer-calling threads through 1x, 2x,
0.5x, 1000x and reset, checks per-thread progress and monotonic output, and verifies that the
injected clock hook was actually reached. It is separate from the original self-test protocol.

## Windows / Thor review — 2026-11-30

Both crates built and linked for both ABIs with NDK 27.2.12479018. The initial full Rust suites and all four C/Rust cross-pair suites passed on the Thor. The subsequent timeline aliasing fix separates lock-protected state from the concurrently accessed atomic fallback. After that fix, both full suites and both new four-thread contention suites passed. The Rust variant is now the default engine in `retroshark-tools`. The 2026-11-30 production APK contains both Rust ABIs, installs with the project's existing signer, and launches on the Thor. See `work/speed-rust-review-20261130/REVIEW.md`. No parity score changed.

## Earlier verification (Linux, Rust 1.97)

- Both crates type-check for `aarch64-linux-android` and `armv7-linux-androideabi`.
- The agent links for both ABIs with no imports, no PLT/JMPREL, no constructors, a DT_HASH table
  and only RELATIVE relocations — everything `relocate()` in the controller requires.
- At that earlier checkpoint, controller linking and device tests were pending; the Windows / Thor review above supersedes that limitation.

## Differences from the C/C++ build (intentional)

- Agent links with `-Bsymbolic` and defines a dummy `rust_eh_personality` on ARM32 (needed by
  compiler_builtins' 64-bit division tables; never called because panics abort).
- aarch64 builds with `-C target-feature=-outline-atomics` (set by `retroshark-tools`; set
  `CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS` yourself if you run cargo directly) (same intent as `-mno-outline-atomics`);
  rustc prints a harmless "unstable feature" warning for it.
- The controller refuses an agent that uses RELR packed relocations instead of silently skipping them.
- A failing Engine constructor does not run the reset destructor (`armed` flag), matching C++ semantics.

## Cline task prompt

> Work in the project root. Read native/speed-rs/README.md.
> Run `cargo run --locked --release --bin retroshark-tools -- build-speed --android-sdk "$env:LOCALAPPDATA\Android\Sdk"`.
> Fix any compile or link errors in native/speed-rs only, keeping behaviour identical to native/speed.
> Then run the ARM64 and ARM32 self-tests on the Thor exactly as in the README and compare every TEST
> line with the C build's results in progress.md (SR-08). Report the outputs. Do not use -Install
> or change the Rust build tool until both self-tests print "PASS speed selftest".
