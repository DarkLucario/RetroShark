# Changelog

## v0.3

Android version code 4 · Rust package 0.3.0

### Rust migration

The 44 planned logic units now run through the Rust engine. The Android UI, system services, platform XML parser and Java object references stay on the JVM. The original Java implementations remain available for comparison.

| Area | Units | What changed |
| --- | ---: | --- |
| Values and queries | 12 | Typed and bitfield values, freeze rules, address filtering, integer limits, memory searches, structure text, query syntax, numeric fields, bit sets and byte buffers |
| Analysis | 7 | Memory regions, memory views, analysis, structure dissection, pointer scanning, ELF symbols and module selection |
| Files and lists | 11 | Numeric results, address groups, table XML, saved-list interchange, snapshots, trainer generation, saved lists, profiles, symbols, type definitions and diagnostics |
| Emulators and cheats | 4 | Emulator memory, imported cheats, library management and game identification |
| Root connection | 6 | Root bridge, live reader, speed client, session cleanup, transaction callbacks and process catalog |
| Workspace | 4 | Extracted workspace helpers, undo and redo, edit type preferences and search result updates |

### Changes for users

- The process picker now classifies and formats entries in batches. Search results and saved lists also transfer groups of rows in a single native call.
- Edit history retains object identity, drops redo entries after a new edit and enforces its size limit. Edit type preferences are cleaned up when loaded and retain up to 512 entries.
- Search edits keep verified values and remove overlapping stale aliases. Invalid indexes and out-of-bounds copies report Android-compatible exceptions.
- Table and structure imports use Android XML parsing followed by Rust interpretation. Saved-entry conversion and XML export preserve groups, hotkeys, pointer offsets and activation hints.
- Session cleanup checks file locations before removing temporary results. Transaction failures preserve the original exceptions and rollback causes.
- Root and live-reader handling now checks response lengths and incomplete reads. Speed status parsing and emulator game identification cover additional numeric and text edge cases.

### Build and repository

- Added the portable `native/logic-rs` crate, JNI bindings, saved-list and table data transfer code, and locked Rust dependencies.
- Removed personal notes, the process screenshot and device-specific details from the published source. Region tests use synthetic paths and addresses. The original expected classifications are unchanged.
- Expanded ignore rules for local work, diagnostic output, build artifacts and credentials.

### Verification and known limitations

- The conversion checks included 43 portable Rust tests and 1,172 exact XML replay cases per implementation. Test-only readers make XML error locations reproducible. Production uses Android's real reader.
- The Android build succeeded. On Windows, the full host test command encounters Linux-only helper symbols. The library suite also reports an existing overlap between the scanner hint and the clock control in `android::ui_tests::panels_fit`.
- The conversion covers the listed logic. Experimental Cheat Engine features remain experimental.

## v0.2

### Fixed
* **Editing no longer hangs at "Preparing Value…"** on non-rooted AYN devices. The root bridge could deadlock while passing a request to its helper.
* **RetroShark can reach the root bridge with SELinux on.** Before, Android blocked the connection and the app showed "Thor root bridge unavailable" even though the bridge was running.
* **The setup script works from the Run script as Root screen.** That screen runs each line separately, so the longer v0.1.1 script could not run properly.
* Stuck root requests now time out and can be canceled over the root bridge.

### Changed
* **One-line, one-file setup** for non-rooted AYN devices. The script takes everything else from the installed APK, replaces an outdated bridge, and closes Settings when it succeeds.
* The process picker shows the detected game's title under emulator and PC-game processes.

### Added (experimental)
These are new Cheat Engine-style tools. They build and pass their own checks, but most have not been fully tested inside the app or against Cheat Engine. Try them on something you can afford to lose, and please report problems.
* **Tables:** import and export `.CT` tables (numeric and pointer entries; scripts and unsupported types are skipped and reported), hotkeys for saved entries, and dropdown values.
* **Scanning:** limit byte-pattern scans to one module, custom alignment and last-digit filters, writable/executable/private filters, and unknown-value scans for text and byte patterns.
* **Pointers:** multi-level pointer scanner with save, load and rescan, plus Cheat Engine v1 `.scandata` import.
* **Analysis:** named snapshots, symbols, structure and bitfield views, and more YARA-style rule conditions.
* **Scripting:** Auto Assembler with guarded writes and rollback, Lua timers and forms, and Lua trainer export.
* **Debugger (ARM64):** registers, single step, hardware watchpoints and software breakpoints.
* **Cheat Engine server:** off until you start it. It is limited to the game you attached, accepts only ADB-forwarded or root connections, and stops when the game closes.
