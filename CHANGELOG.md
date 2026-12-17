# Changelog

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
