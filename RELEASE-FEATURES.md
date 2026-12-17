# RetroShark Release Feature List

RetroShark is a controller-first Android memory editor, game-hacking overlay, and speed/cheat toolkit powered by a native Rust scanning engine.

> **AI-assisted disclaimer:** RetroShark was built with substantial help from AI coding assistants. AI tools helped write and review much of the code, documentation, these release notes and the promo material. The maintainer directed the work, and tested the results on a real device. This is a pre-release: expect bugs and check results before relying on them.

---

## Core Memory Search & Editing
- **Multi-threaded Native Search Engine (`retroshark-memory`):** Parallel `pread`-backed scanning across readable regions plus `process_vm_readv` scatter-gather refinement.
- **Full Data Type & Multi-Type Support:** Byte (`B`), Word (`W`), Dword (`D`), Qword (`Q`), Float (`F`), Double (`E`), XOR (`X`), Auto, UTF-8/UTF-16 Text (`T`/`T16`), AoB hex masks, and multi-type bitmask selection.
- **Advanced Search Operators:** Exact, Not Equal, Greater/Less Than, Between (`~`), Outside, Unknown/Fuzzy, Increased/Decreased/Changed/Unchanged, Group searches (ordered/unordered), XOR offset expressions, and encrypted search.
- **0-Result Refinement Protection:** Prompts to keep previous results instead of wiping your list on an accidental 0-match refinement.
- **Guarded Writes & Undo/Redo:** PID + start-token verification with byte-level readback checks, plus multi-step Undo (`↶`) and Redo (`↷`).
- **Auto-Pause Options:** Optional automatic pause on workspace reopen and **Pause target during scan**.

## Memory Browser & Analysis
- **Continuous Cross-Region Scrolling:** Seamlessly scroll through all readable memory regions in the target process with a dedicated 2-thread page loader and 1-page lookahead prefetch.
- **Rich Cell Views:** Byte (Hex/Decimal), ASCII replacement mode, Word/Dword/Qword/Float/Double typed columns, ARM64/ARM/Thumb disassembly, pointer color classification, and light-blue search-result highlights.
- **Responsive Controller Navigation:** Single focus-bound byte highlight (no after-images), vertical column-preserving D-pad stepping, direct `0F` → right-toolbar navigation to any aligned tab, and clean `address · value` readout in the second info-bar row.
- **Inline Controller Editing:** Press `Y` on any byte/result to step individual hex or decimal digits with the D-pad (`Start` saves, `A` opens the full edit dialog).
- **Analysis Tools:** Hash + Entropy, bounded YARA-style byte-rule scanning, Baseline capture/compare, Disassembly, and **Pointer Map Capture & Cross-Restart Diff** for finding static base pointers. Full YARA compatibility, larger-file analysis, editable/expandable pattern widgets, and persistent pointer-chain tools are not complete.

## Saved List, Cheats & Scripting
- **Saved List & Profiles:** Freeze values (with configurable intervals), custom names/types, **Save Profile**, **Load Profile**, **Convert to Cheat**, and **Convert to File**.
- **All-Console Cheat Engine (`ImportedCheats`, `CheatLibrary`):** Imports these formats:
  - CWCheat, including multi-write types 4 and 8
  - RetroArch `.cht`, both RAM and code entries
  - PS1/N64 GameShark with serial repeaters
  - PS2 PNACH, including extended and `patch=0`
  - GBA CodeBreaker and DS Action Replay
  - GameCube/Wii Action Replay and Gecko (00–05 writes and fills), plus Dolphin OnFrame patches
  - Saturn Action Replay and Dreamcast CodeBreaker
  - NES, SNES, Genesis and Master System Pro Action Replay, Game Boy GameShark, and PC Engine codes

  Codes are decoded when they are switched on, using the verified emulator RAM bank for NES, SNES, GB/GBC, Genesis, SMS, PC Engine, Saturn, Dreamcast, PS1, N64, PS2, PSP, GBA, DS and GameCube/Wii. A small RAM bank can be anchored by a known address and value, and the value is read back to confirm it. Game Genie, ROM-patch, encrypted, conditional/ASM and Switch Atmosphère codes are listed with the reason they can't be used. Binary cheat databases and conditional/pointer/loop opcode interpreters are not supported.
- **Cheat Browser:** Has Pin, checkbox and Active columns. Tapping a cheat opens Edit Cheat, where you can edit the name and the codes and use Open in RAM. Codes are plain hexadecimal, such as `10351790 0000012C`, separated by semicolons. **Selected** turns all checked cheats on or off in one guarded batch. When exactly one RAM candidate holds the game ID, cheat RAM is verified automatically.
- **Lua 5.4 Scripting (`mlua`):** Execute GameGuardian-compatible Lua scripts with an interactive script prompt/UI bridge.

## Speedhack & Floating Overlay
- **Native ARM64 & ARM32 Speedhack (`retroshark_speed`):** Safe, lease-guarded time scaling (`0.1×` to `1000×`), Time Jump, and Unrandomizer across game libraries and optional system timers, with coalesced instant rate switching.
- **Quick Floating Icon Speed Cluster:** Long-press the floating overlay icon to reveal 3 equal-sized quick buttons — **Current Speed** to the right of the logo (tap for full speed dialog), **Rewind** (slow down) above Speed, and **Fast Forward** (speed up) below Speed, keeping consistent orientation on either side of the screen.

## Emulator, PC/Proton & Dual-Screen Support
- **Process Window & Game-ID Detector:** Automatic game title, region, and box/app icon detection for emulators (Dolphin, RetroArch, PPSSPP, Azahar, NetherSX2, DuckStation, Yuzu/Sudachi/Eden, Vita3K, Flycast, Winlator/HakuX/DroidDeck `.exe` games) plus `[arch] [pid] [size]` process metadata.
- **Dual-Screen & Controller-First UI:** Instant Top/Bottom display switching (`Select + LB`), bottom-docked tab toolbars across Memory/Saved/Cheats/Analysis/Settings, right ↔ left toolbar wrapping, configurable hotkeys/button mapping, on-screen hex/numeric keyboard, Peek transparency, 8 color themes (Charcoal, OLED Black, Teal Terminal, Emerald, Cobalt, Electric Cyan, Amber Gold, Violet), and edge-to-edge solid or see-through side toolbars.
- **Consistent Window Layout:** Every bottom toolbar has the same height, padding and divider as the one in Settings. This covers Memory, Saved, Cheats, Analysis and Speed, plus the search and edit window footers. Search, value-edit and cheat-edit windows reach the bottom of the screen. In search and saved results, the address, value and name are centered under their column titles. Window Opacity is a 0–100% slider that you can step with the D-pad or with − and +.
- **Speed Hotkeys:** Select+Up and Select+Down change the speed, and Select+X turns speed on or off. They work even while the overlay is minimized.

---

## Cheat Engine-style tools (new in v0.2, experimental)
- `.CT` table import/export, saved-entry hotkeys, pointer scanner, Auto Assembler, structure views, Lua timers, forms and trainers, an ARM64 debugger, and an optional Cheat Engine server for ADB connections. See [CHANGELOG.md](CHANGELOG.md) for scope and limits.

## Scope and validation notes

- Broader release validation remains open for the physical-controller latency and device/font/provider matrix, the intermittent pale-overlay report, timer behavior across more devices, ARM32 app/root UI integration, and additional allocator/region variants.

RetroShark is an independent project. It is not affiliated with or endorsed by GameGuardian; that name is used only to describe file and script compatibility.
