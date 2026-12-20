//! RetroShark logic moved out of Java. Plain Rust only: no Android or JNI code here, so every
//! module can be tested on the PC. `src/logic_jni.rs` in the app crate exposes it to Java.

#![forbid(unsafe_code)]

pub mod address_filter;
pub mod address_groups;
pub mod analysis_snapshot_store;
pub mod android_casefold;
pub mod auto_assembler_commit;
pub mod bitfield_value;
pub mod cheat_library;
pub mod cheat_table_xml;
pub mod decimal;
pub mod diagnostics;
pub mod edit_history;
pub mod edit_type_history;
pub mod elf_symbol_loader;
pub mod emulator_memory;
pub mod emulator_tools;
pub mod freeze_rules;
pub mod imported_cheats;
pub mod integer_limits;
pub mod java;
pub mod json;
pub mod live_bytes;
pub mod live_reader;
pub mod live_saved_list;
pub mod live_symbols;
pub mod live_type_database;
pub mod live_value;
pub mod live_workspace;
pub mod long_bit_set;
pub mod memory_analysis;
pub mod memory_regions;
pub mod memory_search_value;
pub mod memory_view;
pub mod module_scan_scope;
pub mod numeric_fields;
pub mod numeric_results;
pub mod pointer_scanner;
pub mod process_catalog;
pub mod root_bridge;
pub mod saved_interop;
pub mod saved_profiles;
pub mod search_edit_updates;
pub mod search_syntax;
pub mod session_attachment;
pub mod speed_client;
pub mod structure_dissector;
pub mod structure_text_value;
pub mod text_query;
pub mod trainer_generator;
