#[cfg(any(target_os = "android", test))]
mod query;
#[cfg(any(target_os = "android", test))]
mod scan;
#[cfg(any(target_os = "android", test))]
mod byte_scan;
#[cfg(any(target_os = "android", test))]
pub mod bitfield;
#[cfg(any(target_os = "android", test))]
pub mod pointer_scan;
#[cfg(any(target_os = "android", test))]
pub mod assembler;
#[cfg(any(target_os = "android", test))]
pub mod code_analysis;
#[cfg(any(target_os = "android", test))]
pub mod ceserver;
#[cfg(any(target_os = "android", test))]
pub mod ce_lua;
#[cfg(any(target_os = "android", test))]
pub mod symbol_dissector;
#[cfg(any(target_os = "android", test))]
pub mod gfx_inspect;
#[cfg(any(target_os = "android", test))]
pub mod debugger;
#[cfg(any(target_os = "android", test))]
pub mod auto_assembler;
#[cfg(any(target_os = "android", test))]
pub mod veh_dbg;
#[cfg(any(target_os = "android", test))]
pub mod process_options;
#[cfg(any(target_os = "android", test))]
pub mod process_regions;
#[cfg(any(target_os = "android", test))]
mod cwcheat;
#[cfg(any(target_os = "android", test))]
mod game_id;
#[cfg(any(target_os = "android", test))]
mod cheat_profile;
#[cfg(any(target_os = "android", test))]
mod mixed_group;
#[cfg(any(target_os = "android", test))]
mod local_tools;
#[cfg(any(target_os = "android", test))]
mod saved_entries;
#[cfg(any(target_os = "android", test))]
mod script;
#[cfg(any(target_os = "android", test))]
mod gg_lua;
#[cfg(any(target_os = "android", test))]
mod android;
#[cfg(target_os = "android")]
mod logic_jni;

#[cfg(any(target_os = "android", test))]
mod live;
#[cfg(target_os = "android")]
mod disasm;
