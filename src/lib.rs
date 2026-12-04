#[cfg(any(target_os = "android", test))]
mod query;
#[cfg(any(target_os = "android", test))]
mod scan;
#[cfg(any(target_os = "android", test))]
mod byte_scan;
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

#[cfg(any(target_os = "android", test))]
mod live;
#[cfg(target_os = "android")]
mod disasm;
