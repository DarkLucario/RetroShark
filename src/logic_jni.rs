//! JNI entry points for `android/com/retroshark/app/NativeLogic.java`.
//!
//! Each entry point reads its Java arguments, calls the plain-Rust logic in `native/logic-rs`,
//! and either returns the result or throws the same Java exception class and message the Java
//! version threw. A `null` array or text throws `NullPointerException`, as the Java code did.
//! Strings cross as UTF-16, so emoji and lone surrogates reach the logic unchanged.

use jni_sys::{
    JNIEnv, jboolean, jbooleanArray, jbyteArray, jclass, jdouble, jint, jlong, jlongArray,
    jobjectArray, jsize, jstring, jvalue,
};
use retroshark_logic::java::JavaError;
use retroshark_logic::memory_analysis;
use retroshark_logic::elf_symbol_loader;
use retroshark_logic::module_scan_scope;
use retroshark_logic::pointer_scanner::{self, CePointerMap, Chain, Index};
use retroshark_logic::structure_dissector::{self, Field};
use retroshark_logic::{
    address_filter, address_groups, analysis_snapshot_store, bitfield_value, cheat_library,
    cheat_table_xml, diagnostics, edit_type_history, emulator_memory, emulator_tools, freeze_rules,
    imported_cheats, integer_limits, live_bytes, live_reader, live_saved_list, live_symbols,
    live_type_database, live_value, long_bit_set, memory_regions, memory_search_value, memory_view,
    numeric_fields, numeric_results, process_catalog, root_bridge, saved_interop, saved_profiles,
    search_edit_updates, search_syntax, session_attachment, speed_client, structure_text_value,
    text_query, trainer_generator,
};

/// A Java exception is pending; the entry point returns `null` and Java sees the exception.
struct Thrown;

type Jni<T> = Result<T, Thrown>;

/// Looks up a JNI function, treating a missing table entry as a failure.
macro_rules! jni {
    ($env:expr, $name:ident) => {
        (**$env).$name.ok_or(Thrown)?
    };
}

/// # Safety
/// `env` must be the valid JNI environment of the current thread.
unsafe fn pending(env: *mut JNIEnv) -> bool {
    // SAFETY: `env` is valid per the caller's contract.
    unsafe { (**env).ExceptionCheck.is_none_or(|check| check(env) != 0) }
}

/// Throws `class` (a JNI path) built with its `(String)` constructor; `None` passes `null`.
///
/// # Safety
/// `env` must be the valid JNI environment of the current thread.
unsafe fn throw(env: *mut JNIEnv, class: &str, message: Option<&[u16]>) -> Thrown {
    // SAFETY: `env` is valid per the caller's contract; every reference passed back to JNI was
    // just returned by it, and the message buffer outlives the `NewString` call.
    let result: Jni<()> = unsafe {
        (|| {
            let name = std::ffi::CString::new(class).map_err(|_| Thrown)?;
            let class = jni!(env, FindClass)(env, name.as_ptr());
            if class.is_null() {
                return Err(Thrown);
            }
            let constructor = jni!(env, GetMethodID)(
                env,
                class,
                c"<init>".as_ptr(),
                c"(Ljava/lang/String;)V".as_ptr(),
            );
            if constructor.is_null() {
                return Err(Thrown);
            }
            let text = match message {
                Some(units) => {
                    let length = jsize::try_from(units.len()).map_err(|_| Thrown)?;
                    jni!(env, NewString)(env, units.as_ptr(), length)
                }
                None => std::ptr::null_mut(),
            };
            let argument = jvalue { l: text };
            let exception = jni!(env, NewObjectA)(env, class, constructor, &argument);
            if !exception.is_null() {
                jni!(env, Throw)(env, exception);
            }
            Ok(())
        })()
    };
    let _ = result;
    Thrown
}

/// # Safety
/// `env` must be the valid JNI environment of the current thread.
unsafe fn throw_java(env: *mut JNIEnv, error: &JavaError) -> Thrown {
    // SAFETY: forwarded caller contract.
    // Android words bounds errors its own way ("length=N; index=I"); the app throws that wording.
    let class = match error.class {
        "IOException" => "java/io/IOException",
        "NoSuchElementException" => "java/util/NoSuchElementException",
        "IllegalStateException" => "java/lang/IllegalStateException",
        _ => error.jni_class(),
    };
    unsafe { throw(env, class, error.message_for_android()) }
}

/// # Safety
/// `env` must be the valid JNI environment of the current thread.
unsafe fn throw_null(env: *mut JNIEnv) -> Thrown {
    // SAFETY: forwarded caller contract.
    unsafe { throw(env, "java/lang/NullPointerException", None) }
}

/// Copies a Java `byte[]`; `null` throws `NullPointerException`.
///
/// # Safety
/// `env` must be valid and `array` a live local reference or null.
unsafe fn read_bytes(env: *mut JNIEnv, array: jbyteArray) -> Jni<Vec<u8>> {
    if array.is_null() {
        // SAFETY: forwarded caller contract.
        return Err(unsafe { throw_null(env) });
    }
    // SAFETY: `array` is a live non-null `byte[]`; the buffer holds exactly `length` bytes.
    unsafe {
        let length = jni!(env, GetArrayLength)(env, array);
        let mut bytes = vec![0u8; usize::try_from(length).map_err(|_| Thrown)?];
        if length > 0 {
            jni!(env, GetByteArrayRegion)(env, array, 0, length, bytes.as_mut_ptr().cast());
        }
        if pending(env) { Err(Thrown) } else { Ok(bytes) }
    }
}

/// Copies a Java `String` as UTF-16 units; `null` gives `None`.
///
/// # Safety
/// `env` must be valid and `text` a live local reference or null.
unsafe fn read_text(env: *mut JNIEnv, text: jstring) -> Jni<Option<Vec<u16>>> {
    if text.is_null() {
        return Ok(None);
    }
    // SAFETY: `text` is a live non-null `String`; the buffer holds exactly `length` units.
    unsafe {
        let length = jni!(env, GetStringLength)(env, text);
        let mut units = vec![0u16; usize::try_from(length).map_err(|_| Thrown)?];
        if length > 0 {
            jni!(env, GetStringRegion)(env, text, 0, length, units.as_mut_ptr());
        }
        if pending(env) {
            Err(Thrown)
        } else {
            Ok(Some(units))
        }
    }
}

/// # Safety
/// `env` must be the valid JNI environment of the current thread.
unsafe fn new_bytes(env: *mut JNIEnv, bytes: &[u8]) -> Jni<jbyteArray> {
    // SAFETY: the new array has exactly `bytes.len()` elements, all written from `bytes`.
    unsafe {
        let length = jsize::try_from(bytes.len()).map_err(|_| Thrown)?;
        let array = jni!(env, NewByteArray)(env, length);
        if array.is_null() {
            return Err(Thrown);
        }
        if length > 0 {
            jni!(env, SetByteArrayRegion)(env, array, 0, length, bytes.as_ptr().cast());
        }
        Ok(array)
    }
}

/// # Safety
/// `env` must be the valid JNI environment of the current thread.
unsafe fn new_text(env: *mut JNIEnv, text: &str) -> Jni<jstring> {
    let units: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: forwarded caller contract.
    unsafe { new_text_units(env, &units) }
}

/// Builds a Java `String[]` from `rows`.
///
/// # Safety
/// `env` must be valid; every row is copied into a fresh Java `String`.
unsafe fn new_texts(env: *mut JNIEnv, rows: &[String]) -> Jni<jobjectArray> {
    // SAFETY: the new array has exactly `rows.len()` elements, each a freshly created `String`.
    unsafe {
        let length = jsize::try_from(rows.len()).map_err(|_| Thrown)?;
        let name = std::ffi::CString::new("java/lang/String").map_err(|_| Thrown)?;
        let class = jni!(env, FindClass)(env, name.as_ptr());
        if class.is_null() {
            return Err(Thrown);
        }
        let array = jni!(env, NewObjectArray)(env, length, class, std::ptr::null_mut());
        if array.is_null() {
            return Err(Thrown);
        }
        for (index, row) in rows.iter().enumerate() {
            let units: Vec<u16> = row.encode_utf16().collect();
            let size = jsize::try_from(units.len()).map_err(|_| Thrown)?;
            let text = jni!(env, NewString)(env, units.as_ptr(), size);
            if text.is_null() {
                return Err(Thrown);
            }
            let slot = jsize::try_from(index).map_err(|_| Thrown)?;
            jni!(env, SetObjectArrayElement)(env, array, slot, text);
            jni!(env, DeleteLocalRef)(env, text);
            if pending(env) {
                return Err(Thrown);
            }
        }
        Ok(array)
    }
}

/// Writes `values` into a Java `boolean[]`, never past its end.
///
/// # Safety
/// `env` must be valid and `array` a live non-null `boolean[]`.
unsafe fn write_bools(env: *mut JNIEnv, array: jbooleanArray, values: &[bool]) -> Jni<()> {
    // SAFETY: `bool` has the same one-byte layout as `jboolean`, and the length is clamped to
    // the array's own length so the region write can never overflow it.
    unsafe {
        let capacity = usize::try_from(jni!(env, GetArrayLength)(env, array)).unwrap_or(0);
        let length = jsize::try_from(values.len().min(capacity)).map_err(|_| Thrown)?;
        if length > 0 {
            jni!(env, SetBooleanArrayRegion)(env, array, 0, length, values.as_ptr().cast());
        }
        if pending(env) { Err(Thrown) } else { Ok(()) }
    }
}

/// Copies a Java `byte[]`; `null` gives `None`.
///
/// # Safety
/// `env` must be valid and `array` a live local reference or null.
unsafe fn read_bytes_or_null(env: *mut JNIEnv, array: jbyteArray) -> Jni<Option<Vec<u8>>> {
    if array.is_null() {
        return Ok(None);
    }
    // SAFETY: forwarded caller contract.
    unsafe { read_bytes(env, array).map(Some) }
}

/// Copies a Java `String` that Java dereferences at once; `null` throws `NullPointerException`.
///
/// # Safety
/// `env` must be valid and `text` a live local reference or null.
unsafe fn read_text_required(env: *mut JNIEnv, text: jstring) -> Jni<Vec<u16>> {
    // SAFETY: forwarded caller contract.
    unsafe {
        match read_text(env, text)? {
            Some(units) => Ok(units),
            None => Err(throw_null(env)),
        }
    }
}

/// Copies a Java `String[]`, keeping `null` elements; a `null` array throws.
///
/// # Safety
/// `env` must be valid and `array` a live local reference or null.
unsafe fn read_text_array(env: *mut JNIEnv, array: jobjectArray) -> Jni<Vec<Option<Vec<u16>>>> {
    if array.is_null() {
        // SAFETY: forwarded caller contract.
        return Err(unsafe { throw_null(env) });
    }
    // SAFETY: `array` is a live non-null `String[]`; each element is read within its length and
    // its local reference is released once copied.
    unsafe {
        let length = jni!(env, GetArrayLength)(env, array);
        let mut out = Vec::with_capacity(usize::try_from(length).map_err(|_| Thrown)?);
        for index in 0..length {
            let element = jni!(env, GetObjectArrayElement)(env, array, index);
            if pending(env) {
                return Err(Thrown);
            }
            let text = read_text(env, element);
            if !element.is_null() {
                jni!(env, DeleteLocalRef)(env, element);
            }
            out.push(text?);
        }
        Ok(out)
    }
}

/// # Safety
/// `env` must be the valid JNI environment of the current thread.
unsafe fn new_longs(env: *mut JNIEnv, values: &[i64]) -> Jni<jlongArray> {
    // SAFETY: the new array has exactly `values.len()` elements, all written from `values`.
    unsafe {
        let length = jsize::try_from(values.len()).map_err(|_| Thrown)?;
        let array = jni!(env, NewLongArray)(env, length);
        if array.is_null() {
            return Err(Thrown);
        }
        if length > 0 {
            jni!(env, SetLongArrayRegion)(env, array, 0, length, values.as_ptr());
        }
        Ok(array)
    }
}

/// Copies a Java `long[]`; `null` gives `None`.
///
/// # Safety
/// `env` must be valid and `array` a live local reference or null.
unsafe fn read_longs_or_null(env: *mut JNIEnv, array: jlongArray) -> Jni<Option<Vec<i64>>> {
    if array.is_null() {
        return Ok(None);
    }
    // SAFETY: `array` is a live non-null `long[]`; the buffer holds exactly `length` longs.
    unsafe {
        let length = jni!(env, GetArrayLength)(env, array);
        let mut values = vec![0i64; usize::try_from(length).map_err(|_| Thrown)?];
        if length > 0 {
            jni!(env, GetLongArrayRegion)(env, array, 0, length, values.as_mut_ptr());
        }
        if pending(env) {
            Err(Thrown)
        } else {
            Ok(Some(values))
        }
    }
}

/// Writes `values` into a Java `long[]`, never past its end.
///
/// # Safety
/// `env` must be valid and `array` a live non-null `long[]`.
unsafe fn write_longs(env: *mut JNIEnv, array: jlongArray, values: &[i64]) -> Jni<()> {
    // SAFETY: the length is clamped to the array's own length so the write cannot overflow it.
    unsafe {
        let capacity = usize::try_from(jni!(env, GetArrayLength)(env, array)).unwrap_or(0);
        let length = jsize::try_from(values.len().min(capacity)).map_err(|_| Thrown)?;
        if length > 0 {
            jni!(env, SetLongArrayRegion)(env, array, 0, length, values.as_ptr());
        }
        if pending(env) { Err(Thrown) } else { Ok(()) }
    }
}

/// Like `finish`, for a primitive result: `fallback` is returned while an exception is pending.
///
/// # Safety
/// `env` must be the valid JNI environment of the current thread.
unsafe fn finish_value<T>(env: *mut JNIEnv, result: Jni<Result<T, JavaError>>, fallback: T) -> T {
    match result {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => {
            // SAFETY: forwarded caller contract.
            let _ = unsafe { throw_java(env, &error) };
            fallback
        }
        Err(Thrown) => fallback,
    }
}

/// # Safety
/// `env` must be the valid JNI environment of the current thread.
unsafe fn new_text_units(env: *mut JNIEnv, units: &[u16]) -> Jni<jstring> {
    // SAFETY: `units` outlives the call and holds exactly `length` units.
    unsafe {
        let length = jsize::try_from(units.len()).map_err(|_| Thrown)?;
        let string = jni!(env, NewString)(env, units.as_ptr(), length);
        if string.is_null() {
            Err(Thrown)
        } else {
            Ok(string)
        }
    }
}

/// Turns a logic result into a Java value, throwing its `JavaError`.
///
/// # Safety
/// `env` must be the valid JNI environment of the current thread.
unsafe fn finish<T, R>(
    env: *mut JNIEnv,
    result: Jni<Result<T, JavaError>>,
    convert: impl FnOnce(T) -> Jni<*mut R>,
) -> *mut R {
    match result {
        Ok(Ok(value)) => convert(value).unwrap_or(std::ptr::null_mut()),
        // SAFETY: forwarded caller contract.
        Ok(Err(error)) => {
            let _ = unsafe { throw_java(env, &error) };
            std::ptr::null_mut()
        }
        Err(Thrown) => std::ptr::null_mut(),
    }
}

/// `LiveValue.toOrder(value, order)`.
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveValueToOrder(
    env: *mut JNIEnv,
    _class: jclass,
    value: jbyteArray,
    order: jint,
) -> jbyteArray {
    // SAFETY: the JVM passes a valid environment for this thread and live local references.
    unsafe {
        let result = read_bytes(env, value).map(|bytes| live_value::to_order(&bytes, order));
        finish(env, result, |out| new_bytes(env, &out))
    }
}

/// `LiveValue.xor(bytes, key)`.
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveValueXor(
    env: *mut JNIEnv,
    _class: jclass,
    bytes: jbyteArray,
    key: jstring,
) -> jbyteArray {
    // SAFETY: the JVM passes a valid environment for this thread and live local references.
    unsafe {
        let result = (|| {
            let bytes = read_bytes(env, bytes)?;
            let key = read_text(env, key)?;
            Ok(live_value::xor_units(&bytes, key.as_deref()))
        })();
        finish(env, result, |out| new_bytes(env, &out))
    }
}

/// `LiveValue.display(bytes, kind, address, signed, byteOrder, key)`; `key` may be null.
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveValueDisplay(
    env: *mut JNIEnv,
    _class: jclass,
    bytes: jbyteArray,
    kind: jint,
    address: jlong,
    signed: jboolean,
    byte_order: jint,
    key: jstring,
) -> jstring {
    // SAFETY: the JVM passes a valid environment for this thread and live local references.
    unsafe {
        let result = (|| {
            let bytes = read_bytes(env, bytes)?;
            let key = read_text(env, key)?;
            Ok(live_value::display_keyed(
                &bytes,
                kind,
                address as u64,
                signed != 0,
                byte_order,
                key.as_deref(),
            ))
        })();
        finish(env, result, |out| new_text(env, &out))
    }
}

/// `LiveValue.encode(text, kind, address, byteOrder, key)`; `key` may be null.
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveValueEncode(
    env: *mut JNIEnv,
    _class: jclass,
    text: jstring,
    kind: jint,
    address: jlong,
    byte_order: jint,
    key: jstring,
) -> jbyteArray {
    // SAFETY: the JVM passes a valid environment for this thread and live local references.
    unsafe {
        let result = (|| {
            let Some(text) = read_text(env, text)? else {
                return Err(throw_null(env));
            };
            let key = read_text(env, key)?;
            Ok(live_value::encode_keyed(
                &text,
                kind,
                address as u64,
                byte_order,
                key.as_deref(),
            ))
        })();
        finish(env, result, |out| new_bytes(env, &out))
    }
}

/// Declares an entry point: `$body` runs with the JNI environment `$env` and returns
/// `Jni<Result<T, JavaError>>`; `$finish` turns that into the Java return value.
macro_rules! entry {
    ($(#[$doc:meta])* $name:ident($env:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty, $body:block, $finish:expr) => {
        $(#[$doc])*
        #[unsafe(no_mangle)]
        extern "system" fn $name($env: *mut JNIEnv, _class: jclass $(, $arg: $ty)*) -> $ret {
            // SAFETY: the JVM passes a valid environment for this thread and live local
            // references; every helper below is called with them.
            unsafe {
                // `allow`, not `expect`: only the bodies that use no `?` trigger the lint.
                #[allow(clippy::redundant_closure_call, reason = "the closure scopes `?` for bodies that use it")]
                let result = (|| $body)();
                $finish(result)
            }
        }
    };
}

fn pointer_rows(chains: Vec<Chain>) -> Vec<String> {
    chains.into_iter().flat_map(|c| {
        let offsets = c.offsets.iter().map(|&n| (n as i64).to_string()).collect::<Vec<_>>().join(",");
        let serialized = c.serialize();
        let display = c.format_ce();
        [c.module, (c.base as i64).to_string(), offsets, serialized, display]
    }).collect()
}

fn parse_pointer_lines(lines: Vec<Option<Vec<u16>>>) -> Vec<Chain> {
    lines.into_iter().flatten().filter_map(|s| Chain::parse(&String::from_utf16_lossy(&s))).collect()
}

/// `ModuleScanScope.selectModule(module, bounds, path, start, end)`.
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_moduleScanScopeSelect(
    env: *mut JNIEnv,
    _class: jclass,
    module: jobjectArray,
    bounds: jlongArray,
    path: jstring,
    start: jlong,
    end: jlong,
) {
    // SAFETY: the JVM passes a valid environment and live local references.
    unsafe {
        let step: Jni<()> = (|| {
            let slots = if module.is_null() {
                0
            } else {
                jni!(env, GetArrayLength)(env, module)
            };
            let bounds_len = if bounds.is_null() {
                0
            } else {
                usize::try_from(jni!(env, GetArrayLength)(env, bounds)).unwrap_or(0)
            };
            let path_units = read_text(env, path)?;
            let path_str = path_units.as_deref().map(String::from_utf16_lossy);
            match module_scan_scope::select_module(
                slots,
                bounds_len,
                path_str.as_deref(),
                start,
                end,
            ) {
                Ok(pair) => {
                    let units = path_units.as_deref().unwrap_or_default();
                    let text = new_text_units(env, units)?;
                    jni!(env, SetObjectArrayElement)(env, module, 0, text);
                    jni!(env, DeleteLocalRef)(env, text);
                    if pending(env) {
                        return Err(Thrown);
                    }
                    write_longs(env, bounds, &pair)?;
                    Ok(())
                }
                Err(error) => Err(throw_java(env, &error)),
            }
        })();
        let _ = step;
    }
}

/// `ModuleScanScope.observeMapping(info, start, end, readable)`.
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_moduleScanScopeObserve(
    env: *mut JNIEnv,
    _class: jclass,
    info: jlongArray,
    start: jlong,
    end: jlong,
    readable: jboolean,
) -> jlongArray {
    // SAFETY: the JVM passes a valid environment and live local references.
    unsafe {
        if info.is_null() {
            let result = Ok(module_scan_scope::observe_mapping(
                None,
                start,
                end,
                readable != 0,
            ));
            return finish(env, result, |values| new_longs(env, &values));
        }
        let existing = match read_longs_or_null(env, info) {
            Ok(Some(values)) => values,
            _ => return std::ptr::null_mut(),
        };
        let mut updated = existing;
        let outcome = module_scan_scope::update_mapping(&mut updated, start, end, readable != 0);
        // Preserve Java's in-place partial writes even when a later index throws.
        if write_longs(env, info, &updated).is_err() {
            return std::ptr::null_mut();
        }
        match outcome {
            Ok(()) => info,
            Err(error) => {
                let _ = throw_java(env, &error);
                std::ptr::null_mut()
            }
        }
    }
}

/// `ModuleScanScope.hasReadableMappings(info)`.
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_moduleScanScopeHasReadable(
    env: *mut JNIEnv,
    _class: jclass,
    info: jlongArray,
) -> jboolean {
    // SAFETY: the JVM passes a valid environment and live local references.
    unsafe {
        match read_longs_or_null(env, info) {
            Ok(Some(values)) => u8::from(module_scan_scope::has_readable_mappings(&values)),
            _ => 0,
        }
    }
}

/// `ModuleScanScope.label(module, bounds, fallback)`.
#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_moduleScanScopeLabel(
    env: *mut JNIEnv,
    _class: jclass,
    module: jstring,
    bounds: jlongArray,
    fallback: jstring,
) -> jstring {
    // SAFETY: the JVM passes a valid environment and live local references.
    unsafe {
        let result: Jni<Result<Option<String>, JavaError>> = (|| {
            let module = read_text(env, module)?.map(|u| String::from_utf16_lossy(&u));
            let bounds = read_longs_or_null(env, bounds)?.unwrap_or_default();
            let fallback = read_text(env, fallback)?.map(|u| String::from_utf16_lossy(&u));
            Ok(Ok(module_scan_scope::label(
                module.as_deref(),
                &bounds,
                fallback.as_deref(),
            )))
        })();
        finish(env, result, |label| match label {
            Some(text) => new_text(env, &text),
            None => Ok(std::ptr::null_mut()),
        })
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_moduleScanScopeReadableModules(
        env, catalog: jstring
    ) -> jobjectArray,
    {
        let catalog = read_text_required(env, catalog)?;
        Ok(module_scan_scope::readable_modules(&catalog))
    },
    |r| finish(env, r, |modules: Vec<(String, Vec<i64>)>| {
        let mut rows = Vec::with_capacity(modules.len() * 5);
        for (name, info) in modules {
            rows.push(name);
            for i in 0..4 {
                rows.push(info.get(i).copied().unwrap_or(0).to_string());
            }
        }
        new_texts(env, &rows)
    })
);

// ---- Stage 3 JNI entry points ----

// The disk builder writes the row section followed by the index section to separate files.
// The final index sentinel is written by Builder.finish, including for an empty result.
fn numeric_store_bytes(decoded: numeric_results::DecodedStream) -> Vec<u8> {
    let mut out = Vec::with_capacity(decoded.rows.len() * numeric_results::RECORD
        + decoded.group_edges.len() * 8 + 62);
    out.extend(numeric_results::encode_header(decoded.read, decoded.skipped,
        decoded.rows.len() as i64, decoded.types));
    out.push(u8::from(decoded.pages.is_some()));
    for page in decoded.pages.unwrap_or_default() { out.extend(page.to_le_bytes()); }
    for row in decoded.rows {
        out.extend(numeric_results::encode_record(row.address, row.kind, &row.value, &row.baseline));
    }
    for edge in &decoded.group_edges[..decoded.group_edges.len() - 1] {
        out.extend(edge.to_le_bytes());
    }
    out
}

entry!(
    Java_com_retroshark_app_NativeLogic_numericResultsArrays(
        env, addresses: jlongArray, kinds: jbyteArray, values: jbyteArray, read: jlong, skipped: jlong
    ) -> jbyteArray,
    {
        let a = read_longs_or_null(env, addresses)?.ok_or_else(|| throw_null(env))?;
        let k = read_bytes(env, kinds)?;
        let v = read_bytes(env, values)?;
        let result = numeric_results::arrays(&a, &k, &v, read, skipped);
        if let Err(e) = &result && e.class == "UncheckedIOException" {
            // Recreate the checked cause. Java's arrays wrapper adds UncheckedIOException.
            let msg = String::from_utf16_lossy(e.message_for_android().unwrap_or_default());
            let cause: Vec<u16> = msg.trim_start_matches("java.io.IOException: ").encode_utf16().collect();
            return Err(throw(env, "java/io/IOException", Some(&cause)));
        }
        Ok(result.map(numeric_store_bytes))
    },
    |r| finish(env, r, |v: Vec<u8>| new_bytes(env, &v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_numericResultsDecode(env, io: jni_sys::jobject) -> jlongArray,
    {
        if io.is_null() { return Err(throw_null(env)); }
        let class = jni!(env, GetObjectClass)(env, io);
        if class.is_null() { return Err(Thrown); }
        let lookup = jni!(env, GetMethodID);
        let read = lookup(env, class, c"readPage".as_ptr(), c"()[B".as_ptr());
        if read.is_null() { return Err(Thrown); }
        let write = lookup(env, class, c"writePage".as_ptr(), c"([B[B)V".as_ptr());
        if write.is_null() { return Err(Thrown); }
        let call_read = jni!(env, CallObjectMethodA);
        let call_write = jni!(env, CallVoidMethodA);
        let release = jni!(env, DeleteLocalRef);
        let mut bytes = Vec::<u8>::new().into_iter();
        let failed = || JavaError::new("IOException", "Result stream I/O failed");
        let mut next = || {
            if let Some(b) = bytes.next() { return Ok(Some(b)); }
            let page = call_read(env, io, read, std::ptr::null());
            if pending(env) { return Err(failed()); }
            if page.is_null() { return Ok(None); }
            let data = read_bytes(env, page);
            release(env, page);
            bytes = data.map_err(|_| failed())?.into_iter();
            Ok(bytes.next())
        };
        let flush = |rows: &mut Vec<u8>, edges: &mut Vec<u8>| {
            if rows.is_empty() { return Ok(()); }
            let row_bytes = new_bytes(env, rows).map_err(|_| failed())?;
            let edge_bytes = new_bytes(env, edges).map_err(|_| failed())?;
            let args = [jvalue { l: row_bytes }, jvalue { l: edge_bytes }];
            call_write(env, io, write, args.as_ptr());
            release(env, row_bytes);
            release(env, edge_bytes);
            if pending(env) { return Err(failed()); }
            rows.clear();
            edges.clear();
            Ok::<(), JavaError>(())
        };
        let mut rows = Vec::with_capacity(numeric_results::RECORD * 1024);
        let mut edges = Vec::with_capacity(8 * 1024);
        let result = numeric_results::decode_into(&mut next, |row, edge| {
            rows.extend(numeric_results::encode_record(row.address, row.kind, &row.value, &row.baseline));
            if let Some(n) = edge { edges.extend(n.to_le_bytes()); }
            if rows.len() >= numeric_results::RECORD * 1024 { flush(&mut rows, &mut edges)?; }
            Ok(())
        }).and_then(|meta| {
            flush(&mut rows, &mut edges)?;
            let mut info = vec![i64::from(meta.types), meta.read, meta.skipped, meta.count];
            if let Some(pages) = meta.pages { info.extend(pages); }
            Ok(info)
        });
        if pending(env) { return Err(Thrown); }
        if let Err(e) = &result {
            let class = if e.class == "EOFException" { "java/io/EOFException" } else { "java/io/IOException" };
            return Err(throw(env, class, e.message_for_android().filter(|m| !m.is_empty())));
        }
        Ok(result)
    },
    |r| finish(env, r, |v: Vec<i64>| new_longs(env, &v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_numericResultsValidateHeader(
        env, header: jbyteArray, data_len: jlong, idx_len: jlong, first_group: jlong, last_group: jlong
    ) -> jlongArray,
    {
        let bytes = read_bytes(env, header)?;
        let result = numeric_results::validate_store_header(&bytes, data_len, idx_len, first_group, last_group);
        if let Err(e) = &result {
            return Err(throw(env, "java/io/IOException", e.message_for_android()));
        }
        Ok(result.map(|h| [h.read, h.skipped, h.count, h.group_count, i64::from(h.types)]))
    },
    |r| finish(env, r, |v: [i64; 5]| new_longs(env, &v))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_numericResultsValidateLegacySend(
    env: *mut JNIEnv, _class: jclass, count: jlong,
) {
    unsafe {
        if let Err(e) = numeric_results::validate_legacy_send(count) {
            let _ = throw(env, "java/io/IOException", e.message_for_android());
        }
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_numericResultsRecordOffsets(
        env, index: jlong, count: jlong
    ) -> jlongArray,
    {
        Ok(numeric_results::record_offsets(index, count).map(|(p, c)| [p, c]))
    },
    |r| finish(env, r, |v: [i64; 2]| new_longs(env, &v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_numericResultsEncodeHeader(
        env, read: jlong, skipped: jlong, count: jlong, types: jint
    ) -> jbyteArray,
    { Ok(Ok(numeric_results::encode_header(read, skipped, count, types))) },
    |r| finish(env, r, |v: [u8; 29]| new_bytes(env, &v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_numericResultsEncodeModernHeader(
        env, count: jlong
    ) -> jbyteArray,
    { Ok(Ok(numeric_results::encode_modern_header(count))) },
    |r| finish(env, r, |v: [u8; 12]| new_bytes(env, &v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_addressGroupsBuild(
        env, addresses: jlongArray
    ) -> jlongArray,
    {
        let addrs = read_longs_or_null(env, addresses)?.ok_or_else(|| throw_null(env))?;
        let g = address_groups::Groups::build(&addrs);
        let mut packed = Vec::with_capacity(4 + g.order.len() + g.starts.len() + g.group_of.len());
        packed.push(g.count);
        packed.push(g.order.len() as i64);
        packed.push(g.starts.len() as i64);
        packed.push(g.group_of.len() as i64);
        packed.extend(g.order.into_iter().map(i64::from));
        packed.extend(g.starts.into_iter().map(i64::from));
        packed.extend(g.group_of.into_iter().map(i64::from));
        Ok(Ok(packed))
    },
    |r| finish(env, r, |v: Vec<i64>| new_longs(env, &v))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_cheatTableAndroidKey(
    _env: *mut JNIEnv, _class: jclass, vk: jint,
) -> jint {
    cheat_table_xml::android_key(vk)
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_cheatTableVirtualKey(
    _env: *mut JNIEnv, _class: jclass, key: jint,
) -> jint {
    cheat_table_xml::virtual_key(key)
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_cheatTableMapVariableType(
    env: *mut JNIEnv, _class: jclass, vt: jstring,
) -> jint {
    unsafe {
        match read_text_required(env, vt) {
            Ok(u) => cheat_table_xml::map_variable_type(&String::from_utf16_lossy(&u)),
            Err(_) => -1,
        }
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_cheatTableCeVariableType(env, kind: jint) -> jstring,
    { Ok(Ok(cheat_table_xml::ce_variable_type(kind))) },
    |r| finish(env, r, |s: &str| new_text(env, s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_cheatTableNormalizeDropDown(env, raw: jstring) -> jstring,
    {
        let text = read_text(env, raw)?.map(|u| String::from_utf16_lossy(&u));
        Ok(Ok(cheat_table_xml::normalize_drop_down(text.as_deref())))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_cheatTableStripQuotes(env, s: jstring) -> jstring,
    {
        let text = String::from_utf16_lossy(&read_text_required(env, s)?);
        Ok(Ok(cheat_table_xml::strip_quotes(&text)))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_cheatTableEscapeXml(env, s: jstring) -> jstring,
    {
        let text = String::from_utf16_lossy(&read_text_required(env, s)?);
        Ok(Ok(cheat_table_xml::escape_xml(&text)))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_savedInteropModeFromGg(
    _env: *mut JNIEnv, _class: jclass, gg_type: jint,
) -> jint {
    saved_interop::mode_from_gg(gg_type)
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_savedInteropGgFromMode(
    _env: *mut JNIEnv, _class: jclass, mode: jint,
) -> jint {
    saved_interop::gg_from_mode(mode)
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_savedInteropKindFromFlags(
    _env: *mut JNIEnv, _class: jclass, flags: jint,
) -> jint {
    saved_interop::kind_from_flags(flags)
}

// Eight fields per saved item. ISO-8859-1 carries the exact value bytes, including zeros.
entry!(
    Java_com_retroshark_app_NativeLogic_savedInteropParse(env, text: jstring, limit: jint) -> jobjectArray,
    {
        let text = String::from_utf16_lossy(&read_text_required(env, text)?);
        let rows = saved_interop::parse_gg_list(&text, limit);
        if let Err(e) = &rows && e.class == "IOException" {
            return Err(throw(env, "java/io/IOException", e.message_for_android()));
        }
        Ok(rows.map(|rows| {
            let mut result = Vec::with_capacity(rows.len() * 8);
            for r in rows {
                result.extend([r.name, r.address.to_string(), r.kind.to_string(),
                    r.value.into_iter().map(char::from).collect(), r.freeze.to_string(),
                    r.freeze_mode.to_string(), r.low.unwrap_or_default(), r.high.unwrap_or_default()]);
            }
            result
        }))
    },
    |r| finish(env, r, |items: Vec<String>| new_texts(env, &items))
);

fn saved_rows(fields: &[Option<Vec<u16>>]) -> Result<Vec<saved_interop::Row>, JavaError> {
    let bad = || JavaError::new("IllegalArgumentException", "Invalid saved list transfer");
    if !fields.len().is_multiple_of(8) { return Err(bad()); }
    fields.chunks_exact(8).map(|row| {
        let string = |i: usize| row[i].as_deref().map(String::from_utf16_lossy);
        let kind: i32 = string(2).ok_or_else(bad)?.parse().map_err(|_| bad())?;
        let freeze_mode: i32 = string(5).ok_or_else(bad)?.parse().map_err(|_| bad())?;
        let width = retroshark_logic::live_value::WIDTHS.get(kind as usize).ok_or_else(bad)?;
        let value = row[3].as_deref().ok_or_else(bad)?;
        if value.len() < *width || !(0..4).contains(&freeze_mode) { return Err(bad()); }
        Ok(saved_interop::Row {
            name: string(0).ok_or_else(bad)?,
            address: string(1).ok_or_else(bad)?.parse().map_err(|_| bad())?,
            kind, value: value.iter().map(|&x| x as u8).collect(),
            freeze: string(4).as_deref() == Some("true"), freeze_mode,
            low: string(6), high: string(7),
        })
    }).collect()
}

entry!(
    Java_com_retroshark_app_NativeLogic_savedInteropExport(
        env, app: jstring, pid: jstring, results: jlongArray, fields: jobjectArray, as_text: jboolean
    ) -> jstring,
    {
        let pid = String::from_utf16_lossy(&read_text_required(env, pid)?);
        let pairs = read_longs_or_null(env, results)?;
        let app = read_text(env, app)?;
        let fields = read_text_array(env, fields)?;
        Ok(saved_rows(&fields).and_then(|rows| {
            if let Some(pairs) = pairs {
                if !pairs.len().is_multiple_of(2) || pairs.chunks_exact(2).any(|p| !(0..7).contains(&p[1])) {
                    return Err(JavaError::new("IllegalArgumentException", "Invalid result type"));
                }
                let app = String::from_utf16_lossy(app.as_deref().unwrap_or_default());
                let iter = pairs.chunks_exact(2).map(|pair| (pair[0],pair[1] as i32));
                Ok(saved_interop::gg_script_pairs(&app, &pid, iter, &rows))
            } else {
                Ok(saved_interop::gg_list_text(&pid, &rows, as_text != 0))
            }
        }))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_savedInteropLua(env, text: jstring) -> jstring,
    {
        let text = String::from_utf16_lossy(&read_text_required(env, text)?);
        Ok(Ok(saved_interop::lua(&text)))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_savedInteropLuaNumber(env, decoded: jstring) -> jstring,
    {
        let text = String::from_utf16_lossy(&read_text_required(env, decoded)?);
        Ok(Ok(saved_interop::lua_number(&text).to_owned()))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_analysisSnapshotStoreEncode(
        env, prefix: jstring, name: jstring, base: jlong, bytes: jbyteArray, max_range: jint, max_name: jint
    ) -> jbyteArray,
    {
        let prefix = read_text(env, prefix)?.map(|u| String::from_utf16_lossy(&u));
        let name = read_text(env, name)?.map(|u| String::from_utf16_lossy(&u));
        let bytes = read_bytes_or_null(env, bytes)?;
        let encoded = analysis_snapshot_store::encode_v2(
            prefix.as_deref().unwrap_or_default(), name.as_deref().unwrap_or_default(),
            base, bytes.as_deref().unwrap_or_default(), max_range, max_name,
        );
        if let Err(e) = &encoded {
            return Err(throw(env, "java/io/IOException", e.message_for_android()));
        }
        Ok(encoded)
    },
    |r| finish(env, r, |v: Vec<u8>| new_bytes(env, &v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_analysisSnapshotStoreLoad(
        env, reader: jni_sys::jobject, prefix: jstring, names: jobjectArray, dates: jlongArray,
        max_count: jint, max_range: jint, max_name: jint
    ) -> jint,
    {
        if reader.is_null() { return Err(throw_null(env)); }
        let prefix = String::from_utf16_lossy(&read_text_required(env, prefix)?);
        let names = read_text_array(env, names)?;
        let dates = read_longs_or_null(env, dates)?.ok_or_else(|| throw_null(env))?;
        let legacy = dates.get(names.len()).copied();
        let files: Vec<_> = names.iter().zip(&dates).map(|(name, date)| {
            (String::from_utf16_lossy(name.as_deref().unwrap_or_default()), *date)
        }).collect();
        let class = jni!(env, GetObjectClass)(env, reader);
        if class.is_null() { return Err(Thrown); }
        let lookup = jni!(env, GetMethodID);
        let read = lookup(env, class, c"read".as_ptr(), c"(I)[B".as_ptr());
        if read.is_null() { return Err(Thrown); }
        let append = lookup(env, class, c"append".as_ptr(), c"(Ljava/lang/String;Ljava/lang/String;JJ[B)V".as_ptr());
        if append.is_null() { return Err(Thrown); }
        let call = jni!(env, CallObjectMethodA);
        let release = jni!(env, DeleteLocalRef);
        let entries = analysis_snapshot_store::load(
            &files, &prefix, legacy, max_count, max_range, max_name, |i| {
                if pending(env) { return None; }
                let args = [jvalue { i: i as i32 }];
                let data = call(env, reader, read, args.as_ptr());
                if pending(env) || data.is_null() { return None; }
                let bytes = read_bytes(env, data);
                release(env, data);
                bytes.ok()
            });
        if pending(env) { return Err(Thrown); }
        let send = jni!(env, CallVoidMethodA);
        let count = entries.len() as jint;
        for entry in entries {
            let name = new_text(env, &entry.name)?;
            let key = new_text(env, &entry.key)?;
            let bytes = new_bytes(env, &entry.bytes)?;
            let args = [jvalue { l: name }, jvalue { l: key }, jvalue { j: entry.base },
                        jvalue { j: entry.modified }, jvalue { l: bytes }];
            send(env, reader, append, args.as_ptr());
            for reference in [name, key, bytes] { release(env, reference); }
            if pending(env) { return Err(Thrown); }
        }
        Ok(Ok(count))
    },
    |r| finish_value(env, r, 0)
);

entry!(
    Java_com_retroshark_app_NativeLogic_trainerGeneratorLua(
        env, title: jstring, rows: jobjectArray
    ) -> jstring,
    {
        let title = String::from_utf16_lossy(&read_text_required(env, title)?);
        let raw_rows = read_text_array(env, rows)?;
        let mut entries = Vec::with_capacity(raw_rows.len() / 6);
        for chunk in raw_rows.chunks_exact(6) {
            let s = |i: usize| chunk[i].as_deref().map(String::from_utf16_lossy).unwrap_or_default();
            let offs_s = s(4);
            let pointer_offsets = if offs_s.is_empty() {
                Vec::new()
            } else {
                offs_s.split(',').filter_map(|p| p.parse::<i64>().ok()).collect()
            };
            let val_s = s(5);
            let value = if val_s.is_empty() {
                Vec::new()
            } else {
                val_s.split(',').filter_map(|p| p.parse::<u8>().ok()).collect()
            };
            entries.push(trainer_generator::Entry {
                name: s(0),
                address: s(1).parse::<u64>().unwrap_or(0) as i64,
                pointer_base: s(2),
                pointer_width: s(3).parse::<i32>().unwrap_or(8),
                pointer_offsets,
                value,
            });
        }
        Ok(Ok(trainer_generator::generate_lua(&title, &entries)))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_diagnosticsRank(
    _env: *mut JNIEnv, _class: jclass, kind: jint,
) -> jint {
    diagnostics::rank(kind)
}

entry!(
    Java_com_retroshark_app_NativeLogic_diagnosticsGgLine(
        env, address: jlong, kind: jint, value: jstring
    ) -> jstring,
    {
        let value = String::from_utf16_lossy(&read_text_required(env, value)?);
        Ok(diagnostics::gg_line(address, kind, &value))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_diagnosticsGrouped(env, plain: jstring) -> jstring,
    {
        let plain = read_text(env, plain)?.map(|u| String::from_utf16_lossy(&u));
        Ok(Ok(diagnostics::grouped(plain.as_deref())))
    },
    |r| finish(env, r, |s: Option<String>| match s {
        Some(t) => new_text(env, &t),
        None => Ok(std::ptr::null_mut()),
    })
);

entry!(
    Java_com_retroshark_app_NativeLogic_diagnosticsPlainDecimal(env, java_text: jstring) -> jstring,
    {
        let text = String::from_utf16_lossy(&read_text_required(env, java_text)?);
        Ok(Ok(diagnostics::plain_decimal(&text)))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_diagnosticsLevel(
    env: *mut JNIEnv, _class: jclass, line: jstring,
) -> jint {
    unsafe {
        match read_text_required(env, line) {
            Ok(u) => diagnostics::level(&String::from_utf16_lossy(&u)) as jint,
            Err(_) => '?' as jint,
        }
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_diagnosticsPid(
    env: *mut JNIEnv, _class: jclass, line: jstring,
) -> jint {
    unsafe {
        match read_text_required(env, line) {
            Ok(u) => diagnostics::pid(&String::from_utf16_lossy(&u)),
            Err(_) => -1,
        }
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_diagnosticsLogcatCommand(
        env, tail: jint, min_level: jint, pid: jstring
    ) -> jstring,
    {
        let pid = read_text(env, pid)?.map(|u| String::from_utf16_lossy(&u));
        Ok(Ok(diagnostics::logcat_command(tail, min_level, pid.as_deref())))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_diagnosticsTypeBreakdown(
        env, counts: jlongArray
    ) -> jstring,
    {
        let counts = read_longs_or_null(env, counts)?.ok_or_else(|| throw_null(env))?;
        Ok(Ok(diagnostics::type_breakdown(&counts)))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_diagnosticsParseJump(
    env: *mut JNIEnv, _class: jclass, text: jstring,
) -> jdouble {
    unsafe {
        let res = read_text_required(env, text)
            .map(|u| diagnostics::parse_jump(&String::from_utf16_lossy(&u)));
        finish_value(env, res, 0.0)
    }
}

fn profile_bank(data: Option<Vec<i64>>, profile: &str) -> Result<Option<emulator_memory::Bank>, JavaError> {
    let Some(data) = data else { return Ok(None); };
    let &[host, end, guest, order, verified] = data.as_slice() else {
        return Err(JavaError::new("IllegalArgumentException", "Invalid bank."));
    };
    let mut b = emulator_memory::Bank::new(host, end, guest, order as i32, profile, "")?;
    b.verified = verified == 1;
    Ok(Some(b))
}

entry!(
    Java_com_retroshark_app_NativeLogic_savedProfilesCapture(
        env, metadata: jobjectArray, created: jlong, bank: jlongArray, data: jbyteArray
    ) -> jstring,
    {
        let fields = read_text_array(env, metadata)?;
        let text = |i: usize| String::from_utf16_lossy(fields.get(i).and_then(Option::as_deref).unwrap_or_default());
        let rows = saved_list_wire::unpack(&read_bytes(env, data)?)
            .ok_or_else(|| throw(env, "java/lang/IllegalArgumentException", None))?;
        let result = profile_bank(read_longs_or_null(env, bank)?, &text(6)).and_then(|bank| {
            saved_profiles::capture(saved_profiles::Profile {
                name: &text(0), app: &text(1), pid: &text(2), token: &text(3),
                game_id: &text(4), game_title: &text(5), created: Some(created),
            }, &rows, bank.as_ref())
        });
        if let Err(e) = &result && e.class == "IOException" {
            return Err(throw(env, "java/io/IOException", e.message_for_android()));
        }
        Ok(result)
    },
    |r| finish(env, r, |json: String| new_text(env, &json))
);

entry!(
    Java_com_retroshark_app_NativeLogic_savedProfilesDecode(
        env, json: jstring, metadata: jobjectArray, bank: jlongArray
    ) -> jbyteArray,
    {
        let fields = read_text_array(env, metadata)?;
        let text = |i: usize| String::from_utf16_lossy(fields.get(i).and_then(Option::as_deref).unwrap_or_default());
        let json = String::from_utf16_lossy(&read_text_required(env, json)?);
        let result = profile_bank(read_longs_or_null(env, bank)?, &text(3)).and_then(|bank| {
            saved_profiles::decode(&json, &text(0), &text(1), &text(2), bank.as_ref())
        });
        if let Err(e) = &result {
            let class = match e.class {
                "IOException" => "java/io/IOException",
                "JSONException" => "org/json/JSONException",
                _ => e.jni_class(),
            };
            return Err(throw(env, class, e.message_for_android()));
        }
        Ok(result.map(|entries| saved_list_wire::pack(&entries)))
    },
    |r| finish(env, r, |data: Vec<u8>| new_bytes(env, &data))
);

entry!(
    Java_com_retroshark_app_NativeLogic_savedProfilesSanitizeFilename(
        env, name: jstring, now_ms: jlong
    ) -> jstring,
    {
        let name = String::from_utf16_lossy(&read_text_required(env, name)?);
        Ok(Ok(saved_profiles::sanitize_filename(&name, now_ms)))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_savedProfilesValidateCaptureHeader(
        env, name: jstring, entry_count: jint
    ) -> jstring,
    {
        let name = String::from_utf16_lossy(&read_text_required(env, name)?);
        Ok(saved_profiles::validate_capture_header(&name, entry_count.max(0) as usize))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_liveSymbolsEntries(env, json: jstring) -> jobjectArray,
    {
        let json = String::from_utf16_lossy(&read_text_required(env, json)?);
        let fields: Vec<String> = live_symbols::decode_entries(&json).into_iter().flat_map(|e| [
            e.name, e.address.to_string(), e.sym_type, e.size.to_string(),
            e.module_path, e.module_offset.to_string(), e.module_bias_delta.to_string()
        ]).collect();
        Ok(Ok(fields))
    },
    |r| finish(env, r, |fields: Vec<String>| new_texts(env, &fields))
);

entry!(
    Java_com_retroshark_app_NativeLogic_liveSymbolsResolve(env, json: jstring, expression: jstring, maps: jstring) -> jlong,
    {
        let json = String::from_utf16_lossy(&read_text_required(env, json)?);
        let expr = String::from_utf16_lossy(&read_text_required(env, expression)?);
        let maps = read_text(env, maps)?.map(|s| String::from_utf16_lossy(&s));
        let result = live_symbols::resolve_address(&live_symbols::decode_entries(&json), &expr, maps.as_deref());
        if let Err(e) = &result {
            return Err(throw(env, "java/io/IOException", e.message_for_android()));
        }
        Ok(result)
    },
    |r| finish_value(env, r, 0)
);

entry!(
    Java_com_retroshark_app_NativeLogic_liveSymbolsUpdate(
        env, json: jstring, mode: jint, name: jstring, address: jlong, ty: jstring, size: jint, data: jobjectArray
    ) -> jobjectArray,
    {
        let json = String::from_utf16_lossy(&read_text_required(env, json)?);
        let mut rows = live_symbols::decode_entries(&json);
        let name = read_text(env, name)?.map(|v| String::from_utf16_lossy(&v));
        let result = match mode {
            1 => {
                let ty = String::from_utf16_lossy(&read_text_required(env, ty)?);
                let key = name.as_deref().ok_or_else(|| throw_null(env))?;
                live_symbols::put(&mut rows, key, address, &ty, size).map(|()| 1)
            }
            2 => {
                if let Some(key) = name { live_symbols::remove(&mut rows, &key); }
                Ok(0)
            }
            3 => live_symbols::import_text(name.as_deref()).map(|entries| {
                let count = entries.len();
                live_symbols::merge(&mut rows, entries);
                count
            }),
            4 => {
                let fields = read_text_array(env, data)?;
                let imported = fields.chunks_exact(7).map(|row| {
                    let field = |i: usize| String::from_utf16_lossy(row[i].as_deref().unwrap_or_default());
                    live_symbols::Entry {
                        name: if row[2].is_none() { String::new() } else { field(0) },
                        address: field(1).parse().unwrap_or_default(),
                        sym_type: field(2), size: field(3).parse().unwrap_or_default(),
                        module_path: field(4), module_offset: field(5).parse().unwrap_or_default(),
                        module_bias_delta: field(6).parse().unwrap_or_default(),
                    }
                }).collect();
                live_symbols::put_all(&mut rows, imported)
            }
            _ => return Err(throw(env, "java/lang/IllegalArgumentException", None)),
        };
        if let Err(e) = &result {
            return Err(throw(env, "java/io/IOException", e.message_for_android()));
        }
        Ok(result.map(|n| [live_symbols::encode_entries(&rows), n.to_string()]))
    },
    |r| finish(env, r, |fields: [String; 2]| new_texts(env, &fields))
);

entry!(
    Java_com_retroshark_app_NativeLogic_liveTypeDatabaseTypes(env, saved: jstring) -> jobjectArray,
    {
        let saved = String::from_utf16_lossy(&read_text_required(env, saved)?);
        let mut out = Vec::new();
        for def in live_type_database::types(&saved) {
            out.extend([def.name, def.size.to_string(), def.fields.len().to_string()]);
            for f in def.fields {
                out.extend([f.name, f.field_type, f.offset.to_string(), f.width.to_string(), f.display,
                    f.child_type, f.child_start.to_string(), f.bit_start.to_string(), f.bit_size.to_string()]);
            }
        }
        Ok(Ok(out))
    },
    |r| finish(env, r, |fields: Vec<String>| new_texts(env, &fields))
);

entry!(
    Java_com_retroshark_app_NativeLogic_liveTypeDatabaseImport(env, saved: jstring, schema: jstring) -> jstring,
    {
        let saved = String::from_utf16_lossy(&read_text_required(env, saved)?);
        let schema = String::from_utf16_lossy(&read_text_required(env, schema)?);
        let result = live_type_database::import_json(&saved, &schema);
        if let Err(e) = &result {
            return Err(throw(env, "java/io/IOException", e.message_for_android()));
        }
        Ok(result)
    },
    |r| finish(env, r, |json: String| new_text(env, &json))
);

entry!(
    Java_com_retroshark_app_NativeLogic_liveTypeDatabaseRender(
        env, saved: jstring, name: jstring, data: jbyteArray, base: jlong, order: jint,
        bounds: jlongArray, labels: jobjectArray, io: jni_sys::jobject
    ) -> jstring,
    {
        let saved = String::from_utf16_lossy(&read_text_required(env, saved)?);
        let name = String::from_utf16_lossy(&read_text_required(env, name)?);
        let defs = live_type_database::types(&saved);
        let Some(def) = live_type_database::get(&defs, &name) else {
            return Ok(Ok(String::from("Type bytes are unavailable.")));
        };
        let bytes = read_bytes(env, data)?;
        let bounds = read_longs_or_null(env, bounds)?.unwrap_or_default();
        let labels = read_text_array(env, labels)?;
        let label = |addr:i64| {
            let i = labels.len().checked_sub(1)?;
            let n = (0..=i).rev().find(|n| bounds.get(2*n).is_some_and(|&start| start as u64 <= addr as u64))?;
            if addr as u64 >= *bounds.get(2*n+1)? as u64 { return None; }
            Some(String::from_utf16_lossy(labels[n].as_deref()?))
        };
        if io.is_null() {
            return Ok(Ok(live_type_database::render(def, &bytes, base, order, &defs, &label, None)));
        }
        let class = jni!(env, GetObjectClass)(env, io);
        if class.is_null() { return Err(Thrown); }
        let lookup = jni!(env, GetMethodID);
        let read = lookup(env, class, c"read".as_ptr(), c"(JI)[B".as_ptr());
        if read.is_null() { return Err(Thrown); }
        let failure = lookup(env, class, c"failure".as_ptr(), c"()Ljava/lang/String;".as_ptr());
        if failure.is_null() { return Err(Thrown); }
        let call = jni!(env, CallObjectMethodA);
        let release = jni!(env, DeleteLocalRef);
        let mut reader = |address:i64, length:i32| {
            if pending(env) { return Err(String::new()); }
            let args = [jvalue { j:address }, jvalue { i:length }];
            let array = call(env, io, read, args.as_ptr());
            if pending(env) { return Err(String::new()); }
            if !array.is_null() {
                let result = read_bytes(env, array);
                release(env, array);
                return result.map_err(|_|String::new());
            }
            let message = call(env, io, failure, std::ptr::null());
            if pending(env) { return Err(String::new()); }
            if message.is_null() { return Ok(Vec::new()); }
            let text = read_text_required(env, message);
            release(env, message);
            Err(String::from_utf16_lossy(&text.unwrap_or_default()))
        };
        let shown = live_type_database::render(def, &bytes, base, order, &defs, &label, Some(&mut reader));
        if pending(env) { return Err(Thrown); }
        Ok(Ok(shown))
    },
    |r| finish(env, r, |text: String| new_text(env, &text))
);

entry!(
    Java_com_retroshark_app_NativeLogic_diagnosticsRows(env, data: jbyteArray, search: jboolean) -> jstring,
    {
        let mut rows = saved_list_wire::unpack(&read_bytes(env, data)?)
            .ok_or_else(|| throw(env, "java/lang/IllegalArgumentException", None))?;
        Ok(diagnostics::format_rows(&mut rows, search != 0))
    },
    |r| finish(env, r, |text: String| new_text(env, &text))
);

entry!(
    Java_com_retroshark_app_NativeLogic_diagnosticsFilter(
        env, lines: jobjectArray, level: jint, query: jstring, limit: jint
    ) -> jobjectArray,
    {
        let lines = read_text_array(env, lines)?.into_iter().map(|v|
            v.map(|u| String::from_utf16_lossy(&u)).ok_or_else(||throw_null(env))
        ).collect::<Jni<Vec<_>>>()?;
        let query = read_text(env, query)?.map(|u|String::from_utf16_lossy(&u));
        Ok(Ok(diagnostics::filter_log(&lines, level, query.as_deref(), limit)))
    },
    |r| finish(env, r, |rows: Vec<String>| new_texts(env, &rows))
);

entry!(
    Java_com_retroshark_app_NativeLogic_diagnosticsTopics(
        env, text: jstring, topics: jobjectArray, query: jstring
    ) -> jobjectArray,
    {
        let list = if topics.is_null() {
            diagnostics::parse_help(&String::from_utf16_lossy(&read_text_required(env, text)?))
        } else {
            let fields = read_text_array(env, topics)?;
            let input: Vec<_> = fields.chunks_exact(2).map(|pair|diagnostics::Topic {
                title: String::from_utf16_lossy(pair[0].as_deref().unwrap_or_default()),
                body: String::from_utf16_lossy(pair[1].as_deref().unwrap_or_default()),
            }).collect();
            let query = read_text(env, query)?.map(|u|String::from_utf16_lossy(&u));
            diagnostics::search_help(&input, query.as_deref())
        };
        Ok(Ok(list.into_iter().flat_map(|t|[t.title, t.body]).collect::<Vec<_>>()))
    },
    |r| finish(env, r, |rows: Vec<String>| new_texts(env, &rows))
);

entry!(
    Java_com_retroshark_app_NativeLogic_emulatorMemoryCandidates(
        env, maps: jstring, id: jstring, guest: jlong, order: jint, sizes: jlongArray
    ) -> jobjectArray,
    {
        let maps = String::from_utf16_lossy(&read_text_required(env, maps)?);
        let id = String::from_utf16_lossy(&read_text_required(env, id)?);
        let sizes = read_longs_or_null(env, sizes)?.ok_or_else(||throw_null(env))?;
        let p = emulator_memory::Profile { id: &id, title: "", guest, order, sizes: &sizes };
        let fields = emulator_memory::candidates(&maps, &p).into_iter()
            .flat_map(|b|[b.host.to_string(), b.end.to_string(), b.name]).collect::<Vec<_>>();
        Ok(Ok(fields))
    },
    |r| finish(env, r, |fields: Vec<String>| new_texts(env, &fields))
);

entry!(
    Java_com_retroshark_app_NativeLogic_emulatorMemoryAnchor(
        env, host: jlong, guest: jlong, width: jint, id: jstring, title: jstring,
        base: jlong, size: jlong, order: jint
    ) -> jlongArray,
    {
        let id = String::from_utf16_lossy(&read_text_required(env, id)?);
        let title = String::from_utf16_lossy(&read_text_required(env, title)?);
        let p = emulator_memory::Profile { id: &id, title: &title, guest: base, order, sizes: &[size] };
        Ok(emulator_memory::anchored_bank(host, guest, width, &p, size, order).map(|b|[b.host,b.end]))
    },
    |r| finish(env, r, |bounds: [i64;2]| new_longs(env, &bounds))
);

// Fields match ImportedCheats.pack and unpack. Counts delimit variable-length code lists.
fn cheat_fields(entries: Vec<imported_cheats::Entry>) -> Vec<String> {
    let mut out = Vec::new();
    for e in entries {
        out.extend([e.id,e.name,e.game,e.source,e.problem.unwrap_or_default(),e.format.unwrap_or_default(),
            e.profile.to_string(),e.big_endian.to_string(),e.profile_kind.to_string(),
            e.offset.to_string(),e.value.to_string(),e.codes.len().to_string()]);
        for code in e.codes {
            out.push(code.len().to_string());
            out.extend(code.into_iter().map(|v|v.to_string()));
        }
        out.push(e.tokens.len().to_string());
        out.extend(e.tokens);
    }
    out
}

fn cheat_entries(fields: Vec<Option<Vec<u16>>>) -> Option<Vec<imported_cheats::Entry>> {
    let mut fields = fields.into_iter().map(|v|v.map(|s|String::from_utf16_lossy(&s)));
    let mut entries = Vec::new();
    while let Some(id) = fields.next() {
        let mut e = imported_cheats::Entry {
            id:id.unwrap_or_default(), name:fields.next()?.unwrap_or_default(),
            game:fields.next()?.unwrap_or_default(), source:fields.next()?.unwrap_or_default(),
            problem:fields.next()?.filter(|s|!s.is_empty()), format:fields.next()?.filter(|s|!s.is_empty()),
            profile:fields.next()??.parse().ok()?, big_endian:fields.next()??.parse().ok()?,
            profile_kind:fields.next()??.parse().ok()?, offset:fields.next()??.parse().ok()?,
            value:fields.next()??.parse().ok()?, ..Default::default()
        };
        if e.problem.is_none() && e.profile && !(0..=2).contains(&e.profile_kind) { return None; }
        for _ in 0..fields.next()??.parse::<usize>().ok()? {
            let n = fields.next()??.parse::<usize>().ok()?;
            if !(2..=3).contains(&n) { return None; }
            let mut code = Vec::with_capacity(n);
            for _ in 0..n { code.push(fields.next()??.parse().ok()?); }
            e.codes.push(code);
        }
        for _ in 0..fields.next()??.parse::<usize>().ok()? { e.tokens.push(fields.next()??); }
        entries.push(e);
    }
    Some(entries)
}

entry!(
    Java_com_retroshark_app_NativeLogic_importedCheatsParse(
        env, input: jstring, source: jstring, mode: jint
    ) -> jobjectArray,
    {
        let text = String::from_utf16_lossy(&read_text_required(env, input)?);
        let source = String::from_utf16_lossy(&read_text_required(env, source)?);
        let parse = match mode {
            1 => imported_cheats::parse_cwcheat,
            2 => imported_cheats::parse_profile,
            3 => imported_cheats::parse_native,
            _ => imported_cheats::parse_any,
        };
        Ok(parse(&text,&source).map(cheat_fields))
    },
    |r| finish(env, r, |rows: Vec<String>| new_texts(env, &rows))
);

entry!(
    Java_com_retroshark_app_NativeLogic_importedCheatsText(env, text: jstring, entry: jobjectArray) -> jstring,
    {
        if entry.is_null() {
            let s = String::from_utf16_lossy(&read_text_required(env,text)?);
            return Ok(Ok(imported_cheats::normalize_codes(&s)));
        }
        let e = cheat_entries(read_text_array(env,entry)?).and_then(|mut v|v.pop())
            .ok_or_else(||throw(env,"java/lang/IllegalArgumentException",None))?;
        Ok(Ok(imported_cheats::editable_codes(&e)))
    },
    |r| finish(env, r, |text: String| new_text(env, &text))
);

entry!(
    Java_com_retroshark_app_NativeLogic_importedCheatsEdit(
        env, entries: jobjectArray, changes: jobjectArray, tolerant: jboolean
    ) -> jobjectArray,
    {
        let mut rows = cheat_entries(read_text_array(env,entries)?)
            .ok_or_else(||throw(env,"java/lang/IllegalArgumentException",None))?;
        let changes = read_text_array(env,changes)?;
        if changes.len() != rows.len()*2 { return Err(throw(env,"java/lang/IllegalArgumentException",None)); }
        for (row, pair) in rows.iter_mut().zip(changes.chunks_exact(2)) {
            if let (Some(name),Some(source)) = (&pair[0],&pair[1]) {
                match imported_cheats::edited(row,&String::from_utf16_lossy(name),&String::from_utf16_lossy(source)) {
                    Ok(edit) => *row=edit,
                    Err(e) if tolerant==0 => return Ok(Err(e)),
                    Err(_) => {}
                }
            }
        }
        Ok(Ok(cheat_fields(rows)))
    },
    |r| finish(env, r, |rows: Vec<String>| new_texts(env, &rows))
);

entry!(
    Java_com_retroshark_app_NativeLogic_importedCheatsPlan(
        env, entries: jobjectArray, bank: jlongArray, profile: jstring
    ) -> jobjectArray,
    {
        let rows = cheat_entries(read_text_array(env,entries)?)
            .ok_or_else(||throw(env,"java/lang/IllegalArgumentException",None))?;
        let profile = String::from_utf16_lossy(&read_text_required(env,profile)?);
        let bank = match profile_bank(read_longs_or_null(env,bank)?, &profile) {
            Ok(bank) => bank, Err(e) => return Ok(Err(e))
        };
        let mut out = Vec::new();
        for e in rows {
            let writes = match imported_cheats::plan(&e,bank.as_ref()) {
                Ok(writes) => writes, Err(e) => return Ok(Err(e))
            };
            out.push(writes.len().to_string());
            for w in writes {
                out.extend([w.address.to_string(),w.kind.to_string(),w.value.len().to_string()]);
                out.extend(w.value.into_iter().map(|v|v.to_string()));
            }
        }
        Ok(Ok(out))
    },
    |r| finish(env, r, |rows: Vec<String>| new_texts(env, &rows))
);

entry!(
    Java_com_retroshark_app_NativeLogic_cheatLibraryRead(env, io: jni_sys::jobject, limit: jint) -> jbyteArray,
    {
        if io.is_null() {
            return Err(throw(env,"java/io/IOException",Some(&"Cannot open file.".encode_utf16().collect::<Vec<_>>())));
        }
        let class = jni!(env, GetObjectClass)(env, io);
        if class.is_null() { return Err(Thrown); }
        let read = jni!(env, GetMethodID)(env, class, c"next".as_ptr(), c"()[B".as_ptr());
        if read.is_null() { return Err(Thrown); }
        let call = jni!(env, CallObjectMethodA);
        let release = jni!(env, DeleteLocalRef);
        let next = || {
            let page = call(env, io, read, std::ptr::null());
            let failed = || JavaError::new("IOException","Cheat read failed.");
            if pending(env) { return Err(failed()); }
            if page.is_null() { return Ok(None); }
            let bytes = read_bytes(env, page);
            release(env, page);
            bytes.map(Some).map_err(|_|failed())
        };
        let result = cheat_library::read(Some(next),limit);
        if pending(env) { return Err(Thrown); }
        if let Err(e) = &result { return Err(throw(env,"java/io/IOException",e.message_for_android())); }
        Ok(result)
    },
    |r| finish(env, r, |bytes: Vec<u8>| new_bytes(env, &bytes))
);

entry!(
    Java_com_retroshark_app_NativeLogic_cheatLibraryZip(env, data: jbyteArray) -> jboolean,
    {
        let result = cheat_library::import_database(&read_bytes(env,data)?);
        if let Err(e) = &result { return Err(throw(env,"java/io/IOException",e.message_for_android())); }
        Ok(result.map(u8::from))
    },
    |r| finish_value(env, r, 0)
);

entry!(
    Java_com_retroshark_app_NativeLogic_cheatLibraryLimit(env, kind: jint, count: jlong) -> jint,
    {
        let result = cheat_library::check_limit(kind,count);
        if let Err(e) = &result { return Err(throw(env,"java/io/IOException",e.message_for_android())); }
        Ok(result.map(|()| count as jint))
    },
    |r| finish_value(env, r, 0)
);

entry!(
    Java_com_retroshark_app_NativeLogic_cheatLibraryFiles(
        env, names: jobjectArray, legacy: jobjectArray
    ) -> jlongArray,
    {
        let names:Vec<_> = read_text_array(env,names)?.into_iter()
            .map(|v|String::from_utf16_lossy(v.as_deref().unwrap_or_default())).collect();
        let indices: Vec<i64> = if legacy.is_null() {
            cheat_library::directory(&names).into_iter().map(i64::from).collect()
        } else {
            let data = read_text_array(env,legacy)?;
            names.iter().zip(data).enumerate().filter_map(|(i,(name,text))|{
                let text = text.map(|v|String::from_utf16_lossy(&v));
                cheat_library::remove_legacy_defaults(name,text.as_deref()).then_some(i as i64)
            }).collect()
        };
        Ok(Ok(indices))
    },
    |r| finish(env, r, |indices: Vec<i64>| new_longs(env, &indices))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveSymbolsValidName(
    env: *mut JNIEnv, _class: jclass, name: jstring,
) -> jboolean {
    unsafe {
        match read_text(env, name) {
            Ok(opt) => {
                let s = opt.map(|u| String::from_utf16_lossy(&u));
                u8::from(live_symbols::valid_name(s.as_deref()))
            }
            Err(_) => 0,
        }
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveSymbolsFindModuleHeader(
    env: *mut JNIEnv, _class: jclass, maps: jstring, wanted: jstring,
) -> jlong {
    unsafe {
        let res = (|| {
            let maps = String::from_utf16_lossy(&read_text_required(env, maps)?);
            let wanted = String::from_utf16_lossy(&read_text_required(env, wanted)?);
            Ok(live_symbols::find_module_header(&maps, &wanted))
        })();
        finish_value(env, res, 0)
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveTypeValidName(
    env: *mut JNIEnv, _class: jclass, name: jstring,
) -> jboolean {
    unsafe {
        match read_text(env, name) {
            Ok(opt) => {
                let s = opt.map(|u| String::from_utf16_lossy(&u));
                u8::from(live_type_database::valid_name(s.as_deref()))
            }
            Err(_) => 0,
        }
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveTypeValidDisplay(
    env: *mut JNIEnv, _class: jclass, display: jstring,
) -> jboolean {
    unsafe {
        match read_text_required(env, display) {
            Ok(u) => u8::from(live_type_database::valid_display(&String::from_utf16_lossy(&u))),
            Err(_) => 0,
        }
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveTypeValidBits(
    env: *mut JNIEnv, _class: jclass, field_type: jstring, width: jint, start: jint, size: jint,
) -> jboolean {
    unsafe {
        match read_text_required(env, field_type) {
            Ok(u) => u8::from(live_type_database::valid_bits(
                &String::from_utf16_lossy(&u), width, start, size,
            )),
            Err(_) => 0,
        }
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveTypeFieldWidth(
    env: *mut JNIEnv, _class: jclass, field_type: jstring,
) -> jint {
    unsafe {
        let res = read_text_required(env, field_type)
            .map(|u| live_type_database::field_width(&String::from_utf16_lossy(&u)));
        finish_value(env, res, 0)
    }
}

#[path = "saved_list_wire.rs"]
mod saved_list_wire;

entry!(
    Java_com_retroshark_app_NativeLogic_liveSavedListDecode(env, json: jstring) -> jbyteArray,
    {
        let text = String::from_utf16_lossy(&read_text_required(env, json)?);
        let rows = live_saved_list::decode(&text);
        if let Err(e) = &rows {
            let class = match e.class {
                "Exception" => "java/lang/Exception",
                "JSONException" => "org/json/JSONException",
                _ => e.jni_class(),
            };
            return Err(throw(env, class, e.message_for_android()));
        }
        Ok(rows.map(|items| saved_list_wire::pack(&items)))
    },
    |r| finish(env, r, |bytes: Vec<u8>| new_bytes(env, &bytes))
);

entry!(
    Java_com_retroshark_app_NativeLogic_liveSavedListEncode(env, data: jbyteArray) -> jstring,
    {
        let data = read_bytes(env, data)?;
        Ok(saved_list_wire::unpack(&data).map(|items| live_saved_list::encode(&items))
            .ok_or_else(|| JavaError::new("IllegalArgumentException", "Invalid saved list transfer")))
    },
    |r| finish(env, r, |json: String| new_text(env, &json))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveSavedListValidateJson(
    env: *mut JNIEnv, _class: jclass, json: jstring,
) -> jint {
    unsafe {
        let res = read_text_required(env, json)
            .map(|u| live_saved_list::decode(&String::from_utf16_lossy(&u)).map(|v| v.len() as i32));
        finish_value(env, res, 0)
    }
}

// ---- Stage 4 JNI entry points ----

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_emulatorMemorySearchOrder(
    env: *mut JNIEnv, _class: jclass, profile_id: jstring,
) -> jint {
    unsafe {
        let id = read_text(env, profile_id).ok().flatten().map(|u| String::from_utf16_lossy(&u));
        emulator_memory::search_order(id.as_deref())
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_emulatorMemoryCoreOrder(
    env: *mut JNIEnv, _class: jclass, maps: jstring,
) -> jint {
    unsafe {
        let m = read_text(env, maps).ok().flatten().map(|u| String::from_utf16_lossy(&u));
        emulator_memory::core_order(m.as_deref())
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_emulatorMemoryTranslate(
    env: *mut JNIEnv, _class: jclass, host: jlong, end: jlong, guest: jlong, order: jint,
    profile: jstring, name: jstring, address: jlong, width: jint,
) -> jlong {
    unsafe {
        let res = (|| {
            let p = String::from_utf16_lossy(&read_text(env, profile)?.unwrap_or_default());
            let n = String::from_utf16_lossy(&read_text(env, name)?.unwrap_or_default());
            Ok(emulator_memory::Bank::new(host, end, guest, order, &p, &n)
                .and_then(|b| b.translate(address, width)))
        })();
        finish_value(env, res, 0)
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_emulatorMemoryGuestAddress(
    env: *mut JNIEnv, _class: jclass, host: jlong, end: jlong, guest: jlong, order: jint,
    profile: jstring, name: jstring, host_address: jlong, width: jint,
) -> jlong {
    unsafe {
        let res = (|| {
            let p = String::from_utf16_lossy(&read_text(env, profile)?.unwrap_or_default());
            let n = String::from_utf16_lossy(&read_text(env, name)?.unwrap_or_default());
            Ok(emulator_memory::Bank::new(host, end, guest, order, &p, &n)
                .and_then(|b| b.guest_address(host_address, width)))
        })();
        finish_value(env, res, 0)
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_emulatorMemoryLogicalLittle(
        env, host: jlong, end: jlong, guest: jlong, order: jint,
        profile: jstring, name: jstring, raw: jbyteArray
    ) -> jbyteArray,
    {
        let p = String::from_utf16_lossy(&read_text(env, profile)?.unwrap_or_default());
        let n = String::from_utf16_lossy(&read_text(env, name)?.unwrap_or_default());
        let bytes = read_bytes(env, raw)?;
        Ok(emulator_memory::Bank::new(host, end, guest, order, &p, &n)
            .map(|b| b.logical_little(&bytes)))
    },
    |r| finish(env, r, |v: Vec<u8>| new_bytes(env, &v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_emulatorMemoryFormat(
        env, host: jlong, end: jlong, guest: jlong, order: jint,
        profile: jstring, name: jstring, verified: jboolean, at: jlong, raw: jbyteArray
    ) -> jstring,
    {
        let p = String::from_utf16_lossy(&read_text(env, profile)?.unwrap_or_default());
        let n = String::from_utf16_lossy(&read_text(env, name)?.unwrap_or_default());
        let bytes = read_bytes(env, raw)?;
        Ok(emulator_memory::Bank::new(host, end, guest, order, &p, &n).and_then(|mut b| {
            b.verified = verified != 0;
            emulator_memory::format_code(&b, at, &bytes)
        }))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_importedCheatsRomOnly(
    env: *mut JNIEnv, _class: jclass, token: jstring,
) -> jboolean {
    unsafe {
        match read_text_required(env, token) {
            Ok(u) => u8::from(imported_cheats::rom_only(&String::from_utf16_lossy(&u))),
            Err(_) => 0,
        }
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_cheatLibraryExtension(env, format: jint) -> jstring,
    { Ok(Ok(cheat_library::extension(format))) },
    |r| finish(env, r, |s: &str| new_text(env, s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_cheatLibraryTemplate(env, format: jint) -> jstring,
    { Ok(Ok(cheat_library::template(format))) },
    |r| finish(env, r, |s: &str| new_text(env, s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_cheatLibraryCleanArchiveName(env, name: jstring) -> jstring,
    {
        let name = String::from_utf16_lossy(&read_text_required(env, name)?);
        Ok(Ok(cheat_library::clean_archive_name(&name)))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_cheatLibraryIsSupportedFilename(
    env: *mut JNIEnv, _class: jclass, name: jstring,
) -> jboolean {
    unsafe {
        match read_text_required(env, name) {
            Ok(u) => u8::from(cheat_library::is_supported_filename(&String::from_utf16_lossy(&u))),
            Err(_) => 0,
        }
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_emulatorToolsValidateRootRequest(
    env: *mut JNIEnv, _class: jclass, operation: jstring, pid: jstring,
    token: jstring, address: jstring, size: jstring,
) {
    unsafe {
        let step = (|| {
            let op = String::from_utf16_lossy(&read_text_required(env, operation)?);
            let p = String::from_utf16_lossy(&read_text_required(env, pid)?);
            let t = String::from_utf16_lossy(&read_text_required(env, token)?);
            let a = String::from_utf16_lossy(&read_text_required(env, address)?);
            let s = String::from_utf16_lossy(&read_text_required(env, size)?);
            if let Err(e) = emulator_tools::validate_root_request(&op, &p, &t, &a, &s) {
                let _ = throw_java(env, &e);
            }
            Ok::<(), Thrown>(())
        })();
        let _ = step;
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_emulatorToolsGameIdSummary(
        env, source: jstring, system: jstring, game_id: jstring,
        region: jstring, title: jstring, path: jstring
    ) -> jstring,
    {
        let s = |v: jstring| unsafe { read_text(env, v).map(|o| o.map(|u| String::from_utf16_lossy(&u)).unwrap_or_default()) };
        let g = emulator_tools::GameId {
            source: s(source)?, system: s(system)?, profile: String::new(),
            game_id: s(game_id)?, title: s(title)?, path: s(path)?,
            bank_start: 0, regions: String::new(), maps: String::new(), region: s(region)?,
        };
        Ok(Ok(g.summary()))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_emulatorToolsGameIdDisplayTitle(
        env, source: jstring, system: jstring, game_id: jstring,
        region: jstring, title: jstring, show_region: jboolean
    ) -> jstring,
    {
        let s = |v: jstring| unsafe { read_text(env, v).map(|o| o.map(|u| String::from_utf16_lossy(&u)).unwrap_or_default()) };
        let g = emulator_tools::GameId {
            source: s(source)?, system: s(system)?, profile: String::new(),
            game_id: s(game_id)?, title: s(title)?, path: String::new(),
            bank_start: 0, regions: String::new(), maps: String::new(), region: s(region)?,
        };
        Ok(Ok(g.display_title(show_region != 0)))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_emulatorToolsParseGameIdFull(
        env, raw: jstring
    ) -> jobjectArray,
    {
        let raw = String::from_utf16_lossy(&read_text_required(env, raw)?);
        Ok(emulator_tools::parse_game_id_full(&raw).map(|g| vec![
            g.source, g.system, g.profile, g.game_id, g.title, g.path,
            (g.bank_start as u64).to_string(), g.region, g.regions, g.maps,
        ]))
    },
    |r| finish(env, r, |rows: Vec<String>| new_texts(env, &rows))
);

entry!(
    Java_com_retroshark_app_NativeLogic_emulatorVerified(
        env, raw: jstring, pid: jstring, token: jstring
    ) -> jobjectArray,
    {
        let text = String::from_utf16_lossy(&read_text_required(env, raw)?);
        let pid = String::from_utf16_lossy(&read_text_required(env, pid)?);
        let token = String::from_utf16_lossy(&read_text_required(env, token)?);
        let result = emulator_tools::decode_verified_bank(&text,&pid,&token);
        if let Err(e) = &result && e.class=="JSONException" {
            return Err(throw(env,"org/json/JSONException",e.message_for_android()));
        }
        Ok(result.map(|b|vec![b.host.to_string(),b.end.to_string(),b.guest.to_string(),b.order.to_string(),b.profile]))
    },
    |r| finish(env,r,|v:Vec<String>|new_texts(env,&v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_emulatorCheck(
        env, game: jobjectArray, start: jlong, maps: jstring, bank: jlongArray, reader: jni_sys::jobject
    ) -> jlongArray,
    {
        let fields=read_text_array(env,game)?;
        let field=|i:usize|String::from_utf16_lossy(fields.get(i).and_then(Option::as_deref).unwrap_or_default());
        let det=emulator_tools::GameId{source:field(0),profile:field(1),game_id:field(2),bank_start:start,..Default::default()};
        let maps=String::from_utf16_lossy(&read_text_required(env,maps)?);
        let bounds=read_longs_or_null(env,bank)?;
        let read=if reader.is_null(){std::ptr::null_mut()}else{
            let class=jni!(env,GetObjectClass)(env,reader);
            if class.is_null(){return Err(Thrown)}
            let method=jni!(env,GetMethodID)(env,class,c"read".as_ptr(),c"(JI)[B".as_ptr());
            if method.is_null(){return Err(Thrown)}
            method
        };
        let call=jni!(env,CallObjectMethodA);
        let release=jni!(env,DeleteLocalRef);
        let mut fetch=|addr:i64,n:usize|{
            if read.is_null() || pending(env){return None}
            let args=[jvalue{j:addr},jvalue{i:n as i32}];
            let data=call(env,reader,read,args.as_ptr());
            if pending(env)||data.is_null(){return None}
            let bytes=read_bytes(env,data);
            release(env,data);
            bytes.ok()
        };
        let matched=if let Some(v)=bounds{
            match profile_bank(Some(v),&det.profile) {
                Ok(Some(b)) if emulator_tools::bank_holds_game_id(&b,&det,&mut fetch)=>Some(b),
                _=>None,
            }
        }else{
            emulator_tools::auto_verify(&det,&maps,if read.is_null(){None}else{Some(&mut fetch)})
        };
        if pending(env){return Err(Thrown)}
        Ok(Ok(matched.map(|b|vec![b.host,b.end,b.guest,i64::from(b.order)]).unwrap_or_default()))
    },
    |r| finish(env,r,|v:Vec<i64>|new_longs(env,&v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_rootBridgeRead(
        env, stream: jni_sys::jobject, max: jint, label: jstring
    ) -> jbyteArray,
    {
        if stream.is_null(){return Err(throw_null(env))}
        let label=read_text(env,label)?.map(|s|String::from_utf16_lossy(&s)).unwrap_or_else(||"null".into());
        let class=jni!(env,GetObjectClass)(env,stream);
        if class.is_null(){return Err(Thrown)}
        let lookup=jni!(env,GetMethodID);
        let next=lookup(env,class,c"next".as_ptr(),c"()[B".as_ptr());
        if next.is_null(){return Err(Thrown)}
        let wait=lookup(env,class,c"exitCode".as_ptr(),c"()I".as_ptr());
        if wait.is_null(){return Err(Thrown)}
        let call=jni!(env,CallObjectMethodA);
        let code=jni!(env,CallIntMethodA);
        let release=jni!(env,DeleteLocalRef);
        let failed=||JavaError::new("IOException","Stream interrupted");
        let result=root_bridge::read_stdout(||{
            let data=call(env,stream,next,std::ptr::null());
            if pending(env){return Err(failed())}
            if data.is_null(){return Ok(None)}
            let bytes=read_bytes(env,data);
            release(env,data);
            bytes.map(Some).map_err(|_|failed())
        },||{
            let exit=code(env,stream,wait,std::ptr::null());
            if pending(env){Err(failed())}else{Ok(exit)}
        },max,&label);
        if pending(env){return Err(Thrown)}
        if let Err(e)=&result{return Err(throw(env,"java/io/IOException",e.message_for_android()))}
        Ok(result)
    },
    |r| finish(env,r,|v:Vec<u8>|new_bytes(env,&v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_rootBridgeFrame(env, header: jint) -> jint,
    {
        let result=root_bridge::decode_frame_header(header.to_le_bytes());
        if let Err(e)=&result{return Err(throw(env,"java/io/IOException",e.message_for_android()))}
        Ok(result.map(|frame|match frame{
            None=>i32::MIN,Some((true,n))=>!(n as i32),Some((false,n))=>n as i32,
        }))
    },
    |r| finish_value(env,r,i32::MIN)
);

entry!(
    Java_com_retroshark_app_NativeLogic_liveReaderPage(env, reader: jni_sys::jobject, count: jint) -> jbyteArray,
    {
        if reader.is_null(){return Err(throw_null(env))}
        if !(1..=64).contains(&count){return Err(throw(env,"java/lang/IllegalArgumentException",None))}
        let class=jni!(env,GetObjectClass)(env,reader);
        if class.is_null(){return Err(Thrown)}
        let next=jni!(env,GetMethodID)(env,class,c"readChunk".as_ptr(),c"(I)[B".as_ptr());
        if next.is_null(){return Err(Thrown)}
        let call=jni!(env,CallObjectMethodA);
        let release=jni!(env,DeleteLocalRef);
        let result=live_reader::read(|length|{
            let arg=jvalue{i:length as i32};
            let data=call(env,reader,next,&arg);
            let failed=||JavaError::new("IOException","Live reader interrupted.");
            if pending(env)||data.is_null(){return Err(failed())}
            let bytes=read_bytes(env,data);
            release(env,data);
            bytes.map_err(|_|failed())
        },count as usize);
        if pending(env){return Err(Thrown)}
        if let Err(e)=&result{return Err(throw(env,"java/io/IOException",e.message_for_android()))}
        Ok(result.map(|rows|{
            let mut page=Vec::with_capacity(rows.len()*9);
            for row in rows{
                page.push(u8::from(row.is_some()));
                page.extend(row.unwrap_or_default());
            }
            page
        }))
    },
    |r| finish(env,r,|v:Vec<u8>|new_bytes(env,&v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_speedClientState(env, line: jstring) -> jobjectArray,
    {
        let line=String::from_utf16_lossy(&read_text_required(env,line)?);
        Ok(speed_client::parse_state(&line).map(|s|vec![
            (s.rate.to_bits() as i64).to_string(),s.mask.to_string(),s.hooks.to_string(),
            s.calls.to_string(),s.active.to_string(),s.pending.to_string(),s.message,s.stale_target.to_string(),
            s.offset_nanos.to_string(),s.rng.to_string(),s.rng_calls.to_string()
        ]))
    },
    |r| finish(env,r,|v:Vec<String>|new_texts(env,&v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_speedClientCommand(
        env, kind:jint, mask:jint, value:jlong, step:jlong, first:jstring, second:jstring
    ) -> jstring,
    {
        let a=String::from_utf16_lossy(&read_text_required(env,first)?);
        let b=String::from_utf16_lossy(&read_text_required(env,second)?);
        Ok(Ok(speed_client::format_command(kind,mask,value,step,&a,&b)))
    },
    |r| finish(env,r,|v:String|new_text(env,&v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_speedClientRange(
        env, pid:jstring, token:jstring, op:jint, address:jlong, size:jlong
    ) -> jint,
    {
        let p=String::from_utf16_lossy(&read_text_required(env,pid)?);
        let t=String::from_utf16_lossy(&read_text_required(env,token)?);
        Ok(speed_client::validate_range(&p,&t,op,address,size).map(|()|0))
    },
    |r| finish_value(env,r,0)
);

entry!(
    Java_com_retroshark_app_NativeLogic_speedClientRelease(env, text:jstring) -> jint,
    {
        let text=String::from_utf16_lossy(&read_text_required(env,text)?);
        Ok(speed_client::verify_release(&text).map(|()|0))
    },
    |r| finish_value(env,r,0)
);

entry!(Java_com_retroshark_app_NativeLogic_sessionAttachmentFiles(env) -> jobjectArray, {
    Ok(Ok(session_attachment::transient_files()))
}, |r| finish(env,r,|v:Vec<String>|new_texts(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_sessionAttachmentMask(env, names: jobjectArray) -> jbyteArray, {
    let names:Vec<_> = read_text_array(env,names)?.into_iter().map(|n|String::from_utf16_lossy(&n.unwrap_or_default())).collect();
    Ok(Ok(session_attachment::transient_result_mask(&names)))
}, |r| finish(env,r,|v:Vec<u8>|new_bytes(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_autoAssemblerCommitPersistOrUndo(env, actions: jni_sys::jobject) -> jstring, {
    let class = jni!(env, GetObjectClass)(env, actions);
    if class.is_null() { return Err(Thrown); }
    let method = jni!(env, GetMethodID)(env, class, c"invoke".as_ptr(), c"(I)Z".as_ptr());
    if method.is_null() { return Err(Thrown); }
    let call = jni!(env, CallBooleanMethodA);
    let run = |index| {
        // A pending unchecked exception must propagate without invoking further callbacks.
        if pending(env) || call(env, actions, method, [jvalue { i: index }].as_ptr()) == 0 || pending(env) {
            Err(JavaError::new("Callback", ""))
        } else { Ok(()) }
    };
    let result = retroshark_logic::auto_assembler_commit::persist_or_undo(
        || run(0), || run(1), || run(2), || run(3));
    if pending(env) { return Err(Thrown); }
    // Java retains the actual IOException object, including its cause and stack.
    Ok(Ok(result.err().filter(|e| e.class != "Callback").and_then(|e| e.message)))
}, |r| finish(env,r,|msg:Option<Vec<u16>>| match msg {
    Some(v) => new_text_units(env,&v),
    None => Ok(std::ptr::null_mut()),
}));

entry!(Java_com_retroshark_app_NativeLogic_processCatalogRows(env, raw:jstring) -> jobjectArray, {
    let text=String::from_utf16_lossy(&read_text_required(env,raw)?);
    Ok(Ok(process_catalog::parse_rows(&text)))
}, |r| finish(env,r,|v:Vec<String>|new_texts(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_processCatalogCategories(env, rows:jobjectArray) -> jbyteArray, {
    let rows:Vec<_>=read_text_array(env,rows)?.into_iter().map(|v|String::from_utf16_lossy(&v.unwrap_or_default())).collect();
    Ok(Ok(process_catalog::categories(&rows)))
}, |r| finish(env,r,|v:Vec<u8>|new_bytes(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_processCatalogDescriptions(env, rows:jobjectArray) -> jobjectArray, {
    let rows:Vec<_>=read_text_array(env,rows)?.into_iter().map(|v|String::from_utf16_lossy(&v.unwrap_or_default())).collect();
    Ok(Ok(process_catalog::descriptions(&rows)))
}, |r| finish(env,r,|v:Vec<String>|new_texts(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_liveWorkspaceFastScanLabel(env, alignment:jint, raw:jstring) -> jstring, {
    let value=String::from_utf16_lossy(&read_text_required(env,raw)?);
    Ok(Ok(retroshark_logic::live_workspace::fast_scan_label(alignment, &value)))
}, |r| finish(env,r,|v:String|new_text(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_liveWorkspaceProtectionLabel(env, raw:jstring) -> jstring, {
    let value=String::from_utf16_lossy(&read_text_required(env,raw)?);
    Ok(Ok(retroshark_logic::live_workspace::protection_label(&value)))
}, |r| finish(env,r,|v:String|new_text(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_liveWorkspaceHexOption(env, raw:jstring) -> jstring, {
    let value=String::from_utf16_lossy(&read_text_required(env,raw)?);
    Ok(Ok(retroshark_logic::live_workspace::hex_option(&value)))
}, |r| finish(env,r,|v:String|new_text(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_editHistoryTransition(env, limit:jint, undo:jint, redo:jint, op:jint, slot:jlong) -> jlongArray, {
    Ok(retroshark_logic::edit_history::transition(limit,undo as usize,redo as usize,op,slot))
}, |r| finish(env,r,|v:Vec<i64>|new_longs(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_editTypeHistoryRememberAll(env, encoded:jstring, pairs:jlongArray) -> jstring, {
    let text=read_text(env,encoded)?.map(|s|String::from_utf16_lossy(&s));
    let mut h=edit_type_history::EditTypeHistory::decode(text.as_deref());
    let entries=read_longs_or_null(env,pairs)?.ok_or_else(||throw_null(env))?;
    let (rows,tail)=entries.as_chunks::<2>();
    if !tail.is_empty() {return Ok(Err(JavaError::null_message("IllegalArgumentException")));}
    for &[address,kind] in rows {h.remember(address,kind as i32);}
    Ok(Ok(h.encode()))
}, |r| finish(env,r,|v:String|new_text(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_editTypeHistoryChooseAll(env, encoded:jstring, packed:jlongArray) -> jlongArray, {
    let text=read_text(env,encoded)?.map(|s|String::from_utf16_lossy(&s));
    let h=edit_type_history::EditTypeHistory::decode(text.as_deref());
    let rows=read_longs_or_null(env,packed)?.ok_or_else(||throw_null(env))?;
    let mut input=rows.as_slice();
    let mut result=Vec::new();
    while !input.is_empty() {
        let &[address,fallback,n,ref rest @ ..]=input else {return Ok(Err(JavaError::null_message("IllegalArgumentException")));};
        let Some((choices,next))=rest.split_at_checked(n as usize) else {return Ok(Err(JavaError::null_message("IllegalArgumentException")));};
        let available:Vec<i32>=choices.iter().map(|&k|k as i32).collect();
        result.push(i64::from(h.choose(address,&available,fallback as i32)));
        input=next;
    }
    Ok(Ok(result))
}, |r| finish(env,r,|v:Vec<i64>|new_longs(env,&v)));

#[path = "cheat_table_wire.rs"]
mod cheat_table_wire;

entry!(Java_com_retroshark_app_NativeLogic_cheatTableXmlDecode(env, nodes:jobjectArray, structures:jboolean) -> jobjectArray, {
    let fields=read_text_array(env,nodes)?.into_iter().map(|v|String::from_utf16_lossy(&v.unwrap_or_default())).collect();
    Ok(cheat_table_wire::decode(fields,structures!=0))
}, |r| finish(env,r,|v:Vec<String>|new_texts(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_cheatTableXmlSaved(env, rows:jobjectArray) -> jbyteArray, {
    let fields=read_text_array(env,rows)?.into_iter().map(|v|String::from_utf16_lossy(&v.unwrap_or_default())).collect();
    Ok(cheat_table_wire::saved(fields))
}, |r| finish(env,r,|v:Vec<u8>|new_bytes(env,&v)));

entry!(Java_com_retroshark_app_NativeLogic_cheatTableXmlExport(env, entries:jbyteArray, state:jlongArray) -> jstring, {
    let data=read_bytes(env,entries)?;
    let live=read_longs_or_null(env,state)?.ok_or_else(||throw_null(env))?;
    Ok(cheat_table_wire::export(&data,&live))
}, |r| finish(env,r,|v:String|new_text(env,&v)));

// ---- Stage 5 JNI entry points ----

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_rootBridgeValidateHelper(
    env: *mut JNIEnv, _class: jclass, helper: jstring,
) {
    unsafe {
        let h = read_text(env, helper).ok().flatten().map(|u| String::from_utf16_lossy(&u));
        if let Err(e) = root_bridge::validate_helper(h.as_deref()) {
            let _ = throw(env,"java/io/IOException",e.message_for_android());
        }
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_rootBridgeJoinQuoted(
        env, args: jobjectArray
    ) -> jstring,
    {
        let items: Vec<String> = read_text_array(env, args)?.into_iter()
            .map(|o| o.map(|u| String::from_utf16_lossy(&u)).unwrap_or_default()).collect();
        Ok(Ok(root_bridge::join_quoted(&items)))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_rootBridgeEncodeRequest(
        env, args: jobjectArray
    ) -> jbyteArray,
    {
        let items: Vec<String> = read_text_array(env, args)?.into_iter()
            .map(|o| o.map(|u| String::from_utf16_lossy(&u)).unwrap_or_default()).collect();
        let result=root_bridge::encode_request(&items);
        if let Err(e)=&result{return Err(throw(env,"java/io/IOException",e.message_for_android()))}
        Ok(result)
    },
    |r| finish(env, r, |v: Vec<u8>| new_bytes(env, &v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_rootBridgeKillGeteventCommand(
        env, pid: jint
    ) -> jstring,
    { Ok(Ok(root_bridge::kill_getevent_command(pid))) },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_liveReaderEncodeRequest(
        env, addresses: jlongArray, kinds: jbyteArray
    ) -> jbyteArray,
    {
        let addrs = read_longs_or_null(env, addresses)?.ok_or_else(|| throw_null(env))?;
        let ks = read_bytes(env, kinds)?;
        let result=live_reader::encode_request(&addrs,&ks);
        if let Err(e)=&result && e.class=="IOException"{
            return Err(throw(env,"java/io/IOException",e.message_for_android()));
        }
        Ok(result)
    },
    |r| finish(env, r, |v: Vec<u8>| new_bytes(env, &v))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_speedClientValidateIdentity(
    env: *mut JNIEnv, _class: jclass, pid: jstring, token: jstring,
) {
    unsafe {
        let step = (|| {
            let p = String::from_utf16_lossy(&read_text_required(env, pid)?);
            let t = String::from_utf16_lossy(&read_text_required(env, token)?);
            if let Err(e) = speed_client::validate_identity(&p, &t) {
                let _ = throw_java(env, &e);
            }
            Ok::<(), Thrown>(())
        })();
        let _ = step;
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_speedClientValidateSet(
    env: *mut JNIEnv, _class: jclass, speed: jdouble, mask: jint,
) {
    unsafe {
        if let Err(e) = speed_client::validate_set(speed, mask) {
            let _ = throw_java(env, &e);
        }
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_speedClientFormatSet(
        env, speed: jdouble, mask: jint
    ) -> jstring,
    { Ok(Ok(speed_client::format_set(speed, mask))) },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_speedClientFormatJump(
        env, seconds: jdouble
    ) -> jstring,
    { Ok(Ok(speed_client::format_jump(seconds))) },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_speedClientParseOwnerToken(
        env, stat: jstring
    ) -> jstring,
    {
        let stat = String::from_utf16_lossy(&read_text_required(env, stat)?);
        Ok(speed_client::parse_owner_token(&stat))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_speedClientParseReady(
    env: *mut JNIEnv, _class: jclass, line: jstring,
) {
    unsafe {
        let step = (|| {
            let l = String::from_utf16_lossy(&read_text_required(env, line)?);
            if let Err(e) = speed_client::parse_ready(&l) {
                let _ = throw_java(env, &e);
            }
            Ok::<(), Thrown>(())
        })();
        let _ = step;
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_speedClientParsePageResponse(
    env: *mut JNIEnv, _class: jclass, text: jstring,
) -> jlong {
    unsafe {
        let res = read_text_required(env, text)
            .map(|u| speed_client::parse_page_response(&String::from_utf16_lossy(&u)));
        finish_value(env, res, 0)
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_speedClientParseRegionResponse(
        env, text: jstring
    ) -> jlongArray,
    {
        let t = String::from_utf16_lossy(&read_text_required(env, text)?);
        Ok(speed_client::parse_region_response(&t))
    },
    |r| finish(env, r, |v: [i64; 2]| new_longs(env, &v))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_sessionAttachmentIsTransientResultStore(
    env: *mut JNIEnv, _class: jclass, name: jstring,
) -> jboolean {
    unsafe {
        match read_text_required(env, name) {
            Ok(u) => u8::from(session_attachment::is_transient_result_store(
                &String::from_utf16_lossy(&u),
            )),
            Err(_) => 0,
        }
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_processCatalogPcGameExeName(
        env, command: jstring
    ) -> jstring,
    {
        let c = read_text(env, command)?.map(|u| String::from_utf16_lossy(&u));
        Ok(Ok(process_catalog::pc_game_exe_name(c.as_deref())))
    },
    |r| finish(env, r, |s: Option<String>| match s {
        Some(t) => new_text(env, &t),
        None => Ok(std::ptr::null_mut()),
    })
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_processCatalogIsEmulator(
    env: *mut JNIEnv, _class: jclass, package_name: jstring, name: jstring,
) -> jboolean {
    unsafe {
        let p = read_text(env, package_name).ok().flatten().map(|u| String::from_utf16_lossy(&u));
        let n = read_text(env, name).ok().flatten().map(|u| String::from_utf16_lossy(&u));
        u8::from(process_catalog::is_emulator(p.as_deref(), n.as_deref()))
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_processCatalogTreatedAsSystem(
    env: *mut JNIEnv, _class: jclass, package_name: jstring, name: jstring, command: jstring,
) -> jboolean {
    unsafe {
        let p = read_text(env, package_name).ok().flatten().map(|u| String::from_utf16_lossy(&u));
        let n = read_text(env, name).ok().flatten().map(|u| String::from_utf16_lossy(&u));
        let c = read_text(env, command).ok().flatten().map(|u| String::from_utf16_lossy(&u));
        u8::from(process_catalog::treated_as_system(p.as_deref(), n.as_deref(), c.as_deref()))
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_processCatalogFormatInformation(
        env, name: jstring, architecture: jstring, pid: jstring, kib: jlong, game_info: jstring
    ) -> jstring,
    {
        let n = String::from_utf16_lossy(&read_text_required(env, name)?);
        let a = String::from_utf16_lossy(&read_text_required(env, architecture)?);
        let p = String::from_utf16_lossy(&read_text_required(env, pid)?);
        let g = read_text(env, game_info)?.map(|u| String::from_utf16_lossy(&u));
        Ok(Ok(process_catalog::format_information(&n, &a, &p, kib, g.as_deref())))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_processCatalogClassify(
    _env: *mut JNIEnv, _class: jclass, installed: jboolean, is_emu: jboolean, is_game: jboolean,
) -> jint {
    process_catalog::classify(installed != 0, is_emu != 0, is_game != 0)
}

// ---- Stage 6 JNI entry points ----

entry!(
    Java_com_retroshark_app_NativeLogic_editTypeHistoryRemember(
        env, encoded: jstring, address: jlong, kind: jint
    ) -> jstring,
    {
        let enc = read_text(env, encoded)?.map(|u| String::from_utf16_lossy(&u));
        let mut hist = edit_type_history::EditTypeHistory::decode(enc.as_deref());
        hist.remember(address, kind);
        Ok(Ok(hist.encode()))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_editTypeHistoryChoose(
    env: *mut JNIEnv, _class: jclass, encoded: jstring, address: jlong,
    available: jni_sys::jintArray, fallback: jint,
) -> jint {
    unsafe {
        let enc = read_text(env, encoded).ok().flatten().map(|u| String::from_utf16_lossy(&u));
        let mut avail = Vec::new();
        if !available.is_null() {
            let _ = (|| {
                let len = jni!(env, GetArrayLength)(env, available);
                if len > 0 {
                    avail.resize(len as usize, 0i32);
                    jni!(env, GetIntArrayRegion)(env, available, 0, len, avail.as_mut_ptr());
                }
                Ok::<(), Thrown>(())
            })();
        }
        let hist = edit_type_history::EditTypeHistory::decode(enc.as_deref());
        hist.choose(address, &avail, fallback)
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_searchEditUpdatesApply(
        env, addresses: jlongArray, kinds: jbyteArray, values: jbyteArray,
        write_addrs: jlongArray, write_kinds: jlongArray, write_lens: jlongArray, write_data: jbyteArray
    ) -> jbyteArray,
    {
        let addrs = read_longs_or_null(env, addresses)?.ok_or_else(|| throw_null(env))?;
        let ks = read_bytes(env, kinds)?;
        let vs = read_bytes(env, values)?;
        let wa = read_longs_or_null(env, write_addrs)?.ok_or_else(|| throw_null(env))?;
        let wk = read_longs_or_null(env, write_kinds)?.ok_or_else(|| throw_null(env))?;
        let wl = read_longs_or_null(env, write_lens)?.ok_or_else(|| throw_null(env))?;
        let wd = read_bytes(env, write_data)?;
        let invalid = || JavaError::null_message("IllegalArgumentException");
        if wa.len()!=wk.len() || wa.len()!=wl.len() {return Ok(Err(invalid()));}
        let mut changes = Vec::with_capacity(wa.len());
        let mut remaining = wd.as_slice();
        for ((address,kind),length) in wa.into_iter().zip(wk).zip(wl) {
            let Some((bytes,tail)) = remaining.split_at_checked(length as usize) else {
                return Ok(Err(invalid()));
            };
            changes.push(search_edit_updates::Write {address, kind:kind as i32, value:bytes.to_vec()});
            remaining=tail;
        }
        if !remaining.is_empty(){return Ok(Err(invalid()));}
        let out = match search_edit_updates::apply(&addrs, &ks, &vs, &changes) {
            Ok(updated)=>updated,
            Err(error)=>return Ok(Err(error)),
        };
        let n = out.addresses.len();
        let mut buf = Vec::with_capacity(4 + n * 21);
        buf.extend_from_slice(&(n as i32).to_le_bytes());
        for a in out.addresses {
            buf.extend_from_slice(&a.to_le_bytes());
        }
        buf.extend_from_slice(&out.kinds);
        buf.extend_from_slice(&out.values);
        for s in out.source {
            buf.extend_from_slice(&s.to_le_bytes());
        }
        Ok(Ok(buf))
    },
    |r| finish(env, r, |v: Vec<u8>| new_bytes(env, &v))
);

// ---- Stage 1 remaining: LiveBytes & LongBitSet ----

fn build_bitset(flat: &[i64]) -> long_bit_set::LongBitSet {
    let mut set = long_bit_set::LongBitSet::new();
    for pair in flat.chunks_exact(2) {
        let _ = set.set_range(pair[0], pair[1]);
    }
    set
}

fn flatten_bitset(set: &long_bit_set::LongBitSet) -> Vec<i64> {
    let intervals = set.intervals();
    let mut out = Vec::with_capacity(intervals.len() * 2);
    for (a, b) in intervals {
        out.push(a);
        out.push(b);
    }
    out
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_liveBytesOverlay(
    env: *mut JNIEnv, _class: jclass, address: jlong, bytes: jbyteArray,
    offset: jint, width: jint, edited_address: jlong, edited: jbyteArray,
) {
    unsafe {
        let step: Jni<()> = (|| {
            let mut buf = read_bytes(env, bytes)?;
            let ed = read_bytes(env, edited)?;
            let outcome = live_bytes::overlay(
                address as u64, &mut buf, offset, width, edited_address as u64, &ed,
            );
            // Always write back in-place partial writes before throwing.
            let len = jsize::try_from(buf.len()).map_err(|_| Thrown)?;
            if len > 0 {
                jni!(env, SetByteArrayRegion)(env, bytes, 0, len, buf.as_ptr().cast());
            }
            if let Err(err) = outcome {
                return Err(throw_java(env, &err));
            }
            Ok(())
        })();
        let _ = step;
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_longBitSetSetRange(
        env, flat: jlongArray, from: jlong, to: jlong
    ) -> jlongArray,
    {
        let mut set = build_bitset(&read_longs_or_null(env, flat)?.unwrap_or_default());
        Ok(set.set_range(from, to).map(|()| flatten_bitset(&set)))
    },
    |r| finish(env, r, |v: Vec<i64>| new_longs(env, &v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_longBitSetClearRange(
        env, flat: jlongArray, from: jlong, to: jlong
    ) -> jlongArray,
    {
        let mut set = build_bitset(&read_longs_or_null(env, flat)?.unwrap_or_default());
        Ok(set.clear_range(from, to).map(|()| flatten_bitset(&set)))
    },
    |r| finish(env, r, |v: Vec<i64>| new_longs(env, &v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_longBitSetOr(
        env, a: jlongArray, b: jlongArray
    ) -> jlongArray,
    {
        let mut left = build_bitset(&read_longs_or_null(env, a)?.unwrap_or_default());
        let right = build_bitset(&read_longs_or_null(env, b)?.unwrap_or_default());
        Ok(left.or(Some(&right)).map(|()| flatten_bitset(&left)))
    },
    |r| finish(env, r, |v: Vec<i64>| new_longs(env, &v))
);

entry!(
    Java_com_retroshark_app_NativeLogic_longBitSetAndNot(
        env, a: jlongArray, b: jlongArray
    ) -> jlongArray,
    {
        let mut left = build_bitset(&read_longs_or_null(env, a)?.unwrap_or_default());
        let right = build_bitset(&read_longs_or_null(env, b)?.unwrap_or_default());
        Ok(left.and_not(Some(&right)).map(|()| flatten_bitset(&left)))
    },
    |r| finish(env, r, |v: Vec<i64>| new_longs(env, &v))
);

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_longBitSetCardinality(
    env: *mut JNIEnv, _class: jclass, flat: jlongArray,
) -> jlong {
    unsafe {
        let res = read_longs_or_null(env, flat)
            .map(|o| build_bitset(&o.unwrap_or_default()).cardinality());
        finish_value(env, res, 0)
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_retroshark_app_NativeLogic_longBitSetNextSetBit(
    env: *mut JNIEnv, _class: jclass, flat: jlongArray, from: jlong,
) -> jlong {
    unsafe {
        let res = read_longs_or_null(env, flat)
            .map(|o| Ok(build_bitset(&o.unwrap_or_default()).next_set_bit(from)));
        finish_value(env, res, -1)
    }
}

entry!(
    Java_com_retroshark_app_NativeLogic_elfSymbolLoaderModules(env, maps: jstring) -> jobjectArray,
    {
        let maps = String::from_utf16_lossy(&read_text_required(env, maps)?);
        let rows = elf_symbol_loader::modules(&maps).into_iter()
            .flat_map(|m| [m.path, (m.header as i64).to_string()]).collect::<Vec<_>>();
        Ok(Ok(rows))
    },
    |r| finish(env, r, |rows: Vec<String>| new_texts(env, &rows))
);

entry!(
    Java_com_retroshark_app_NativeLogic_elfSymbolLoaderLoad(
        env, maps: jstring, path: jstring, reader: jni_sys::jobject
    ) -> jobjectArray,
    {
        let maps = String::from_utf16_lossy(&read_text_required(env, maps)?);
        let path = String::from_utf16_lossy(&read_text(env, path)?.unwrap_or_default());
        if reader.is_null() { return Err(throw_null(env)); }
        let class = jni!(env, GetObjectClass)(env, reader);
        if class.is_null() { return Err(Thrown); }
        let method = jni!(env, GetMethodID)(env, class, c"read".as_ptr(), c"(JI)[B".as_ptr());
        if method.is_null() { return Err(Thrown); }
        let call = jni!(env, CallObjectMethodA);
        let release = jni!(env, DeleteLocalRef);
        // The Java reader retains the request's PID and start-token checks for every block.
        let result = elf_symbol_loader::load(&maps, &path, &mut |addr, length| {
            let args = [jvalue { j: addr as i64 }, jvalue { i: length as i32 }];
            let block = call(env, reader, method, args.as_ptr());
            if pending(env) {
                return Err(JavaError::new("IOException", "ELF reader failed."));
            }
            let bytes = read_bytes(env, block);
            if !block.is_null() { release(env, block); }
            bytes.map_err(|_| JavaError::new("IOException", "Cannot copy ELF data."))
        });
        if pending(env) { return Err(Thrown); }
        if let Err(e) = &result && e.class == "IOException" {
            return Err(throw(env, "java/io/IOException", e.message_for_android()));
        }
        Ok(result)
    },
    |r| finish(env, r, |symbols: Vec<elf_symbol_loader::Symbol>| {
        let rows: Vec<_> = symbols.into_iter().map(|s| format!(
            "{}\t{}\t{}\t{}\t{}", s.name, s.address as i64, s.offset as i64,
            s.bias_delta as i64, s.relocatable
        )).collect();
        new_texts(env, &rows)
    })
);

entry!(
    Java_com_retroshark_app_NativeLogic_pointerScannerParse(env, lines: jobjectArray) -> jobjectArray,
    { Ok(Ok(parse_pointer_lines(read_text_array(env, lines)?))) },
    |r| finish(env, r, |chains| new_texts(env, &pointer_rows(chains)))
);

entry!(
    Java_com_retroshark_app_NativeLogic_pointerScannerMap(env, data: jbyteArray) -> jlongArray,
    {
        let bytes = read_bytes_or_null(env, data)?.unwrap_or_default();
        Ok(CePointerMap::parse(&bytes).map(|m| [
            i64::from(m.max_level), i64::from(m.specific), m.start as i64,
            m.stop as i64, m.index.0.len() as i64,
        ]))
    },
    |r| finish(env, r, |info: [i64; 5]| new_longs(env, &info))
);

entry!(
    Java_com_retroshark_app_NativeLogic_pointerScannerImport(
        env, data: jbyteArray, target: jlong, depth: jint, offset: jlong, limit: jint
    ) -> jobjectArray,
    {
        let bytes = read_bytes(env, data)?;
        Ok(CePointerMap::parse(&bytes).map(|m| m.scan(target as u64, depth, offset as u64, limit)))
    },
    |r| finish(env, r, |chains| new_texts(env, &pointer_rows(chains)))
);

entry!(
    Java_com_retroshark_app_NativeLogic_pointerScannerScan(
        env, bases: jobjectArray, chunks: jobjectArray, width: jint, order: jint,
        regions: jobjectArray, target: jlong, depth: jint, offset: jlong, limit: jint,
        saved: jobjectArray
    ) -> jobjectArray,
    {
        let address = |units: &Option<Vec<u16>>| {
            String::from_utf16_lossy(units.as_deref().unwrap_or_default())
                .parse::<i64>().unwrap_or_default() as u64
        };
        let statics: Vec<_> = read_text_array(env, regions)?.as_chunks::<4>().0.iter()
            .map(|row| memory_view::Region {
                start: address(&row[0]), end: address(&row[1]),
                label: row[2].clone().unwrap_or_default(), access: Vec::new(),
                name: row[3].clone().unwrap_or_default(),
            }).collect();
        let bases = read_text_array(env, bases)?;
        if chunks.is_null() { return Err(throw_null(env)); }
        if jni!(env, GetArrayLength)(env, chunks) as usize != bases.len() {
            return Ok(Err(JavaError::new("IllegalArgumentException", "Mismatched snapshot ranges.")));
        }
        let mut samples = Vec::with_capacity(bases.len());
        for (i, base) in bases.iter().enumerate() {
            let chunk = jni!(env, GetObjectArrayElement)(env, chunks, i as jsize);
            if pending(env) { return Err(Thrown); }
            if !chunk.is_null() {
                let bytes = read_bytes(env, chunk);
                jni!(env, DeleteLocalRef)(env, chunk);
                samples.push((address(base), bytes?));
            }
        }
        let index = Index::build(&samples, width, order);
        drop(samples);
        let chains = if saved.is_null() {
            pointer_scanner::scan(&index, Some(&statics), target as u64, depth, offset as u64, limit)
        } else {
            let loaded = parse_pointer_lines(read_text_array(env, saved)?);
            pointer_scanner::rescan(&index, &statics, &loaded, target as u64)
        };
        Ok(Ok(chains))
    },
    |r| finish(env, r, |chains| new_texts(env, &pointer_rows(chains)))
);

entry!(
    Java_com_retroshark_app_NativeLogic_structureDissectorFields(
        env, bytes: jbyteArray, catalog: jstring, order: jint, width: jint,
        compare: jbyteArray, base: jlong, report_only: jboolean
    ) -> jobjectArray,
    {
        let bytes = read_bytes_or_null(env, bytes)?.unwrap_or_default();
        let map = read_text(env, catalog)?.as_deref().map(memory_view::Map::parse);
        let compare = read_bytes_or_null(env, compare)?;
        let fields = structure_dissector::dissect(
            &bytes, map.as_ref(), order, width, compare.as_deref(),
        );
        let rows = if report_only != 0 {
            vec![structure_dissector::format_report(base, &fields, compare.is_some())]
        } else {
            fields.into_iter().flat_map(|f| [
                f.offset.to_string(), f.size.to_string(), f.guessed_type, f.value,
                f.compare_value.unwrap_or_default(), f.changed.to_string(),
            ]).collect()
        };
        Ok(Ok(rows))
    },
    |r| finish(env, r, |rows: Vec<String>| new_texts(env, &rows))
);

entry!(
    Java_com_retroshark_app_NativeLogic_structureDissectorFormat(
        env, base: jlong, rows: jobjectArray, has_compare: jboolean
    ) -> jstring,
    {
        let input = read_text_array(env, rows)?;
        let fields: Vec<_> = input.as_chunks::<6>().0.iter().map(|row| {
            let text = |i: usize| String::from_utf16_lossy(row[i].as_deref().unwrap_or_default());
            Field {
                offset: text(0).parse().unwrap_or_default(),
                size: text(1).parse().unwrap_or_default(),
                guessed_type: text(2),
                value: text(3),
                compare_value: row[4].as_deref().map(String::from_utf16_lossy),
                changed: text(5) == "true",
            }
        }).collect();
        Ok(Ok(structure_dissector::format_report(base, &fields, has_compare != 0)))
    },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_memoryAnalysisSummary(
        env, bytes: jbyteArray, base: jlong
    ) -> jstring,
    { Ok(memory_analysis::summarize(read_bytes_or_null(env, bytes)?.as_deref(), base)) },
    |r| finish(env, r, |s: String| new_text(env, &s))
);

entry!(
    Java_com_retroshark_app_NativeLogic_memoryAnalysisDiff(
        env, before: jbyteArray, after: jbyteArray, maximum: jint
    ) -> jbyteArray,
    {
        let before = read_bytes_or_null(env, before)?;
        let after = read_bytes_or_null(env, after)?;
        Ok(memory_analysis::diff(before.as_deref(), after.as_deref(), maximum.into()))
    },
    |r| finish(env, r, |rows: Vec<memory_analysis::Diff>| {
        // ByteBuffer reads big-endian ints, then one preview length and two equal slices.
        let mut bytes = Vec::new();
        for row in rows {
            bytes.extend_from_slice(&(row.offset as i32).to_be_bytes());
            bytes.extend_from_slice(&(row.length as i32).to_be_bytes());
            bytes.push(row.before.len() as u8);
            bytes.extend_from_slice(&row.before);
            bytes.extend_from_slice(&row.after);
        }
        new_bytes(env, &bytes)
    })
);

entry!(
    Java_com_retroshark_app_NativeLogic_memoryAnalysisScan(
        env, source: jstring, data: jbyteArray, size: jlong, base: jlong
    ) -> jobjectArray,
    {
        let source = String::from_utf16_lossy(&read_text(env, source)?.unwrap_or_default());
        let bytes = read_bytes_or_null(env, data)?;
        let result = memory_analysis::scan_rules(&source, bytes.as_deref().unwrap_or_default(), size, base);
        if result.is_ok() && bytes.is_none() {
            return Err(throw_null(env));
        }
        Ok(result)
    },
    |r| finish(env, r, |rows: Vec<memory_analysis::Match>| {
        let fields: Vec<_> = rows.into_iter()
            .map(|m| format!("{}\t{}\t{}", m.rule, m.string_id, m.offset))
            .collect();
        new_texts(env, &fields)
    })
);

entry!(
    /// `NumericFields.evaluate(text)`.
    Java_com_retroshark_app_NativeLogic_numericEvaluate(env, text: jstring) -> jstring,
    { Ok(numeric_fields::evaluate(&read_text_required(env, text)?)) },
    |r| finish(env, r, |out: String| new_text(env, &out))
);

entry!(
    /// `NumericFields.fittingKind(text)`; `text` may be null.
    Java_com_retroshark_app_NativeLogic_numericFittingKind(env, text: jstring) -> jint,
    { Ok(Ok(numeric_fields::fitting_kind(read_text(env, text)?.as_deref()))) },
    |r| finish_value(env, r, -1)
);

entry!(
    /// `MemoryRegions.index(label)`; null means no matching region.
    Java_com_retroshark_app_NativeLogic_memoryRegionsIndex(env, label: jstring) -> jint,
    { Ok(Ok(memory_regions::index(read_text(env, label)?.as_deref()))) },
    |r| finish_value(env, r, -1)
);

entry!(
    /// All 15 region selections in one call.
    Java_com_retroshark_app_NativeLogic_memoryRegionsSelections(env, mask: jint) -> jbyteArray,
    { Ok(Ok(memory_regions::selections(mask))) },
    |r| finish(env, r, |out: [u8; 15]| new_bytes(env, &out))
);

entry!(
    /// `MemoryRegions.labels(mask)`.
    Java_com_retroshark_app_NativeLogic_memoryRegionsLabels(env, mask: jint) -> jstring,
    { Ok(Ok(memory_regions::labels(mask))) },
    |r| finish(env, r, |out: String| new_text(env, &out))
);

entry!(
    /// `MemoryRegions.sizes(catalog)`, including Android's exception wording.
    Java_com_retroshark_app_NativeLogic_memoryRegionsSizes(env, catalog: jstring) -> jlongArray,
    { Ok(memory_regions::sizes(read_text(env, catalog)?.as_deref())) },
    |r| finish(env, r, |out: [i64; 15]| new_longs(env, &out))
);

entry!(
    /// `NumericFields.typeSuffix(text)`.
    Java_com_retroshark_app_NativeLogic_numericTypeSuffix(env, text: jstring) -> jint,
    { Ok(Ok(numeric_fields::type_suffix(&read_text_required(env, text)?))) },
    |r| finish_value(env, r, -1)
);

entry!(
    /// `NumericFields.editRange(kind)`.
    Java_com_retroshark_app_NativeLogic_numericEditRange(env, kind: jint) -> jstring,
    { Ok(numeric_fields::edit_range(kind)) },
    |r| finish(env, r, |out: &str| new_text(env, out))
);

entry!(
    /// `NumericFields.edited(...)`; `before` and `key` may be null.
    Java_com_retroshark_app_NativeLogic_numericEdited(
        env,
        input: jstring,
        add: jboolean,
        before: jbyteArray,
        kind: jint,
        address: jlong,
        signed: jboolean,
        byte_order: jint,
        key: jstring
    ) -> jbyteArray,
    {
        let input = read_text_required(env, input)?;
        let before = read_bytes_or_null(env, before)?;
        let key = read_text(env, key)?;
        Ok(numeric_fields::edited(
            &input,
            add != 0,
            before.as_deref(),
            kind,
            address as u64,
            signed != 0,
            byte_order,
            key.as_deref(),
        ))
    },
    |r| finish(env, r, |out: Vec<u8>| new_bytes(env, &out))
);

entry!(
    /// `TextQuery.parse(query, replacement)`.
    Java_com_retroshark_app_NativeLogic_textQueryParse(env, query: jstring, replacement: jboolean) -> jbyteArray,
    { Ok(text_query::parse(&read_text_required(env, query)?, replacement != 0)) },
    |r| finish(env, r, |out: Vec<u8>| new_bytes(env, &out))
);

entry!(
    /// `SearchSyntax.text(value)`.
    Java_com_retroshark_app_NativeLogic_searchSyntaxText(env, value: jstring) -> jboolean,
    { Ok(Ok(jboolean::from(search_syntax::text(&read_text_required(env, value)?)))) },
    |r| finish_value(env, r, 0)
);

entry!(
    /// `SearchSyntax.normalize(value, type)`.
    Java_com_retroshark_app_NativeLogic_searchSyntaxNormalize(env, value: jstring, kind: jint) -> jstring,
    { Ok(search_syntax::normalize(&read_text_required(env, value)?, kind)) },
    |r| finish(env, r, |out: Vec<u16>| new_text_units(env, &out))
);

entry!(
    /// `FreezeRules.fill(input, step, index)`; either text may be null.
    Java_com_retroshark_app_NativeLogic_freezeFill(env, input: jstring, step: jstring, index: jint) -> jstring,
    {
        let input = read_text(env, input)?;
        let step = read_text(env, step)?;
        Ok(freeze_rules::fill(input.as_deref(), step.as_deref(), index))
    },
    |r| finish(env, r, |out: Option<Vec<u16>>| match out {
        Some(units) => new_text_units(env, &units),
        None => Ok(std::ptr::null_mut()),
    })
);

entry!(
    /// `FreezeRules.desired(...)` for modes other than 0: which array to return, as
    /// `freeze_rules::Desired` (0 current, 1 held, 2 low, 3 high). Arrays may be null.
    Java_com_retroshark_app_NativeLogic_freezeDesired(
        env,
        mode: jint,
        current: jbyteArray,
        held: jbyteArray,
        low: jbyteArray,
        high: jbyteArray,
        kind: jint,
        address: jlong,
        signed: jboolean,
        byte_order: jint
    ) -> jint,
    {
        let current = read_bytes_or_null(env, current)?;
        let held = read_bytes_or_null(env, held)?;
        let low = read_bytes_or_null(env, low)?;
        let high = read_bytes_or_null(env, high)?;
        Ok(freeze_rules::desired(
            mode,
            current.as_deref(),
            held.as_deref(),
            low.as_deref(),
            high.as_deref(),
            kind,
            address as u64,
            signed != 0,
            byte_order,
        )
        .map(|which| which as jint))
    },
    |r| finish_value(env, r, -1)
);

entry!(
    /// `new AddressFilter(pattern, mask, exclude)` without `exclude`: `{mask, target}`.
    Java_com_retroshark_app_NativeLogic_addressFilter(env, pattern: jstring, mask: jstring) -> jlongArray,
    {
        let pattern = read_text_required(env, pattern)?;
        let mask = read_text(env, mask)?;
        Ok(address_filter::AddressFilter::new(&pattern, mask.as_deref(), false))
    },
    |r| finish(env, r, |f: address_filter::AddressFilter| new_longs(env, &[f.mask as i64, f.target as i64]))
);

entry!(
    /// `new MemorySearchValue(address, preferred, bytes)` without the addresses: the kinds
    /// followed by eight value bytes per kind, so the kind count is `length / 9`.
    Java_com_retroshark_app_NativeLogic_memorySearchValue(env, preferred: jint, bytes: jbyteArray) -> jbyteArray,
    {
        let bytes = read_bytes_or_null(env, bytes)?;
        Ok(memory_search_value::new(preferred, bytes.as_deref()))
    },
    |r| finish(env, r, |v: memory_search_value::MemorySearchValue| {
        let mut out = v.kinds;
        out.extend_from_slice(&v.values);
        new_bytes(env, &out)
    })
);

entry!(
    /// `BitfieldValue.extract(...)`; `bytes` may be null.
    Java_com_retroshark_app_NativeLogic_bitfieldExtract(
        env,
        bytes: jbyteArray,
        offset: jint,
        width: jint,
        bit_start: jint,
        bit_size: jint,
        big_endian: jboolean
    ) -> jlong,
    {
        let bytes = read_bytes_or_null(env, bytes)?;
        Ok(bitfield_value::extract(bytes.as_deref(), offset, width, bit_start, bit_size, big_endian != 0).map(|v| v as jlong))
    },
    |r| finish_value(env, r, 0)
);

entry!(
    /// `BitfieldValue.signed(value, bitSize)`.
    Java_com_retroshark_app_NativeLogic_bitfieldSigned(env, value: jlong, bit_size: jint) -> jlong,
    { Ok(bitfield_value::signed(value, bit_size)) },
    |r| finish_value(env, r, 0)
);

entry!(
    /// `BitfieldValue.display(value, bitSize, method)`; `method` may be null.
    Java_com_retroshark_app_NativeLogic_bitfieldDisplay(env, value: jlong, bit_size: jint, method: jstring) -> jstring,
    {
        let method = read_text(env, method)?;
        Ok(bitfield_value::display(value, bit_size, method.as_deref()))
    },
    |r| finish(env, r, |out: String| new_text(env, &out))
);

entry!(
    /// `StructureTextValue.decodeUtf16(...)`; `order` is 0 little-endian, 1 big-endian, other
    /// values a null order. `bytes` may be null.
    Java_com_retroshark_app_NativeLogic_structureDecodeUtf16(
        env,
        bytes: jbyteArray,
        offset: jint,
        width: jint,
        order: jint
    ) -> jstring,
    {
        let bytes = read_bytes_or_null(env, bytes)?;
        let order = match order {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
        Ok(structure_text_value::decode_utf16(bytes.as_deref(), offset, width, order))
    },
    |r| finish(env, r, |out: String| new_text(env, &out))
);

entry!(
    /// `IntegerLimits.rows()` as one text: rows split by newlines, fields by tabs.
    Java_com_retroshark_app_NativeLogic_integerLimitsRows(env) -> jstring,
    {
        let rows: Vec<String> = integer_limits::rows().iter().map(|row| row.join("\t")).collect();
        Ok(Ok(rows.join("\n")))
    },
    |r| finish(env, r, |out: String| new_text(env, &out))
);

entry!(
    /// `IntegerLimits.memoryBytes(row, signed)`.
    Java_com_retroshark_app_NativeLogic_integerLimitsMemoryBytes(env, row: jobjectArray, signed: jboolean) -> jbyteArray,
    {
        let row = read_text_array(env, row)?;
        Ok(integer_limits::memory_bytes(&row, signed != 0))
    },
    |r| finish(env, r, |out: Vec<u8>| new_bytes(env, &out))
);

entry!(
    /// `MemoryView.pointerClasses` over a catalog: the per-byte pointer classes of one window.
    Java_com_retroshark_app_NativeLogic_memoryViewPointers(
        env,
        catalog: jstring,
        bytes: jbyteArray,
        validity: jbyteArray,
        base: jlong,
        order: jint
    ) -> jbyteArray,
    {
        let catalog = read_text_required(env, catalog)?;
        let map = memory_view::Map::parse(&catalog);
        let bytes = read_bytes(env, bytes)?;
        let validity = read_bytes_or_null(env, validity)?;
        Ok(memory_view::pointers(Some(&map), &bytes, validity.as_deref(), base, order))
    },
    |r| finish(env, r, |out: Vec<u8>| new_bytes(env, &out))
);

entry!(
    /// One region lookup: `which` is 0 `at`, 1 next readable, 2 previous readable. The result is
    /// `label\tSTART\tEND\taccess[\tname]` with hex bounds, or null when no region matches.
    Java_com_retroshark_app_NativeLogic_memoryViewRegion(env, catalog: jstring, address: jlong, which: jint) -> jstring,
    {
        let catalog = read_text_required(env, catalog)?;
        let map = memory_view::Map::parse(&catalog);
        let region = match which {
            0 => map.at(address as u64),
            1 => map.next_readable(address as u64),
            _ => map.previous_readable(address as u64),
        };
        let mut out: Vec<u16> = Vec::new();
        if let Some(region) = region {
            out.extend_from_slice(&region.label);
            out.push(9);
            out.extend(format!("{:X}", region.start).encode_utf16());
            out.push(9);
            out.extend(format!("{:X}", region.end).encode_utf16());
            out.push(9);
            out.extend_from_slice(&region.access);
            if !region.name.is_empty() {
                out.push(9);
                out.extend_from_slice(&region.name);
            }
        }
        Ok(Ok(region.map(|_| out)))
    },
    |r| finish(env, r, |out: Option<Vec<u16>>| match out {
        Some(units) => new_text_units(env, &units),
        None => Ok(std::ptr::null_mut()),
    })
);

entry!(
    /// `MemoryView.Map.readableSpans`: flat `[start, end)` pairs of the readable parts of a window.
    Java_com_retroshark_app_NativeLogic_memoryViewSpans(env, catalog: jstring, base: jlong, length: jint) -> jlongArray,
    {
        let catalog = read_text_required(env, catalog)?;
        Ok(Ok(memory_view::Map::parse(&catalog).readable_spans(base as u64, length)))
    },
    |r| finish(env, r, |out: Vec<i64>| new_longs(env, &out))
);

entry!(
    /// `MemoryView.Map.pointerClass` of one possible pointer value.
    Java_com_retroshark_app_NativeLogic_memoryViewPointerClass(env, catalog: jstring, value: jlong) -> jint,
    {
        let catalog = read_text_required(env, catalog)?;
        Ok(Ok(memory_view::Map::parse(&catalog).pointer_class(value as u64) as jint))
    },
    |r| finish_value(env, r, 0)
);

entry!(
    /// `MemoryView.compact`: the short floating text of one value.
    Java_com_retroshark_app_NativeLogic_memoryViewCompact(env, value: jdouble) -> jstring,
    { Ok(Ok(memory_view::compact(value))) },
    |r| finish(env, r, |out: String| new_text(env, &out))
);

entry!(
    /// `MemoryView.parseLine`: one disassembly row as `address\toffset\tlength\tbytes\ttext`
    /// (address decimal), or null when the row is not an instruction.
    Java_com_retroshark_app_NativeLogic_memoryViewLine(env, text: jstring, base: jlong) -> jstring,
    {
        let text = read_text_required(env, text)?;
        let insn = memory_view::parse_line(&text, base as u64);
        let mut out: Vec<u16> = Vec::new();
        if let Some(insn) = &insn {
            out.extend(insn.address.to_string().encode_utf16());
            out.push(9);
            out.extend(insn.offset.to_string().encode_utf16());
            out.push(9);
            out.extend(insn.length.to_string().encode_utf16());
            out.push(9);
            out.extend_from_slice(&insn.bytes);
            out.push(9);
            out.extend_from_slice(&insn.text);
        }
        Ok(Ok(insn.map(|_| out)))
    },
    |r| finish(env, r, |out: Option<Vec<u16>>| match out {
        Some(units) => new_text_units(env, &units),
        None => Ok(std::ptr::null_mut()),
    })
);

entry!(
    /// `MemoryView.rows`: every 16-byte row text of `[start, end)` in one call, with the
    /// per-row `pattern` matches written into `out_matches` (clamped to its length).
    #[expect(
        clippy::too_many_arguments,
        reason = "Preserve the original operation boundary"
    )]
    Java_com_retroshark_app_NativeLogic_memoryViewBatch(
        env,
        bytes: jbyteArray,
        validity: jbyteArray,
        start: jint,
        end: jint,
        base: jlong,
        format: jint,
        decimal: jboolean,
        ascii: jboolean,
        signed: jboolean,
        order: jint,
        pattern: jstring,
        out_matches: jbooleanArray
    ) -> jobjectArray,
    {
        let bytes = read_bytes(env, bytes)?;
        let validity = read_bytes_or_null(env, validity)?;
        let pattern = read_text(env, pattern)?;
        let last = (end as i64).min(i64::from(bytes.len() as i32)) as i32;
        let mut rows = Vec::new();
        let mut hits = Vec::new();
        let mut failure: Option<JavaError> = None;
        let mut at = start;
        while at < last && failure.is_none() {
            match memory_view::row(
                &bytes,
                validity.as_deref(),
                at,
                base as u64,
                format,
                decimal != 0,
                ascii != 0,
                signed != 0,
                order,
            ) {
                Ok(text) => {
                    let units: Vec<u16> = text.encode_utf16().collect();
                    hits.push(memory_view::matches(pattern.as_deref(), &units));
                    rows.push(text);
                }
                Err(error) => failure = Some(error),
            }
            at = at.wrapping_add(16);
        }
        if !out_matches.is_null() {
            write_bools(env, out_matches, &hits)?;
        }
        match failure {
            Some(error) => Ok(Err(error)),
            None => Ok(Ok(rows)),
        }
    },
    |r| finish(env, r, |out: Vec<String>| new_texts(env, &out))
);
