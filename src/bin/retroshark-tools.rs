use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

type Result<T> = std::result::Result<T, String>;
const ROOT: &str = env!("CARGO_MANIFEST_DIR");

fn main() {
    if let Err(error) = dispatch() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn dispatch() -> Result<()> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or_else(help)?;
    let args: Vec<String> = args.collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") { println!("{}", help()); return Ok(()); }
    match command.as_str() {
        "build" => build(parse_build_args(&args)?),
        "build-speed" => build_speed(parse_options(&args)?),
        "new-release-key" => new_release_key(parse_options(&args)?),
        "launcher-icon" => {
            if args.len() != 2 { return Err("usage: retroshark-tools launcher-icon <input.svg> <output.xml>".into()); }
            build_launcher_icon(Path::new(&args[0]), Path::new(&args[1]))
        }
        _ => Err(usage()),
    }
}

fn usage() -> String {
    help()
}
fn help() -> String {
    "Usage:\n  retroshark-tools build --android-sdk <path> [--android-ndk <path>] [--package-only] [--signing-key <path> | --release-key <path>] [--key-alias <name>]\n  retroshark-tools build-speed --android-sdk <path> [--android-ndk <path>] [--install]\n  retroshark-tools new-release-key [--path <path>] [--alias <name>]\n  retroshark-tools launcher-icon <input.svg> <output.xml>".into()
}

#[derive(Default)]
struct BuildOptions {
    sdk: Option<PathBuf>, ndk: Option<PathBuf>, package_only: bool,
    signing_key: Option<PathBuf>, release_key: Option<PathBuf>, key_alias: String,
}

fn parse_build_args(args: &[String]) -> Result<BuildOptions> {
    let mut out = BuildOptions { key_alias: "retroshark".into(), ..Default::default() };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--package-only" => out.package_only = true,
            "--android-sdk" => out.sdk = Some(PathBuf::from(value(args, &mut i)?)),
            "--android-ndk" => out.ndk = Some(PathBuf::from(value(args, &mut i)?)),
            "--signing-key" => out.signing_key = Some(PathBuf::from(value(args, &mut i)?)),
            "--release-key" => out.release_key = Some(PathBuf::from(value(args, &mut i)?)),
            "--key-alias" => out.key_alias = value(args, &mut i)?,
            other => return Err(format!("unknown build option: {other}")),
        }
        i += 1;
    }
    if out.sdk.is_none() { out.sdk = env::var_os("ANDROID_SDK_ROOT").or_else(|| env::var_os("ANDROID_HOME")).map(PathBuf::from); }
    if out.sdk.is_none() { return Err("provide --android-sdk or set ANDROID_SDK_ROOT".into()); }
    Ok(out)
}

fn value(args: &[String], i: &mut usize) -> Result<String> {
    *i += 1;
    args.get(*i).cloned().ok_or_else(|| "option requires a value".into())
}

fn parse_options(args: &[String]) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let key = args[i].clone();
        if !key.starts_with("--") { return Err(format!("expected an option, got {key}")); }
        if key == "--install" {
            out.push((key, String::new()));
        } else {
            out.push((key, value(args, &mut i)?));
        }
        i += 1;
    }
    Ok(out)
}

fn option<'a>(options: &'a [(String, String)], name: &str) -> Option<&'a str> {
    options.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
}

fn build(o: BuildOptions) -> Result<()> {
    let sdk = absolute(o.sdk.as_ref().unwrap())?;
    let ndk = match o.ndk {
        Some(path) => absolute(&path)?,
        None => env::var_os("ANDROID_NDK_HOME").map(PathBuf::from).unwrap_or_else(|| sdk.join("ndk/27.2.12479018")),
    };
    let build_tools = sdk.join("build-tools/36.0.0");
    let platform = sdk.join("platforms/android-36/android.jar");
    let build_dir = root().join("build");
    fs::create_dir_all(&build_dir).map_err(err)?;

    if !o.package_only {
        let llvm = ndk.join("toolchains/llvm/prebuilt/windows-x86_64/bin");
        let mut cargo = Command::new("cargo");
        cargo.args(["build", "--locked", "--release", "--target", "aarch64-linux-android", "--lib", "--bin", "retroshark-memory"])
            .current_dir(root())
            .env("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", llvm.join("aarch64-linux-android30-clang.cmd"))
            .env("CC_aarch64_linux_android", llvm.join("clang.exe"))
            .env("CFLAGS_aarch64_linux_android", "--target=aarch64-linux-android30")
            .env("AR_aarch64_linux_android", llvm.join("llvm-ar.exe"));
        let cargo_home = env::var_os("CARGO_HOME").map(PathBuf::from).unwrap_or_else(|| {
            env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or_default().join(".cargo")
        });
        cargo.env("CARGO_ENCODED_RUSTFLAGS", format!("--remap-path-prefix={}=/cargo\x1f--remap-path-prefix={}=/src", cargo_home.display(), root().display()));
        run(&mut cargo, "Rust app build")?;
        build_speed_with(&sdk, &ndk, true)?;
    }

    let speed64 = build_dir.join("speed-arm64");
    let speed32 = build_dir.join("speed-arm");
    for file in ["libretroshark_speed.so", "libretroshark_speed_control.so"] {
        for dir in [&speed64, &speed32] {
            if !dir.join(file).is_file() { return Err(format!("missing {}; build the Rust speed engine before packaging", dir.join(file).display())); }
        }
    }
    let helper = root().join("target/aarch64-linux-android/release/retroshark-memory");
    if !helper.is_file() { return Err(format!("missing {}; complete a full build first", helper.display())); }
    fs::copy(&helper, root().join("assets/retroshark-memory")).map_err(err)?;

    let key = match (&o.signing_key, &o.release_key) {
        (Some(path), None) => Some(absolute(path)?),
        (None, None) => {
            let path = root().join("apk-build/debug.keystore");
            if !path.exists() {
                fs::create_dir_all(path.parent().unwrap()).map_err(err)?;
                let mut cmd = Command::new("keytool");
                cmd.args(["-genkeypair", "-keystore"]).arg(&path).args([
                    "-storepass", "android", "-keypass", "android", "-alias", "debug",
                    "-dname", "CN=RetroShark Debug", "-keyalg", "RSA", "-keysize", "2048", "-validity", "3650",
                ]);
                run(&mut cmd, "debug key generation")?;
            }
            Some(path)
        }
        (_, Some(_)) => None,
    };
    if let Some(path) = &key { if !path.is_file() { return Err(format!("signing key not found: {}", path.display())); } }

    let dex = build_dir.join("dex");
    let classes = build_dir.join(format!("java-classes-{}", unique_suffix()));
    fs::create_dir_all(&classes).map_err(err)?;
    fs::create_dir_all(&dex).map_err(err)?;
    let mut java_sources = Vec::new();
    collect_files(&root().join("android"), &mut java_sources)?;
    java_sources.retain(|p| p.extension().is_some_and(|e| e == "java"));
    let mut javac = Command::new("javac");
    javac.args(["--release", "8", "-classpath"]).arg(&platform).arg("-d").arg(&classes).args(&java_sources).current_dir(root());
    run(&mut javac, "Java compile")?;
    let class_jar = build_dir.join("java-classes.jar");
    let mut make_jar = Command::new("jar");
    make_jar.args(["--create", "--file"]).arg(&class_jar).arg("-C").arg(&classes).arg(".");
    run(&mut make_jar, "Java archive")?;
    let mut d8 = Command::new("cmd.exe");
    d8.arg("/C").arg(build_tools.join("d8.bat"))
        .args(["--min-api", "30", "--lib"]).arg(&platform).arg("--output").arg(&dex).arg(&class_jar);
    run(&mut d8, "DEX compile")?;

    let generated = build_dir.join("icon-res");
    if generated.exists() { fs::remove_dir_all(&generated).map_err(err)?; }
    build_launcher_icon(&root().join("assets/retroshark.svg"), &generated.join("drawable/ic_retroshark_foreground.xml"))?;
    let unsigned = build_dir.join("unsigned.apk");
    let aligned = build_dir.join("aligned.apk");
    let apk = build_dir.join("RetroShark.apk");
    let mut aapt = Command::new(build_tools.join("aapt.exe"));
    aapt.args(["package", "-f", "-M"])
        .arg(root().join("AndroidManifest.xml")).args(["-S"]).arg(root().join("android-res"))
        .args(["-S"]).arg(&generated).args(["-A"]).arg(root().join("assets"))
        .arg("-I").arg(&platform).arg("-F").arg(&unsigned);
    run(&mut aapt, "resource packaging")?;

    let native_stage = build_dir.join("apk-native");
    if native_stage.exists() { fs::remove_dir_all(&native_stage).map_err(err)?; }
    let arm64_stage = native_stage.join("lib/arm64-v8a");
    let arm32_stage = native_stage.join("lib/armeabi-v7a");
    fs::create_dir_all(&arm64_stage).map_err(err)?;
    fs::create_dir_all(&arm32_stage).map_err(err)?;
    fs::copy(root().join("target/aarch64-linux-android/release/libretroshark.so"), arm64_stage.join("libretroshark.so")).map_err(err)?;
    for file in ["libretroshark_speed.so", "libretroshark_speed_control.so"] {
        fs::copy(speed64.join(file), arm64_stage.join(file)).map_err(err)?;
        fs::copy(speed32.join(file), arm32_stage.join(file)).map_err(err)?;
    }
    // jar's no-compress option stores native libraries without compression, as required by zipalign.
    let mut jar = Command::new("jar");
    jar.args(["--update", "--no-compress", "--file"]).arg(&unsigned)
        .arg("-C").arg(&dex).arg("classes.dex")
        .arg("-C").arg(&native_stage).arg("lib/arm64-v8a/libretroshark.so")
        .arg("-C").arg(&native_stage).arg("lib/arm64-v8a/libretroshark_speed.so")
        .arg("-C").arg(&native_stage).arg("lib/arm64-v8a/libretroshark_speed_control.so")
        .arg("-C").arg(&native_stage).arg("lib/armeabi-v7a/libretroshark_speed.so")
        .arg("-C").arg(&native_stage).arg("lib/armeabi-v7a/libretroshark_speed_control.so");
    run(&mut jar, "native and DEX packaging")?;
    let mut zipalign = Command::new(build_tools.join("zipalign.exe"));
    zipalign.args(["-f", "-p", "4"]).arg(&unsigned).arg(&aligned);
    run(&mut zipalign, "ZIP alignment")?;
    let mut signer = Command::new("cmd.exe");
    signer.arg("/C").arg(build_tools.join("apksigner.bat")).args(["sign", "--ks"]);
    if let Some(path) = key { signer.arg(path).args(["--ks-pass", "pass:android", "--key-pass", "pass:android"]); }
    else {
        let path = absolute(o.release_key.as_ref().unwrap())?;
        if !path.is_file() { return Err(format!("release key not found: {}", path.display())); }
        signer.arg(path).args(["--ks-key-alias", &o.key_alias]);
        if env::var_os("RETROSHARK_KEY_PASS").is_some() { signer.args(["--ks-pass", "env:RETROSHARK_KEY_PASS"]); }
    }
    signer.args(["--out"]).arg(&apk).arg(&aligned);
    run(&mut signer, "APK signing")?;
    let mut verify = Command::new("cmd.exe");
    verify.arg("/C").arg(build_tools.join("apksigner.bat")).args(["verify", "--verbose"]).arg(&apk);
    run(&mut verify, "APK verification")?;
    fs::remove_dir_all(&classes).map_err(err)?;
    println!("{}", apk.display());
    Ok(())
}

fn build_speed(options: Vec<(String, String)>) -> Result<()> {
    let sdk = option(&options, "--android-sdk").map(PathBuf::from)
        .or_else(|| env::var_os("ANDROID_SDK_ROOT").or_else(|| env::var_os("ANDROID_HOME")).map(PathBuf::from))
        .ok_or("provide --android-sdk or set ANDROID_SDK_ROOT")?;
    let ndk = option(&options, "--android-ndk").map(PathBuf::from)
        .or_else(|| env::var_os("ANDROID_NDK_HOME").map(PathBuf::from))
        .unwrap_or_else(|| sdk.join("ndk/27.2.12479018"));
    let install = options.iter().any(|(k, _)| k == "--install");
    if options.iter().any(|(k, _)| k != "--android-sdk" && k != "--android-ndk" && k != "--install") { return Err("unknown build-speed option".into()); }
    build_speed_with(&absolute(&sdk)?, &absolute(&ndk)?, install)
}

fn build_speed_with(sdk: &Path, ndk: &Path, install: bool) -> Result<()> {
    let bin = ndk.join("toolchains/llvm/prebuilt/windows-x86_64/bin");
    let crate_dir = root().join("native/speed-rs");
    let mut rustup = Command::new("rustup");
    rustup.args(["target", "add", "aarch64-linux-android", "armv7-linux-androideabi"])
        .stdout(Stdio::null()).stderr(Stdio::inherit());
    run(&mut rustup, "Android Rust target setup")?;
    for target in ["aarch64-linux-android", "armv7-linux-androideabi"] {
        let mut cargo = Command::new("cargo");
        cargo.args(["build", "--locked", "--release", "--target", target]).current_dir(&crate_dir)
            .env("ANDROID_SDK_ROOT", sdk)
            .env("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", bin.join("aarch64-linux-android30-clang.cmd"))
            .env("CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER", bin.join("armv7a-linux-androideabi30-clang.cmd"));
        if target == "aarch64-linux-android" { cargo.env("CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS", "-C target-feature=-outline-atomics"); }
        run(&mut cargo, &format!("speed engine build for {target}"))?;
    }
    for (target, suffix) in [("aarch64-linux-android", "speed-arm64"), ("armv7-linux-androideabi", "speed-arm")] {
        let src = crate_dir.join(format!("target/{target}/release"));
        let dir = root().join("build").join(if install { suffix.to_string() } else { format!("{suffix}-rs") });
        fs::create_dir_all(&dir).map_err(err)?;
        fs::copy(src.join("libretroshark_speed.so"), dir.join("libretroshark_speed.so")).map_err(err)?;
        fs::copy(src.join("retroshark_speed_control"), dir.join("libretroshark_speed_control.so")).map_err(err)?;
        println!("{target} -> {}", dir.display());
    }
    Ok(())
}

fn new_release_key(options: Vec<(String, String)>) -> Result<()> {
    let default = env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
        .join("RetroShark-keys/retroshark-release.p12");
    let path = option(&options, "--path").map(PathBuf::from).unwrap_or(default);
    let alias = option(&options, "--alias").unwrap_or("retroshark");
    if options.iter().any(|(k, _)| k != "--path" && k != "--alias") { return Err("unknown new-release-key option".into()); }
    if path.exists() { return Err(format!("a key already exists at {}; refusing to overwrite it", path.display())); }
    fs::create_dir_all(path.parent().unwrap_or(Path::new("."))).map_err(err)?;
    let mut keytool = Command::new("keytool");
    keytool.args(["-genkeypair", "-storetype", "PKCS12", "-keystore"])
        .arg(&path).arg("-alias").arg(alias).args(["-dname", "CN=RetroShark", "-keyalg", "RSA", "-keysize", "4096", "-validity", "10000"]);
    run(&mut keytool, "release key generation")?;
    println!("Created {} (alias {}). Back up the key and password.", path.display(), alias);
    Ok(())
}

fn build_launcher_icon(svg_path: &Path, output_path: &Path) -> Result<()> {
    let svg = fs::read_to_string(svg_path).map_err(err)?;
    let root_tag = svg.split_once('>').ok_or("invalid SVG: missing root element")?.0;
    let view_box = attribute(root_tag, "viewBox").ok_or("SVG root must have a viewBox")?;
    let nums: Vec<f64> = view_box.split_whitespace().map(|n| n.parse::<f64>().map_err(err)).collect::<Result<_>>()?;
    if nums.len() != 4 || nums[2] <= 0.0 || nums[3] <= 0.0 { return Err("SVG viewBox must contain four numbers and positive dimensions".into()); }
    let (left, top, width, height) = (nums[0], nums[1], nums[2], nums[3]);
    let scale = 64.0 / width.max(height);
    let tx = 54.0 - (left + width / 2.0) * scale;
    let ty = 54.0 - (top + height / 2.0) * scale;
    let mut xml = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<vector xmlns:android=\"http://schemas.android.com/apk/res/android\" android:width=\"108dp\" android:height=\"108dp\" android:viewportWidth=\"108\" android:viewportHeight=\"108\">\n  <group android:scaleX=\"{}\" android:scaleY=\"{}\" android:translateX=\"{}\" android:translateY=\"{}\">\n", number(scale), number(scale), number(tx), number(ty));
    let mut count = 0;
    for part in svg.split('<').skip(1) {
        if !part.starts_with("path ") && !part.starts_with("path/") { continue; }
        let tag = part.split('>').next().unwrap_or(part);
        let fill = attribute(tag, "fill").ok_or("each SVG path must have a fill")?;
        let data = attribute(tag, "d").ok_or("each SVG path must have path data")?;
        xml.push_str(&format!("    <path android:fillColor=\"{}\" android:pathData=\"{}\" />\n", xml_escape(&fill), xml_escape(&data)));
        count += 1;
    }
    if count == 0 { return Err("the launcher SVG must contain filled paths".into()); }
    xml.push_str("  </group>\n</vector>\n");
    if let Some(parent) = output_path.parent() { fs::create_dir_all(parent).map_err(err)?; }
    fs::write(output_path, xml).map_err(err)
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-') { i += 1; }
        if start == i { break; }
        let key = &tag[start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
        if i >= bytes.len() || bytes[i] != b'=' { continue; }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
        if i >= bytes.len() || (bytes[i] != b'\'' && bytes[i] != b'"') { continue; }
        let quote = bytes[i]; i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote { i += 1; }
        if key == name { return Some(tag[val_start..i].to_string()); }
        i += usize::from(i < bytes.len());
    }
    None
}

fn xml_escape(s: &str) -> String { s.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;") }
fn number(n: f64) -> String { format!("{n:.6}").trim_end_matches('0').trim_end_matches('.').to_string() }

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).map_err(err)? {
        let path = entry.map_err(err)?.path();
        if path.is_dir() { collect_files(&path, out)?; } else { out.push(path); }
    }
    Ok(())
}
fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() { Ok(path.to_path_buf()) } else { Ok(root().join(path)) }
}
fn root() -> PathBuf { PathBuf::from(ROOT) }
fn run(command: &mut Command, step: &str) -> Result<()> {
    let status = command.status().map_err(|e| format!("{step}: {e}"))?;
    if !status.success() { return Err(format!("{step} failed ({status})")); }
    Ok(())
}
fn unique_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos().to_string()
}
fn err(e: impl std::fmt::Display) -> String { e.to_string() }

