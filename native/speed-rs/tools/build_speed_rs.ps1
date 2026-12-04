# Builds the Rust speed agent + controller for arm64-v8a and armeabi-v7a.
#   powershell -File native\speed-rs\tools\build_speed_rs.ps1 -AndroidSdk "$env:LOCALAPPDATA\Android\Sdk"
#   add -Install to copy the results over build\speed-arm64 and build\speed-arm (what build.ps1 packages).
param([Parameter(Mandatory)][string]$AndroidSdk,[string]$AndroidNdk,[switch]$Install)
$ErrorActionPreference='Stop'
$crate=Split-Path $PSScriptRoot -Parent
$projectRoot=Split-Path (Split-Path $crate -Parent) -Parent
if(!$AndroidNdk){$AndroidNdk=Join-Path $AndroidSdk 'ndk/27.2.12479018'}
$bin=Join-Path $AndroidNdk 'toolchains/llvm/prebuilt/windows-x86_64/bin'
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=Join-Path $bin 'aarch64-linux-android30-clang.cmd'
$env:CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER=Join-Path $bin 'armv7a-linux-androideabi30-clang.cmd'
# The agent has no imports, so ARM64 atomics must be inline (C build: -mno-outline-atomics).
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS='-C target-feature=-outline-atomics'
rustup target add aarch64-linux-android armv7-linux-androideabi | Out-Null
Push-Location $crate
try{
  foreach($t in 'aarch64-linux-android','armv7-linux-androideabi'){
    cargo build --release --target $t
    if($LASTEXITCODE -ne 0){throw "Rust speed build failed for $t"}
  }
}finally{Pop-Location}
$map=@{'aarch64-linux-android'='speed-arm64';'armv7-linux-androideabi'='speed-arm'}
foreach($t in $map.Keys){
  $src=Join-Path $crate "target/$t/release"
  $dir=Join-Path $projectRoot ("build/"+$(if($Install){$map[$t]}else{$map[$t]+'-rs'}))
  New-Item -ItemType Directory -Force $dir | Out-Null
  Copy-Item (Join-Path $src 'libretroshark_speed.so') (Join-Path $dir 'libretroshark_speed.so') -Force
  Copy-Item (Join-Path $src 'retroshark_speed_control') (Join-Path $dir 'libretroshark_speed_control.so') -Force
  Write-Output "$t -> $dir"
}
