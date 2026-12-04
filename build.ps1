param(
    [Parameter(Mandatory)] [string] $AndroidSdk,
    [string] $AndroidNdk = $env:ANDROID_NDK_HOME,
    [switch] $PackageOnly,
    [string] $SigningKey,
    # Release signing: a password-protected keystore (see tools/new_release_key.ps1). apksigner asks for the
    # password, or reads it from the RETROSHARK_KEY_PASS environment variable when that is set.
    [string] $ReleaseKey,
    [string] $KeyAlias = 'retroshark'
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
function Assert-NativeSuccess([string]$step) {
    if($LASTEXITCODE -ne 0){throw "$step failed (exit $LASTEXITCODE)"}
}
Push-Location $PSScriptRoot
try {
    $sdk = (Resolve-Path $AndroidSdk).Path
    $buildTools = Join-Path $sdk 'build-tools/36.0.0'
    $platform = Join-Path $sdk 'platforms/android-36/android.jar'
    $buildDir = Join-Path $PSScriptRoot 'build'
    New-Item -ItemType Directory -Force $buildDir | Out-Null

    if (!$PackageOnly) {
        if (!$AndroidNdk) { throw 'Pass -AndroidNdk or set ANDROID_NDK_HOME.' }
        $ndk = (Resolve-Path $AndroidNdk).Path
        $llvm = Join-Path $ndk 'toolchains/llvm/prebuilt/windows-x86_64/bin'
        $env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = Join-Path $llvm 'aarch64-linux-android30-clang.cmd'
        $env:CC_aarch64_linux_android = Join-Path $llvm 'clang.exe'
        $env:CFLAGS_aarch64_linux_android = '--target=aarch64-linux-android30'
        $env:AR_aarch64_linux_android = Join-Path $llvm 'llvm-ar.exe'
        # Keep the builder's user name and folders out of the shipped binaries: panic/location strings would
        # otherwise embed absolute dependency paths such as <home>\.cargo\registry\src\... .
        $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
            $env:CARGO_ENCODED_RUSTFLAGS = @("--remap-path-prefix=$cargoHome=/cargo", "--remap-path-prefix=$PSScriptRoot=/src") -join [char]0x1f
        try {
            cargo build --locked --release --target aarch64-linux-android
            Assert-NativeSuccess 'Rust build'
        } finally { Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue }
    }

    if (!$PackageOnly) {
        & "$PSScriptRoot/native/speed-rs/tools/build_speed_rs.ps1" -AndroidSdk $sdk -AndroidNdk $AndroidNdk -Install
        if($LASTEXITCODE -ne 0){throw 'Rust speed engine build failed'}
    }
    $speedAgentArm64 = Join-Path $PSScriptRoot 'build/speed-arm64/libretroshark_speed.so'
    $speedControllerArm64 = Join-Path $PSScriptRoot 'build/speed-arm64/libretroshark_speed_control.so'
    $speedAgentArm32 = Join-Path $PSScriptRoot 'build/speed-arm/libretroshark_speed.so'
    $speedControllerArm32 = Join-Path $PSScriptRoot 'build/speed-arm/libretroshark_speed_control.so'
    if (!(Test-Path $speedAgentArm64) -or !(Test-Path $speedControllerArm64)) { throw 'Build the Rust speed engine with native/speed-rs/tools/build_speed_rs.ps1 -Install before -PackageOnly.' }
    if (!(Test-Path $speedAgentArm32) -or !(Test-Path $speedControllerArm32)) { throw 'Build the Rust ARM32 speed engine with native/speed-rs/tools/build_speed_rs.ps1 -Install before -PackageOnly.' }
    Copy-Item -LiteralPath 'target/aarch64-linux-android/release/retroshark-memory' -Destination 'assets/retroshark-memory' -Force
    $nativeLibrary = Join-Path $PSScriptRoot 'target/aarch64-linux-android/release/libretroshark.so'
    $unsigned = Join-Path $buildDir 'unsigned.apk'
    $aligned = Join-Path $buildDir 'aligned.apk'
    $apk = Join-Path $buildDir 'RetroShark.apk'
    $keyPath = if ($SigningKey) { $SigningKey } else { Join-Path $PSScriptRoot 'apk-build/debug.keystore' }
    if (!$ReleaseKey -and !(Test-Path -LiteralPath $keyPath)) {
        if ($SigningKey) { throw "Signing key not found: $keyPath" }
        # No key passed: create a local debug key (never commit or publish it).
        New-Item -ItemType Directory -Force (Split-Path $keyPath) | Out-Null
        keytool -genkeypair -keystore $keyPath -storepass android -keypass android -alias debug -dname 'CN=RetroShark Debug' -keyalg RSA -keysize 2048 -validity 3650
        Assert-NativeSuccess 'Key generation'
    }
    $key = if ($ReleaseKey) { $null } else { (Resolve-Path -LiteralPath $keyPath).Path }
    $classes = Join-Path $buildDir 'java-classes'
    $dex = Join-Path $buildDir 'dex'
    # Compile into a new staging directory so renamed controllers do not leave stale DEX classes.
    $classes = Join-Path $buildDir ('java-classes-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force $classes,$dex | Out-Null
    $sources = @(Get-ChildItem 'android' -Recurse -File -Filter '*.java' | ForEach-Object FullName)
    javac --release 8 -classpath $platform -d $classes @sources
    Assert-NativeSuccess 'Java compile'
    $classJar = Join-Path $buildDir 'java-classes.jar'
    jar --create --file $classJar -C $classes .
    Assert-NativeSuccess 'Java archive'
    & "$buildTools/d8.bat" --min-api 30 --lib $platform --output $dex $classJar
    Assert-NativeSuccess 'DEX compile'

    $generatedRes = Join-Path $buildDir 'icon-res'
    # Start empty so a renamed or removed generated resource never ends up in the APK.
    Remove-Item -LiteralPath $generatedRes -Recurse -Force -ErrorAction SilentlyContinue
    python tools/build_launcher_icon.py assets/retroshark.svg (Join-Path $generatedRes 'drawable/ic_retroshark_foreground.xml')
    Assert-NativeSuccess 'Icon generation'
    & "$buildTools/aapt.exe" package -f -M AndroidManifest.xml -S android-res -S $generatedRes -A assets -I $platform -F $unsigned
    Assert-NativeSuccess 'Resource packaging'
    @'
import sys
from zipfile import ZIP_STORED, ZipFile
with ZipFile(sys.argv[1], "a", compression=ZIP_STORED) as package:
    package.write(sys.argv[2], "lib/arm64-v8a/libretroshark.so")
    package.write(sys.argv[3], "classes.dex")
    package.write(sys.argv[4], "lib/arm64-v8a/libretroshark_speed.so")
    package.write(sys.argv[5], "lib/arm64-v8a/libretroshark_speed_control.so")
    package.write(sys.argv[6], "lib/armeabi-v7a/libretroshark_speed.so")
    package.write(sys.argv[7], "lib/armeabi-v7a/libretroshark_speed_control.so")
'@ | python - $unsigned $nativeLibrary (Join-Path $dex 'classes.dex') $speedAgentArm64 $speedControllerArm64 $speedAgentArm32 $speedControllerArm32
    Assert-NativeSuccess 'Native packaging'
    & "$buildTools/zipalign.exe" -f -p 4 $unsigned $aligned
    Assert-NativeSuccess 'ZIP alignment'
    if ($ReleaseKey) {
        if (!(Test-Path -LiteralPath $ReleaseKey)) { throw "Release key not found: $ReleaseKey" }
        $pass = if ($env:RETROSHARK_KEY_PASS) { @('--ks-pass','env:RETROSHARK_KEY_PASS') } else { @() }
        & "$buildTools/apksigner.bat" sign --ks (Resolve-Path -LiteralPath $ReleaseKey).Path --ks-key-alias $KeyAlias @pass --out $apk $aligned
    } else {
        & "$buildTools/apksigner.bat" sign --ks $key --ks-pass pass:android --key-pass pass:android --out $apk $aligned
    }
    Assert-NativeSuccess 'APK signing'
    & "$buildTools/apksigner.bat" verify --verbose $apk
    Assert-NativeSuccess 'APK verification'
    # Java class staging is only needed through jar/d8. Remove accumulated output
    # from prior builds after the new package has been verified successfully.
    Get-ChildItem -LiteralPath $buildDir -Directory -Filter 'java-classes-*' |
        Remove-Item -Recurse -Force
    Write-Output $apk
} finally {
    Pop-Location
}

