# Creates the RetroShark release signing key. keytool asks for the password; it is never stored or passed on the
# command line. The key is kept outside the project folder so it can never be copied into a release or source export.
#   powershell -ExecutionPolicy Bypass -File tools\new_release_key.ps1
# Back the key file and its password up somewhere safe: an app update must be signed with the same key.
param(
    [string] $Path = (Join-Path $env:USERPROFILE 'RetroShark-keys\retroshark-release.p12'),
    [string] $Alias = 'retroshark'
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Path) { throw "A key already exists at $Path. Not overwriting it." }
New-Item -ItemType Directory -Force (Split-Path $Path) | Out-Null
# Generic certificate name: no personal details end up in the signed APK.
keytool -genkeypair -storetype PKCS12 -keystore $Path -alias $Alias -dname 'CN=RetroShark' -keyalg RSA -keysize 4096 -validity 10000
if ($LASTEXITCODE -ne 0) { throw "keytool failed (exit $LASTEXITCODE)" }
Write-Output "Created $Path (alias $Alias). Build with: build.ps1 ... -ReleaseKey `"$Path`""
