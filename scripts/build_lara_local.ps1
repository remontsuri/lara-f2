param(
  [string]$RepoRoot = (Split-Path -Parent $PSScriptRoot),
  [string]$XcrossSrc = "D:/temp/opencode/xcross-src",
  [string]$Dart = "D:/temp/opencode/dart-sdk/bin/dart.exe",
  [string]$LldDir = "D:/temp/opencode/lld-check-1227/build/bin",
  [string]$LlvmDir = "D:/.tools/llvm19/bin",
  [string]$OutDir = "D:/kc27/out/lara_autoloop",
  [string]$OutName = "lara-build/lara-arm64.ipa",
  [string]$FeatureMarker = "Profile Diagnostics",
  [string]$DeviceLog = "",
  [switch]$Incremental,
  [switch]$SkipGate
)

# Local xcross build + gate for our lara-f2 fork (Windows, no Xcode).
# 1. copies the Dart xcross source into build/xcross-src-arm64 and patches arm64e -> arm64
#    (the Windows Swift 6.4.1 arm64e output crashes in dyld with EXC_ARM_PAC_FAIL);
# 2. builds the IPA with xcross;
# 3. injects TweakLoader/license resources missing from xcross's resource copy;
# 4. runs tools/lara_autoloop.py gate (signed profile + templates + feature marker).

$ErrorActionPreference = 'Stop'
function Require-Path($p, $what) {
  if (-not (Test-Path $p)) { throw "$what not found: $p" }
}
Require-Path $RepoRoot 'RepoRoot'
Require-Path $XcrossSrc 'XcrossSrc'
Require-Path $Dart 'Dart'

$env:PATH = "$LldDir;$LlvmDir;$env:PATH"
$env:PYTHONPATH = ''
$env:PYTHONUTF8 = '1'
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = '1'

$patched = Join-Path $RepoRoot 'build/xcross-src-arm64'
if (-not (Test-Path $patched)) {
  Write-Output "[build] copying xcross source -> $patched"
  New-Item -ItemType Directory -Force -Path (Split-Path $patched) | Out-Null
  Copy-Item -Recurse -Force $XcrossSrc $patched
}
$patchFiles = @(
  'packages/darwin_sdk_kit/lib/target/iphone/iphone_build_platform.dart',
  'packages/xcross/lib/src/target/iphone/swift_app/iphone_swift_app_target.dart',
  'packages/xcross/lib/src/shared/swift_app/project/swift_project_discovery.dart',
  'packages/xcross/lib/src/shared/swift_app/builder/xcode_build_settings.dart',
  'packages/xcross/lib/src/shared/swiftpm/swift_build_linker.dart',
  'packages/xcross/lib/src/shared/apple/build/native_target_compiler.dart'
)
foreach ($f in $patchFiles) {
  $p = Join-Path $patched $f
  Require-Path $p "xcross patch file"
  $t = [IO.File]::ReadAllText($p)
  if ($t.Contains('arm64e')) {
    [IO.File]::WriteAllText($p, $t.Replace('arm64e', 'arm64'))
    Write-Output "[build] patched arch arm64e -> arm64: $f"
  }
}

if (-not $Incremental) {
  $oldBuild = Join-Path $RepoRoot 'build/xcross-ios'
  if (Test-Path $oldBuild) { Remove-Item -Recurse -Force $oldBuild }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$buildLog = Join-Path $OutDir 'build.log'
$xcrossDart = Join-Path $patched 'packages/xcross/bin/xcross.dart'
Write-Output "[build] xcross: $xcrossDart"
& $Dart $xcrossDart swift build --configuration release --ipa --project "$RepoRoot/lara.xcodeproj" --product lara 2>&1 | Tee-Object -FilePath $buildLog
$xrc = $LASTEXITCODE
Write-Output "XBUILD_EXIT=$xrc"
if ($xrc -ne 0) { throw "xcross build failed: $xrc" }

$ipa = Get-ChildItem -Path (Join-Path $RepoRoot 'build') -Recurse -Filter *.ipa -ErrorAction SilentlyContinue |
  Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $ipa) { throw 'no .ipa produced under build/' }
$dst = Join-Path $OutDir $OutName
New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
Copy-Item -Force $ipa.FullName $dst

$inject = Join-Path $RepoRoot 'scripts/inject_lara_resources.py'
& python $inject $dst --repo-root $RepoRoot
if ($LASTEXITCODE -ne 0) { throw "resource injection failed: $LASTEXITCODE" }

$hash = (Get-FileHash -Algorithm SHA256 $dst).Hash.ToLower()
Write-Output "IPA_DST=$dst"
Write-Output "SHA256=$hash"

if (-not $SkipGate) {
  $gateArgs = @("$RepoRoot/tools/lara_autoloop.py", 'gate', '--out-dir', $OutDir, '--app-ipa', $dst, '--feature-marker', $FeatureMarker)
  if ($DeviceLog) { $gateArgs += @('--device-log', $DeviceLog) }
  & python @gateArgs
  $grc = $LASTEXITCODE
  Write-Output "GATE_EXIT=$grc"
  if ($grc -ne 0) { throw "lara-autoloop gate failed: $grc" }
}
Write-Output 'LOCAL_BUILD_OK'
