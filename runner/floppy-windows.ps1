# Real Windows integration adapter. Run ONLY in a fresh GitHub-hosted Windows VM.
param([ValidateSet('Prepare','Smoke','Installed','Mount')][string]$Mode)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
  throw 'This automatic installer adapter requires a fresh GitHub-hosted VM. For self-hosted VMs see Windows/BUILD.md.'
}
$project = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$folder = Join-Path $env:LOCALAPPDATA 'Programs\Floppy'
function CheckedDownload($Url, $File, $Expected) {
  Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $File
  $hasher = [Security.Cryptography.SHA256]::Create()
  try {
    $stream = [IO.File]::OpenRead($File)
    try {
      $actual = [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
    } finally { $stream.Dispose() }
  } finally { $hasher.Dispose() }
  if ($actual -ne $Expected) {
    Remove-Item -LiteralPath $File -Force
    throw 'Downloaded artifact SHA-256 does not match the pinned release.'
  }
}
function RunNode([switch]$Mount) {
  if (!(Test-Path (Join-Path $folder 'Floppy.exe'))) {throw 'Floppy installer must complete first.'}
  Push-Location (Join-Path $project 'Windows')
  try {
    if ($Mount) {$env:FLOPPY_MOUNT_TEST='1'} else {$env:FLOPPY_MOUNT_TEST='0'}
    & node tests/installed.js $folder
    if ($LASTEXITCODE -ne 0) {throw "Installed app scenarios returned $LASTEXITCODE"}
  } finally {Pop-Location}
}
switch ($Mode) {
  'Prepare' {
    $setup=Join-Path $env:RUNNER_TEMP 'Floppy-Setup-x64.exe'
    CheckedDownload 'https://github.com/samsaturn007-git/Floppy/releases/download/v1.0.0-windows-preview.1/Floppy-Setup-x64.exe' $setup '17d072fce1147a9a6f32de6ba1d0ab17fbc66348b94e7b03f772fab82d942371'
    Push-Location (Join-Path $project 'Windows')
    try {
      & npm.cmd ci --ignore-scripts
      if ($LASTEXITCODE -ne 0) {throw 'npm ci failed'}
      & powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/installer.ps1 -Setup $setup
      if ($LASTEXITCODE -ne 0) {throw 'Installer did not pass automated verification'}
    } finally {Pop-Location}
  }
  'Smoke' {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $project 'Windows\tests\windows.ps1') -Folder $folder
    if ($LASTEXITCODE -ne 0) {throw 'Installed command line helper checks failed'}
  }
  'Installed' {RunNode}
  'Mount' {
    $msi=Join-Path $env:RUNNER_TEMP 'winfsp-2.2.26323.msi'
    CheckedDownload 'https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi' $msi '36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19'
    $install=Start-Process msiexec.exe -ArgumentList @('/i',"`"$msi`"",'/quiet','/norestart') -Wait -PassThru
    if ($install.ExitCode -ne 0) {throw "WinFsp installation returned $($install.ExitCode); a reboot may be required."}
    RunNode -Mount
  }
}
