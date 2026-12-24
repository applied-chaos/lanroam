# Installs, upgrades and uninstalls the built Windows installer silently, checking each step. Needs elevation and a machine
# without LANRoam. It never signs in, so nothing connects. Usage: windows-installer-check.ps1 -Installer FILE [-User NAME]
param([Parameter(Mandatory)][string]$Installer, [string]$User = $env:USERNAME)
$ErrorActionPreference = 'Stop'
$Installer = (Resolve-Path $Installer).Path
$dir = "$env:ProgramFiles\LANRoam"; $data = "$env:ProgramData\LANRoam"; $daemon = "$dir\install\lanroamd.exe"; $cli = "$dir\cli\lanroam.exe"
$link = 'HKLM:\SOFTWARE\Classes\lanroam\shell\open\command'
$script:failed = 0

function Test-That([string]$what, [bool]$ok, $detail = '') {
  if ($ok) { "PASS  $what" } else { $script:failed++; "FAIL  $what  $detail" }
}
function Invoke-Setup([string]$exe, [string[]]$arguments) {
  $p = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru
  if (-not $p.WaitForExit(300000)) { $p.Kill(); return 'timeout' }
  $p.ExitCode
}
# The uninstaller copies itself elsewhere and returns at once.
function Invoke-Uninstall([string[]]$arguments) {
  Start-Process -FilePath "$dir\uninstall.exe" -ArgumentList $arguments -Wait
  for ($i = 0; $i -lt 120 -and (Test-Path "$dir\uninstall.exe"); $i++) { Start-Sleep 1 }
}
function Get-DaemonState { "$((Get-Service lanroamd -ErrorAction SilentlyContinue).Status)" }
function Get-DaemonId { (Get-CimInstance Win32_Service -Filter "Name='lanroamd'").ProcessId }
function Get-Adapter { @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object InstanceId -like 'ROOT\LANROAM\*') }
# What Windows knows the network by: a new ID would turn a private home network into a new public one.
function Get-AdapterId { "$((Get-NetAdapter -IncludeHidden | Where-Object PnPDeviceID -like 'ROOT\LANROAM\*').InterfaceGuid)" }
function Test-OnPath { ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';') -contains "$dir\cli" }
function Test-Installed([string]$when) {
  Test-That "$when, the service runs" ((Get-DaemonState) -eq 'Running') (Get-DaemonState)
  $a = Get-Adapter; Test-That "$when, there is one working adapter" ($a.Count -eq 1 -and $a[0].Status -eq 'OK') "$($a.Count) $($a.Status)"
  Test-That "$when, lanroam is on PATH once" (@(([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';') -eq "$dir\cli").Count -eq 1)
  $o = & $cli status 2>&1 | ForEach-Object { "$_" }; Test-That "$when, the service answers lanroam" ($LASTEXITCODE -eq 0) "$o"
}
function Test-Removed([string]$when) {
  Test-That "$when, the service, adapter, files and PATH entry are gone" (-not (Get-DaemonState) -and (Get-Adapter).Count -eq 0 -and -not (Test-Path $dir) -and -not (Test-OnPath)) `
    "service=$(Get-DaemonState) adapters=$((Get-Adapter).Count) files=$(Test-Path $dir) path=$(Test-OnPath)"
  Test-That "$when, lanroam: links are unregistered" (-not (Test-Path $link))
}

if (Get-DaemonState) { throw 'LANRoam is already installed here.' }
foreach ($p in $dir, $data) { if (Test-Path $p) { throw "$p already exists." } }
if ((Get-Adapter).Count) { throw 'A LANRoam network adapter already exists.' }

$code = Invoke-Setup $Installer '/S', "/LANROAMUSER=$User"
Test-That 'silent install succeeds' ($code -in 0, 3010) "exit code $code"
Test-Installed 'after installing'
Test-That 'the app, driver and licences are there' (@("$dir\lanroam-desktop.exe", "$dir\install\driver\tap0901.sys", "$dir\licences\LANRoam.txt", "$dir\licences\tap-windows6\COPYRIGHT.GPL", "$dir\licences\tap-windows6\SOURCE.txt" | Where-Object { -not (Test-Path $_) }).Count -eq 0)
Test-That "$User is in the lanroam group" (@(Get-LocalGroupMember lanroam | Where-Object { ($_.Name -split '\\')[-1] -eq ($User -split '\\')[-1] }).Count -eq 1)
Test-That 'lanroam: links open the app' ((Get-Item $link -ErrorAction SilentlyContinue).GetValue('') -eq "`"$dir\lanroam-desktop.exe`" `"%1`"")

Set-Content "$data\state\kept" 'x'; $before = Get-DaemonId; $adapter = Get-AdapterId
$code = Invoke-Setup $Installer '/S', "/LANROAMUSER=$User"
Test-That 'silent install over a running service succeeds' ($code -in 0, 3010) "exit code $code"
Test-Installed 'after upgrading'
Test-That 'the service was replaced and its state kept' ((Get-DaemonId) -ne $before -and (Test-Path "$data\state\kept"))
Test-That 'the upgrade kept the same adapter' ($adapter -and (Get-AdapterId) -eq $adapter) "$adapter, now $(Get-AdapterId)"

$held = [IO.File]::Open($cli, 'Open', 'Read', 'None')
try { $code = Invoke-Setup $Installer '/S', "/LANROAMUSER=$User" } finally { $held.Close() }
Start-Sleep 3
Test-That 'an upgrade that cannot replace a file fails' ($code -notin 0, 3010) "exit code $code"
Test-Installed 'after the failed upgrade'
Test-That 'the failed upgrade kept the same adapter' ((Get-AdapterId) -eq $adapter) (Get-AdapterId)

Invoke-Uninstall '/S'
Test-Removed 'after uninstalling'
Test-That 'state is kept by default' (Test-Path "$data\state\kept")

$code = Invoke-Setup $Installer '/S', "/LANROAMUSER=$User"
Test-That 'installing again succeeds' ($code -in 0, 3010) "exit code $code"
Test-That 'the kept state is still used' (Test-Path "$data\state\kept")
Invoke-Uninstall '/S', '/DELETEAPPDATA'
Test-Removed 'after uninstalling with /DELETEAPPDATA'
Test-That 'state and group are gone' (-not (Test-Path $data) -and -not (Get-LocalGroup lanroam -ErrorAction SilentlyContinue))

if ($script:failed) { "$($script:failed) checks failed"; if (Test-Path "$data\logs") { Get-Content "$data\logs\lanroamd.log" -Tail 30 }; exit 1 }
'All checks passed.'
