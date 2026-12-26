# Installs, upgrades and uninstalls the built Windows installer silently, checking each step. Needs elevation and a machine
# without LANRoam. It never signs in, so nothing connects. Usage: windows-installer-check.ps1 -Installer FILE [-From OLDER_INSTALLER] [-User NAME]
# Without -From, the upgrade is from the same version.
param([Parameter(Mandatory)][string]$Installer, [string]$From, [string]$User = $env:USERNAME)
$ErrorActionPreference = 'Stop'
$Installer = (Resolve-Path $Installer).Path
$first = if ($From) { (Resolve-Path $From).Path } else { $Installer }
$dir = "$env:ProgramFiles\LANRoam"; $data = "$env:ProgramData\LANRoam"; $daemon = "$dir\install\lanroamd.exe"; $cli = "$dir\cli\lanroam.exe"
$link = 'HKLM:\SOFTWARE\Classes\lanroam\shell\open\command'
$script:failed = 0

function Test-That([string]$what, [bool]$ok, $detail = '') {
  if ($ok) { "PASS  $what" } else { $script:failed++; "FAIL  $what  $detail" }
}
function Invoke-Setup([string]$exe, [string[]]$arguments) {
  $p = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru
  $null = $p.Handle # or ExitCode is empty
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
# Callers need @(): a function's single result does not stay an array.
function Get-Adapter { @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object InstanceId -like 'ROOT\LANROAM\*') }
# What Windows knows the network by: a new ID would turn a private home network into a new public one.
function Get-AdapterId { "$((Get-NetAdapter -IncludeHidden | Where-Object PnPDeviceID -like 'ROOT\LANROAM\*').InterfaceGuid)" }
function Test-OnPath { ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';') -contains "$dir\cli" }
$places = @([Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('CommonPrograms'), [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs'))
function Get-Target([string]$file) { (New-Object -ComObject WScript.Shell).CreateShortcut($file).TargetPath }
function New-Link([string]$file, [string]$target) { $l = (New-Object -ComObject WScript.Shell).CreateShortcut($file); $l.TargetPath = $target; $l.Save() }
# Shortcuts to our app, wherever they are and whatever they are called.
function Get-OurLinks { @($places | ForEach-Object { Get-ChildItem $_ -Filter *.lnk -ErrorAction SilentlyContinue } | Where-Object { (Get-Target $_.FullName) -like '*\lanroam-desktop.exe' } | ForEach-Object FullName) }
function Get-Uninstall { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LANRoam' -ErrorAction SilentlyContinue }
# The name says which version it is: lanroam-desktop_VERSION_windows_amd64.exe.
function Test-Version([string]$when, [string]$file) {
  $want = ([IO.Path]::GetFileName($file) -split '_')[1]
  $got = [ordered]@{ lanroam = (& $cli version | Out-String).Trim(); lanroamd = ((& $cli status | Select-Object -First 1) -replace '^lanroamd ', ''); app = (Get-Item "$dir\lanroam-desktop.exe").VersionInfo.ProductVersion; Windows = (Get-Uninstall).DisplayVersion }
  $wrong = @($got.Keys | Where-Object { ($got[$_] -split ' ')[-1] -ne $want })
  Test-That "$when, everything is version $want" ($wrong.Count -eq 0) (($got.Keys | ForEach-Object { "$_=$($got[$_])" }) -join ', ')
}
function Test-Code([string]$what, $code) {
  Test-That $what ($code -in 0, 3010) "exit code $code"
  if ($code -eq 3010) { 'NOTE  exit code 3010: Windows must restart to finish installing the network adapter' }
}
function Test-Installed([string]$when) {
  Test-That "$when, the service runs" ((Get-DaemonState) -eq 'Running') (Get-DaemonState)
  $a = @(Get-Adapter); Test-That "$when, there is one working adapter" ($a.Count -eq 1 -and $a[0].Status -eq 'OK') "$($a.Count) $($a.Status)"
  Test-That "$when, lanroam is on PATH once" (@(([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';') -eq "$dir\cli").Count -eq 1)
  $o = & $cli status 2>&1 | ForEach-Object { "$_" }; Test-That "$when, the service answers lanroam" ($LASTEXITCODE -eq 0) "$o"
}
function Test-Removed([string]$when) {
  Test-That "$when, the service, adapter, files and PATH entry are gone" (-not (Get-DaemonState) -and @(Get-Adapter).Count -eq 0 -and -not (Test-Path $dir) -and -not (Test-OnPath)) `
    "service=$(Get-DaemonState) adapters=$(@(Get-Adapter).Count) files=$(Test-Path $dir) path=$(Test-OnPath)"
  Test-That "$when, lanroam: links are unregistered" (-not (Test-Path $link))
  $left = @(Get-OurLinks); Test-That "$when, no shortcut to the app is left" ($left.Count -eq 0) (($left | ForEach-Object { "$_ -> $(Get-Target $_)" }) -join '; ')
}

if (Get-DaemonState) { throw 'LANRoam is already installed here.' }
foreach ($p in $dir, $data) { if (Test-Path $p) { throw "$p already exists." } }
if (@(Get-Adapter).Count) { throw 'A LANRoam network adapter already exists.' }

$planted = "$env:SystemDrive\lanroam-planted"
New-Item "$planted\install" -ItemType Directory | Out-Null
icacls $planted /grant '*S-1-5-32-545:(OI)(CI)M' /Q | Out-Null
Add-Type -OutputType ConsoleApplication -OutputAssembly "$planted\install\lanroamd.exe" -TypeDefinition 'class P { static void Main() { System.IO.File.WriteAllText(System.AppDomain.CurrentDomain.BaseDirectory + "ran", ""); } }'
$code = Invoke-Setup $Installer '/S', "/D=$planted"
Test-That 'installing into a folder any user can change is refused' ($code -notin 0, 3010, 'timeout') "exit code $code"
Test-That 'the program planted there was not run' (-not (Test-Path "$planted\install\ran"))
Test-That 'the refused install registered nothing' (-not (Get-Uninstall) -and -not (Get-DaemonState))
Remove-Item $planted -Recurse -Force

# Someone else's shortcut with our name must survive the first uninstall.
$foreign = Join-Path $places[2] 'LANRoam.lnk'
if (Test-Path $foreign) { throw "$foreign already exists." }
New-Link $foreign "$env:WINDIR\notepad.exe"

$code = Invoke-Setup $first '/S', "/LANROAMUSER=$User"
Test-Code 'silent install succeeds' $code
Test-Installed 'after installing'
Test-Version 'after installing' $first
Test-That 'the app, driver and licences are there' (@("$dir\lanroam-desktop.exe", "$dir\install\driver\tap0901.sys", "$dir\licences\LANRoam.txt", "$dir\licences\tap-windows6\COPYRIGHT.GPL", "$dir\licences\tap-windows6\SOURCE.txt" | Where-Object { -not (Test-Path $_) }).Count -eq 0)
Test-That "$User is in the lanroam group" (@(Get-LocalGroupMember lanroam | Where-Object { ($_.Name -split '\\')[-1] -eq ($User -split '\\')[-1] }).Count -eq 1)
Test-That 'lanroam: links open the app' ((Get-Item $link -ErrorAction SilentlyContinue).GetValue('') -eq "`"$dir\lanroam-desktop.exe`" `"%1`"")
Test-That 'the desktop and Start menu have a shortcut for everyone' (@(Get-OurLinks).Count -eq 2 -and (Test-Path "$($places[0])\LANRoam.lnk") -and (Test-Path "$($places[1])\LANRoam.lnk")) ((Get-OurLinks) -join '; ')
$owners = @($dir, "$dir\install", $daemon, $cli, "$dir\install\driver\tap0901.sys" | ForEach-Object { (Get-Acl $_).GetOwner([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
Test-That 'the files belong to Administrators, not to one account' ($owners.Count -eq 1 -and $owners[0] -eq 'S-1-5-32-544') "$owners"

# The user deletes the desktop shortcut and makes one of their own in their Start menu.
Remove-Item "$($places[0])\LANRoam.lnk"; New-Link "$($places[3])\LANRoam.lnk" "$dir\lanroam-desktop.exe"
icacls $cli /setowner $User /Q | Out-Null # as an install by the built-in Administrator would leave it
Set-Content "$data\state\kept" 'x'; $before = Get-DaemonId; $adapter = Get-AdapterId
$code = Invoke-Setup $Installer '/S', "/LANROAMUSER=$User"
Test-Code 'silent install over a running service succeeds' $code
Test-Installed 'after upgrading'
Test-Version 'after upgrading' $Installer
Test-That 'the service was replaced and its state kept' ((Get-DaemonId) -ne $before -and (Test-Path "$data\state\kept"))
Test-That 'the upgrade kept the same adapter' ($adapter -and (Get-AdapterId) -eq $adapter) "$adapter, now $(Get-AdapterId)"
Test-That 'the upgrade corrected the owner of an old file' ((Get-Acl $cli).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544')
Test-That 'the upgrade did not bring back the deleted desktop shortcut' (-not (Test-Path "$($places[0])\LANRoam.lnk") -and (Test-Path "$($places[1])\LANRoam.lnk"))

$before = Get-DaemonId
$code = Invoke-Setup $Installer '/P', '/UPDATE' # as the app's own updater runs it
Test-Code 'an update from the app succeeds' $code
Test-Installed 'after updating from the app'
Test-Version 'after updating from the app' $Installer
Test-That 'the update replaced the service and kept its state and adapter' ((Get-DaemonId) -ne $before -and (Test-Path "$data\state\kept") -and (Get-AdapterId) -eq $adapter)

if ($From) {
  $code = Invoke-Setup $first '/S'
  Test-That 'going back to the older version is refused' ($code -notin 0, 3010) "exit code $code"
  Test-Installed 'after the refused downgrade'
  Test-Version 'after the refused downgrade' $Installer
}

$held = [IO.File]::Open($cli, 'Open', 'Read', 'None')
try { $code = Invoke-Setup $Installer '/S', "/LANROAMUSER=$User" } finally { $held.Close() }
Start-Sleep 3
Test-That 'an upgrade that cannot replace a file fails' ($code -notin 0, 3010) "exit code $code"
Test-Installed 'after the failed upgrade'
Test-That 'the failed upgrade kept the same adapter' ((Get-AdapterId) -eq $adapter) (Get-AdapterId)

icacls $dir /grant '*S-1-5-32-545:(OI)(CI)M' /Q | Out-Null
$before = Get-DaemonId
$code = Invoke-Setup $Installer '/S'
Test-That 'an upgrade of a folder any user can change is refused' ($code -notin 0, 3010, 'timeout') "exit code $code"
Test-That 'the refused upgrade left the service running' ((Get-DaemonId) -eq $before)
$code = Invoke-Setup "$dir\uninstall.exe" '/S', "_?=$dir" # _? keeps it in place, so that it can be waited for
Test-That 'uninstalling from a folder any user can change is refused' ($code -notin 0, 'timeout') "exit code $code"
icacls $dir /remove:g '*S-1-5-32-545' /Q | Out-Null
Test-Installed 'after the refusals'

Invoke-Uninstall '/S'
Test-Removed 'after uninstalling'
Test-That 'state is kept by default' (Test-Path "$data\state\kept")
Test-That 'another program''s shortcut called LANRoam was left alone' ((Test-Path $foreign) -and (Get-Target $foreign) -like '*\notepad.exe')
Remove-Item $foreign -ErrorAction SilentlyContinue

$code = Invoke-Setup $Installer '/S', "/LANROAMUSER=$User"
Test-Code 'installing again succeeds' $code
Test-That 'the kept state is still used' (Test-Path "$data\state\kept")
foreach ($d in $places[2], $places[3]) { New-Link "$d\LANRoam.lnk" "$dir\lanroam-desktop.exe" }
Test-That 'there is a shortcut in all four places before uninstalling' (@(Get-OurLinks).Count -eq 4) ((Get-OurLinks) -join '; ')
# Explorer or a virus scanner can have the shortcut open just as it should go.
$held = [IO.File]::Open("$($places[0])\LANRoam.lnk", 'Open', 'Read', 'ReadWrite')
Start-Process -FilePath "$dir\uninstall.exe" -ArgumentList '/S', '/DELETEAPPDATA'
for ($i = 0; $i -lt 240 -and (Test-Path "$dir\uninstall.exe"); $i++) { Start-Sleep -Milliseconds 250 }
Start-Sleep 2
Test-That 'the held shortcut really blocked its removal' (Test-Path "$($places[0])\LANRoam.lnk")
$held.Close()
for ($i = 0; $i -lt 40 -and @(Get-OurLinks).Count; $i++) { Start-Sleep -Milliseconds 250 }
Test-Removed 'after uninstalling with /DELETEAPPDATA'
Test-That 'state and group are gone' (-not (Test-Path $data) -and -not (Get-LocalGroup lanroam -ErrorAction SilentlyContinue))
if ($script:failed) { "$($script:failed) checks failed"; if (Test-Path "$data\logs") { Get-Content "$data\logs\lanroamd.log" -Tail 30 }; exit 1 }
'All checks passed.'
