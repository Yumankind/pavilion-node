#Requires -RunAsAdministrator
<#
Cloud Pavilion: write this PC's local ceiling (docs/MACHINES.md section 3, docs/DEVICES.md section 3b), owned by
Administrators so pavilion-node (running as you) can read it but not change it, and nothing the cloud sends can raise it.

  powershell -ExecutionPolicy Bypass -File node\windows\ceiling.ps1 -From my-ceiling.txt    install this file
  powershell -ExecutionPolicy Bypass -File node\windows\ceiling.ps1                          devices: none

The file's devices: section, for example:
  devices:
    capabilities: camera, ble, lan
    agents: agt_linkcheck
    quiet: 22:00-07:00
Check it with:  pavilion-node devices status
#>
param([string]$From)
$ErrorActionPreference = 'Stop'
$Dir = Join-Path $env:ProgramData 'pavilion-node'
$File = Join-Path $Dir 'ceiling'
# Any user may make folders in ProgramData, so one that is there already may be a trap: a link to a folder of theirs, or
# one they hold open. It is used only when it is a plain folder that Administrators or SYSTEM own.
$admins = @('S-1-5-32-544', 'S-1-5-18')
function Assert-Plain([string]$p) {
    $i = Get-Item -Force -LiteralPath $p
    if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$p is a link to somewhere else. Look at who made it, delete it, and run this again." }
}
if (Test-Path -LiteralPath $Dir) {
    Assert-Plain $Dir
    $owner = (Get-Acl -LiteralPath $Dir).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($admins -notcontains $owner) { throw "$Dir was made by an account that isn't an administrator ($owner). Look at what is in it, delete it, and run this again." }
} else { New-Item -ItemType Directory -Path $Dir | Out-Null }
# The new ceiling is read before anything changes, and written into a new file once the folder is closed to others: a
# file somebody already has open stays theirs.
$Text = if ($From) { [IO.File]::ReadAllText((Resolve-Path -LiteralPath $From).ProviderPath) } else { "devices: none`r`n" }
# Owner Administrators; inherited entries removed; Administrators and SYSTEM full control; Users read only.
# Well-known SIDs, so this works on Windows in any language.
& icacls.exe $Dir /setowner '*S-1-5-32-544' | Out-Null
# Rights left on it from before go first.
& icacls.exe $Dir /reset | Out-Null
& icacls.exe $Dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "couldn't set who may change $Dir (icacls: $LASTEXITCODE)" }
Assert-Plain $Dir
if (Test-Path -LiteralPath $File) { Remove-Item -Force -LiteralPath $File }
$s = [IO.File]::Open($File, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try { $b = (New-Object Text.UTF8Encoding($false)).GetBytes($Text); $s.Write($b, 0, $b.Length) } finally { $s.Dispose() }
& icacls.exe $File /setowner '*S-1-5-32-544' | Out-Null
& icacls.exe $File /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' '*S-1-5-32-545:R' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "couldn't set who may change $File (icacls: $LASTEXITCODE)" }
"Ceiling written: $File"
Get-Content -LiteralPath $File
