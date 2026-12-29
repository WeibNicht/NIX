#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Program,
    [string]$Tunnel,
    [ValidateSet('Check','Enable','Disable')][string]$Action = 'Check'
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open an administrator PowerShell for firewall commands only.'
}
. "$PSScriptRoot\Ranges.ps1"
if ($Program -notmatch '^[A-Za-z]:\\.+\.exe$' -or $Program -match '[*?]' -or $Program.Substring(2).Contains(':')) {
    throw 'Supply an absolute local executable path.'
}
$Program = [IO.Path]::GetFullPath($Program)
$hash = [Security.Cryptography.SHA256]::Create()
try {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Program.ToLowerInvariant())
    $id = [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-', '').Substring(0, 32)
} finally { $hash.Dispose() }
$name = "AppKillSwitch-$id"
$group = 'App Kill Switch'
$owned = Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction SilentlyContinue
if ($owned -and ($owned.Group -ne $group -or ($owned | Get-NetFirewallApplicationFilter).Program -ne $Program)) {
    throw 'Unexpected rule owner. No changes made.'
}
$legacyName = "NIX-DirectBlock-" + $id.Substring(0,24)
$legacy = Get-NetFirewallRule -PolicyStore PersistentStore -Name $legacyName -ErrorAction SilentlyContinue
if ($legacy -and ($legacy.Group -ne 'NIX Network' -or ($legacy | Get-NetFirewallApplicationFilter).Program -ne $Program)) {
    throw 'Legacy rule ownership mismatch. No changes made.'
}
function Remove-LegacyRule {
    if ($legacy) {
        Remove-NetFirewallRule -PolicyStore PersistentStore -Name $legacyName
        if (Get-NetFirewallRule -PolicyStore ActiveStore -Name $legacyName -ErrorAction SilentlyContinue) {
            throw 'Legacy rule still active.'
        }
    }
}
if ($Action -eq 'Disable') {
    if ($legacy -and $PSCmdlet.ShouldProcess($Program, 'Remove old adapter rule')) { Remove-LegacyRule }
    if ($owned -and $PSCmdlet.ShouldProcess($Program, 'Remove outbound block')) {
        Remove-NetFirewallRule -PolicyStore PersistentStore -Name $name
    }
    if (-not $WhatIfPreference -and (Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction SilentlyContinue)) {
        throw 'Rule is still active.'
    }
    if (-not $WhatIfPreference) { Write-Output 'Kill switch off for this executable.' }
    return
}
if ($Action -eq 'Check' -and -not $owned) {
    if ($legacy) { Write-Output 'Legacy adapter rule present. Use enable to migrate.' }
    else { Write-Output 'Kill switch off for this executable.' }
    return
}
if (-not (Test-Path -LiteralPath $Program -PathType Leaf)) { throw 'Executable not found.' }
if ($Tunnel) {
    $vpn = @(Get-NetAdapter | Where-Object Name -eq $Tunnel)
} elseif ($owned -and $owned.Description -match '^NIX tunnel ([0-9a-f-]{36})$') {
    $guid = [guid]$Matches[1]
    $vpn = @(Get-NetAdapter | Where-Object { [guid]$_.InterfaceGuid -eq $guid })
} else {
    throw 'Choose the VPN once with --tunnel "Adapter Name". Use Get-NetAdapter to list adapters.'
}
if ($vpn.Count -ne 1 -or $vpn[0].HardwareInterface -or $vpn[0].Status -ne 'Up') {
    throw 'A connected virtual adapter is required. Existing rules were left in place.'
}
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
if ($profiles.Count -ne 3 -or @($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False' }).Count) {
    throw 'Enable Windows Firewall and local rules on all profiles first.'
}
$all = @(Get-NetIPAddress)
$pins = @($all | Where-Object {
    $_.InterfaceIndex -eq $vpn[0].ifIndex -and $_.AddressState -eq 'Preferred' -and
    -not $_.SkipAsSource -and (Test-UsableAddress ([ipaddress]$_.IPAddress))
} | ForEach-Object { ([ipaddress]$_.IPAddress).ToString() })
if (-not $pins.Count) { throw 'No usable tunnel address. Existing rules were left in place.' }
if (@($all | Where-Object { $_.InterfaceIndex -ne $vpn[0].ifIndex -and $pins -contains $_.IPAddress }).Count) {
    throw 'A tunnel address is shared by another adapter.'
}
$blocked = @(Get-BlockedRanges $pins)
if ($Action -eq 'Enable' -and $PSCmdlet.ShouldProcess($Program, 'Pin outbound traffic to current VPN source addresses')) {
    $params = @{Name=$name; PolicyStore='PersistentStore'; Enabled='True'; Action='Block'
        Direction='Outbound'; Profile='Any'; Program=$Program; Protocol='Any'
        LocalAddress=$blocked; RemoteAddress='Any'; Description="NIX tunnel $([guid]$vpn[0].InterfaceGuid)"}
    if ($owned) { Set-NetFirewallRule @params | Out-Null }
    else { New-NetFirewallRule @params -DisplayName "App Kill Switch $id" -Group $group | Out-Null }
}
$rule = Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction SilentlyContinue
if (-not $rule) {
    if (-not $WhatIfPreference) { throw 'Persistent rule missing from active firewall policy.' }
    Write-Output 'No active rule for this executable.'
    return
}
$addresses = $rule | Get-NetFirewallAddressFilter
if ($rule.Enabled -ne 'True' -or $rule.Profile -ne 'Any' -or $rule.Direction -ne 'Outbound' -or
    $rule.Action -ne 'Block' -or $rule.PrimaryStatus -ne 'OK' -or
    ($rule | Get-NetFirewallApplicationFilter).Program -ne $Program -or
    ($rule | Get-NetFirewallPortFilter).Protocol -ne 'Any' -or
    ($rule | Get-NetFirewallPortFilter).LocalPort -ne 'Any' -or
    ($rule | Get-NetFirewallPortFilter).RemotePort -ne 'Any' -or
    ($rule | Get-NetFirewallInterfaceFilter).InterfaceAlias -ne 'Any' -or
    $addresses.RemoteAddress -ne 'Any' -or (Compare-Object $blocked @($addresses.LocalAddress))) {
    throw 'Active rule differs from the expected policy. Check your tunnel and refresh with Enable.'
}
Write-Output 'Verified active outbound block for this executable and current tunnel addresses.'
if ($Action -eq 'Enable' -and $legacy -and -not $WhatIfPreference) {
    Remove-LegacyRule
    Write-Output 'Migrated legacy rule.'
}
