param(
    [switch]$AllowPython,
    [string]$Distro = 'Ubuntu',
    [switch]$Portable,
    [switch]$Native
)

$ErrorActionPreference = 'Stop'
if ($Portable -and $AllowPython) {
    throw 'Choose either -Portable or -AllowPython.'
}
$launcher = Join-Path -Path $PSScriptRoot -ChildPath 'agent_nix.py'
$arguments = @('-I', '-S', '-B', $launcher, '--config')
if (-not $Native) {
    $arguments += @('--wsl', $Distro)
}
if ($AllowPython) {
    $arguments += @('--backend', 'linux')
}
if ($Portable) {
    $arguments += @('--backend', 'portable')
}
& python @arguments
if ($LASTEXITCODE -ne 0) {
    throw 'NIX configuration failed.'
}
