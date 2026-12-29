$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Ranges.ps1"

function Assert-Ranges([string[]]$Pins, [string[]]$Expected) {
    $actual = @(Get-BlockedRanges $Pins)
    if (($actual -join ',') -ne ($Expected -join ',')) { throw "Unexpected ranges: $actual" }
}

$v6 = '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
$v4 = '0.0.0.0-255.255.255.255'
Assert-Ranges @('10.0.0.1') @('0.0.0.0-10.0.0.0','10.0.0.2-255.255.255.255',$v6)
Assert-Ranges @('10.0.1.0','10.0.0.255','10.0.1.0') @('0.0.0.0-10.0.0.254','10.0.1.1-255.255.255.255',$v6)
Assert-Ranges @('10.0.0.3','10.0.0.1') @('0.0.0.0-10.0.0.0','10.0.0.2','10.0.0.4-255.255.255.255',$v6)
Assert-Ranges @('2001:db8::1') @($v4,'::-2001:db8::','2001:db8::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
Assert-Ranges @('2001:db8::ffff','192.0.2.1') @('0.0.0.0-192.0.2.0','192.0.2.2-255.255.255.255','::-2001:db8::fffe','2001:db8::1:0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
foreach ($bad in '::','::1','0.0.0.0','127.0.0.2','169.254.0.1','fe80::1','ff02::1','255.255.255.255') {
    if (Test-UsableAddress ([ipaddress]$bad)) { throw "Accepted $bad" }
}
Write-Output 'Passed: 5 range tests and 8 invalid address checks.'
