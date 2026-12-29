function Test-UsableAddress([ipaddress]$Address) {
    if ($Address.AddressFamily -eq 'InterNetwork') {
        $bytes = $Address.GetAddressBytes()
        return ($bytes[0] -gt 0 -and $bytes[0] -lt 224 -and $bytes[0] -ne 127 -and
                -not ($bytes[0] -eq 169 -and $bytes[1] -eq 254))
    }
    if ([ipaddress]::IsLoopback($Address) -or $Address.IsIPv6LinkLocal -or $Address.IsIPv6Multicast) { return $false }
    return ($Address.GetAddressBytes()[0] -ne 0 -and $Address.ScopeId -eq 0)
}

function Get-BlockedRanges([string[]]$Pins) {
    foreach ($pin in $Pins) {
        if (-not (Test-UsableAddress ([ipaddress]$pin))) { throw 'Invalid source address.' }
    }
    # Walk in numeric order, emitting the gaps before, between and after VPN addresses.
    foreach ($size in 4,16) {
        $family = @($Pins | ForEach-Object { [ipaddress]$_ } | Where-Object {
            $_.GetAddressBytes().Length -eq $size
        } | Sort-Object { [BitConverter]::ToString($_.GetAddressBytes()) } -Unique)
        $start = [byte[]]::new($size)
        foreach ($pin in $family) {
            $end = $pin.GetAddressBytes()
            $i = $size - 1
            while ($end[$i] -eq 0) { $end[$i] = 255; $i-- }
            $end[$i]--
            $a = [ipaddress]::new($start)
            $b = [ipaddress]::new($end)
            if ($a.Equals($b)) { $a.ToString() }
            elseif (-not $a.Equals($pin)) { "$a-$b" }
            $start = $pin.GetAddressBytes()
            $i = $size - 1
            while ($start[$i] -eq 255) { $start[$i] = 0; $i-- }
            $start[$i]++
        }
        $max = [ipaddress]::new([byte[]](@(255) * $size))
        "$([ipaddress]::new($start))-$max"
    }
}
