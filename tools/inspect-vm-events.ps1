$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot 'inspect-vm-events.log'
try {
    $query = "*[System[(EventID=5152 or EventID=5156 or EventID=5157)] and EventData[Data[@Name='SourceAddress']='10.9.0.138']]"
    $records = @(Get-WinEvent -LogName Security -FilterXPath $query -MaxEvents 500 -ErrorAction SilentlyContinue)
    $cutoff = (Get-Date).AddMinutes(-30)
    $recent = @($records | Where-Object { $_.TimeCreated -ge $cutoff })
    $probe = @($recent | Where-Object {
        $xml = [xml]$_.ToXml()
        $dest = @($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'DestPort' })
        $dest.Count -gt 0 -and [int]$dest[0].'#text' -ge 49001 -and [int]$dest[0].'#text' -le 49020
    })
    $sample = if ($probe.Count -gt 0) { ([xml]$probe[0].ToXml()).Event.EventData.Data | ForEach-Object { @{ name=$_.Name; value=$_.'#text' } } } else { @() }
    [ordered]@{ inspectedAt = (Get-Date).ToString('o'); recentFromVm = $recent.Count; sample=$sample;
        testPortEvents = $probe.Count; ids = @($probe | Group-Object Id | ForEach-Object { @{ id=$_.Name; count=$_.Count } });
        newest = @($probe | Select-Object -First 1 -ExpandProperty TimeCreated) } |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $out -Encoding UTF8
} catch {
    $_.Exception.ToString() | Set-Content -LiteralPath $out -Encoding UTF8
    exit 1
}
