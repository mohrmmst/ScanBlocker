$ErrorActionPreference = 'Stop'
$output = Join-Path $PSScriptRoot 'wfp-public-investigation.json'
$result = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5152,5156,5157; StartTime = (Get-Date).AddMinutes(-40) } -MaxEvents 250000 -ErrorAction Stop | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $fields = @{}
    foreach ($item in $xml.Event.EventData.Data) { $fields[$item.Name] = [string]$item.'#text' }
    if ($fields.SourceAddress -in @('185.143.234.133','185.143.233.133','fd7a:115c:a1e0::53')) {
        [pscustomobject]@{ Time=$_.TimeCreated.ToString('o'); Id=$_.Id; Source=$fields.SourceAddress; SourcePort=$fields.SourcePort; Destination=$fields.DestAddress; DestPort=$fields.DestPort; Direction=$fields.Direction; Protocol=$fields.Protocol; Application=$fields.Application; Layer=$fields.LayerName }
    }
} | Select-Object -First 100)
ConvertTo-Json -InputObject $result -Depth 4 | Set-Content -LiteralPath $output -Encoding UTF8
