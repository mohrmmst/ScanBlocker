$ErrorActionPreference = 'Stop'
$resultPath = Join-Path $PSScriptRoot 'vm-event-diagnostic.json'
try {
    $query = "*[System[(EventID=5156 or EventID=5157 or EventID=5152) and TimeCreated[timediff(@SystemTime) <= 3600000]]] and *[EventData[Data[@Name='SourceAddress']='10.9.0.138']]"
    $events = @(Get-WinEvent -LogName Security -FilterXPath $query -ErrorAction SilentlyContinue | ForEach-Object {
        $xml = [xml]$_.ToXml()
        $fields = @{}
        foreach ($entry in $xml.Event.EventData.Data) { $fields[$entry.Name] = $entry.'#text' }
        [pscustomobject]@{ Time=$_.TimeCreated.ToString('o'); Id=$_.Id; Port=$fields.DestPort; Direction=$fields.Direction; Protocol=$fields.Protocol }
    })
    [pscustomobject]@{ Count=$events.Count; Events=$events } | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 $resultPath
} catch { $_ | Out-String | Set-Content -Encoding utf8 $resultPath; exit 1 }
