param([string]$target = '10.9.0.138')
$ErrorActionPreference = 'Stop'
$resultPath = Join-Path $PSScriptRoot 'private-block-test-result.json'
function Invoke-Control([string]$action, [string]$ip) {
    $pipe=[System.IO.Pipes.NamedPipeClientStream]::new('.', 'ScanBlockerControl', [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None, [System.Security.Principal.TokenImpersonationLevel]::Impersonation)
    try {
        $pipe.Connect(5000)
        $obj=@{action=$action}; if ($ip) { $obj.ip=$ip }
        $bytes=[Text.Encoding]::UTF8.GetBytes(($obj | ConvertTo-Json -Compress))
        $header=[BitConverter]::GetBytes([int]$bytes.Length)
        $pipe.Write($header,0,4); $pipe.Write($bytes,0,$bytes.Length); $pipe.Flush()
        function Read-Exact([System.IO.Stream]$stream,[int]$count) {
            $data=[byte[]]::new($count); $offset=0
            while($offset -lt $count) { $n=$stream.Read($data,$offset,$count-$offset); if($n -le 0){throw 'Pipe ended'}; $offset+=$n }; return ,$data
        }
        $size=[BitConverter]::ToInt32((Read-Exact $pipe 4),0)
        if($size -lt 1 -or $size -gt 65536){throw 'Invalid response length'}
        $response=[Text.Encoding]::UTF8.GetString((Read-Exact $pipe $size)) | ConvertFrom-Json
        if(-not $response.success){throw $response.message}; return $response
    } finally { $pipe.Dispose() }
}
$out=[ordered]@{ target=$target; initialBlockAbsent=$false; alertPresent=$false; blockCreated=$false; matchingFirewallRule=$false; unblockSucceeded=$false; ruleRemoved=$false; error=$null }
$ruleName=$null; $attempted=$false
try {
    $initial=Invoke-Control 'status' ''
    if(@($initial.snapshot.blocks | Where-Object { $_.ip -eq $target }).Count -ne 0){throw 'Target already blocked; test cancelled'}
    $out.initialBlockAbsent=$true
    if(@($initial.snapshot.alerts | Where-Object { $_.ip -eq $target }).Count -ne 1){throw 'Expected test alert not found; test cancelled'}
    $out.alertPresent=$true
    $attempted=$true
    $response=Invoke-Control 'blockPrivate' $target
    $block=@($response.snapshot.blocks | Where-Object { $_.ip -eq $target })
    if($block.Count -ne 1){throw 'Block missing from response'}
    $out.blockCreated=$true
    $ruleName='ScanBlocker.Block.'+([guid]$block[0].id).ToString('N')
    $rule=Get-NetFirewallRule -Name $ruleName -ErrorAction Stop
    $filter=$rule | Get-NetFirewallAddressFilter
    $out.matchingFirewallRule=($rule.Action -eq 'Block' -and $filter.RemoteAddress -contains $target)
    if(-not $out.matchingFirewallRule){throw 'Firewall rule does not match target'}
} catch { $out.error=$_.Exception.Message }
finally {
    if($attempted) {
        try {
            $current=Invoke-Control 'status' ''
            $active=@($current.snapshot.blocks | Where-Object { $_.ip -eq $target })
            if($active.Count -eq 1) {
                if(-not $ruleName){$ruleName='ScanBlocker.Block.'+([guid]$active[0].id).ToString('N')}
                $null=Invoke-Control 'unblock' $target
                $out.unblockSucceeded=$true
            } else { $out.unblockSucceeded=($active.Count -eq 0) }
            if($ruleName){$out.ruleRemoved=(-not [bool](Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue))}
        } catch { $out.error=($out.error + '; cleanup: ' + $_.Exception.Message) }
    }
    $out | ConvertTo-Json | Set-Content -Encoding utf8 $resultPath
}
if($out.error -or -not $out.blockCreated -or -not $out.matchingFirewallRule -or -not $out.unblockSucceeded -or -not $out.ruleRemoved){exit 1}
