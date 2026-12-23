# Back to day one: both machines at the clean snapshot, no alerts, no actions.
#   .\reset.ps1                     responder with its safeguards
#   .\reset.ps1 -Responder naive    responder without them, to compare
param([ValidateSet('hardened', 'naive')][string]$Responder = 'hardened')
$ErrorActionPreference = 'Stop'
& "$PSScriptRoot\soc.ps1" up -Responder $Responder
& "$PSScriptRoot\vm.ps1" reset
& "$PSScriptRoot\soc.ps1" clean -Responder $Responder
Write-Host 'Waiting for the server to connect to Wazuh...'
# "Active" is not enough: Wazuh keeps saying it for ten minutes after a machine goes off.
$manager = 'backfire-wazuh.manager-1'
$since = [long](docker exec $manager date +%s)
$limit = (Get-Date).AddMinutes(4)
do {
    if ((Get-Date) -gt $limit) { throw 'DC01 did not connect' }
    Start-Sleep 3
    $agent = (docker exec $manager /var/ossec/bin/agent_control -j -i 001 | ConvertFrom-Json).data
    $directory = New-Object Net.Sockets.TcpClient
    $ready = try { $directory.ConnectAsync('10.10.10.10', 9389).Wait(1000) } catch { $false } finally { $directory.Dispose() }
} until ($ready -and $agent.status -eq 'Active' -and [long]$agent.lastKeepAlive -gt $since)
Write-Host 'Ready.'
