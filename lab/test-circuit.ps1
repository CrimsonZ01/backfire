# End to end, without attacking anything: made-up events enter Wazuh as if DC01 had
# reported them, and the real server must apply, confirm and undo the response.
# The engine disables two accounts every ten minutes at most: a third run in that time gets stuck.
param([string]$User = 'nora.cano', [string]$Address = '10.10.10.251', [switch]$KeepApplied)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$manager = 'backfire-wazuh.manager-1'
$token = ((Get-Content "$PSScriptRoot\docker\.env") -match '^BACKFIRE_OPERATOR_TOKEN=')[0].Split('=', 2)[1]
$api = 'http://127.0.0.1:8088/api/actions'
$headers = @{ 'X-Operator-Token' = $token }

function Send-Event([object[]]$events) {
    ($events | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 5 }) |
        docker exec -i $manager /var/ossec/framework/python/bin/python3 /tmp/replay.py --as-agent 001:DC01
    if ($LASTEXITCODE) { throw 'could not inject the events' }
}
function Wait-Action([string]$kind, [string]$target, [scriptblock]$ready) {
    $limit = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $limit) {
        $a = (Invoke-RestMethod $api -Headers $headers).actions |
            Where-Object { $_.kind -eq $kind -and $_.target -eq $target } | Select-Object -First 1
        if ($a -and (& $ready $a)) { return $a }
        Start-Sleep -Milliseconds 400
    }
    throw "$kind on ${target}: stuck in state '$($a.state)' ($($a.reason)) $($a.error)"
}
function Show([string]$what, $a) {
    '{0,-34} executed {1:n1} s, confirmed by the server {2:n1} s after the event' -f $what,
        ($a.executed - $a.event_time), ($a.confirmed - $a.event_time)
}

# After the first install the agent needs a moment between registering and connecting.
$limit = (Get-Date).AddSeconds(120)
while (-not ((docker exec $manager /var/ossec/bin/agent_control -l) -match 'Name: DC01,.*Active')) {
    if ((Get-Date) -gt $limit) { throw 'DC01 is not connected to Wazuh: is the server on, and Set-LabFirewall.ps1 applied?' }
    Start-Sleep 3
}
docker cp "$root\detections\replay.py" "${manager}:/tmp/replay.py" | Out-Null
$dcsync = @{ system = @{ eventID = '4662'; severityValue = 'AUDIT_SUCCESS' }
    eventdata = @{ subjectUserName = $User; accessMask = '0x100'; properties = '{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}' } }
$kerberoast = @{ system = @{ eventID = '4769'; severityValue = 'AUDIT_SUCCESS' }
    eventdata = @{ targetUserName = "$User@CORP.LAB"; serviceName = 'svc_backup'; ticketEncryptionType = '0x17'; status = '0x0' } }
$tests = @(
    # Something less serious leaves the account waiting for a person first: that must not shield it.
    @{ name = "disable $User"; kind = 'disable_user'; target = $User; before = @($kerberoast); events = @($dcsync) },
    @{ name = "block $Address"; kind = 'block_ip'; target = $Address; events = @(1..10 | ForEach-Object { @{
        system = @{ eventID = '4771'; severityValue = 'AUDIT_FAILURE' }
        eventdata = @{ targetUserName = "user$_"; status = '0x18'; ipAddress = "::ffff:$Address" } } }) }
)
foreach ($t in $tests) {
    if ($t.before) {
        Send-Event $t.before
        $null = Wait-Action $t.kind $t.target { param($x) $x.state -eq 'pending' }
    }
    Send-Event $t.events
    $a = Wait-Action $t.kind $t.target { param($x) $x.state -eq 'active' -and $x.confirmed }
    Show $t.name $a
    if (-not $KeepApplied) {
        $null = Invoke-RestMethod "$api/$($a.id)/revert" -Method Post -Headers $headers
        $null = Wait-Action $t.kind $t.target { param($x) $x.state -eq 'reverted' }
        '{0,-34} undone' -f $t.name
    }
}
