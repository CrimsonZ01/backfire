# Replays the sample events through the real Wazuh engine and checks which rules fire.
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot
$manager = 'backfire-wazuh.manager-1'
# Just started, Wazuh takes a minute or two to look at anything, more the first time.
$limit = (Get-Date).AddMinutes(5)
while (-not ((docker exec $manager /var/ossec/bin/wazuh-control status) -match 'wazuh-analysisd is running')) {
    if ((Get-Date) -gt $limit) { throw 'Wazuh does not start: run .\soc.ps1 up and look at its logs' }
    Start-Sleep 3
}
docker cp "$root\detections\replay.py" "${manager}:/tmp/replay.py" | Out-Null
Get-Content "$root\detections\samples\synthetic.jsonl" |
    docker exec -i $manager /var/ossec/framework/python/bin/python3 /tmp/replay.py
exit $LASTEXITCODE
