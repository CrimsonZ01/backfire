# Replays the sample events through the real Wazuh engine and checks which rules fire.
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot
$manager = 'backfire-wazuh.manager-1'
docker cp "$root\detections\replay.py" "${manager}:/tmp/replay.py" | Out-Null
Get-Content "$root\detections\samples\synthetic.jsonl" |
    docker exec -i $manager /var/ossec/framework/python/bin/python3 /tmp/replay.py
exit $LASTEXITCODE
