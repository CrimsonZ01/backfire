# Backfire SOC: Wazuh 4.14.12 plus the responder, in Docker.
#   .\soc.ps1 up       first run creates secrets and certificates
#   .\soc.ps1 down     stops it, keeps the data
#   .\soc.ps1 clean    deletes alerts and actions, keeps the server connected
#   .\soc.ps1 wipe     deletes alerts, agents, certificates and secrets
#   .\soc.ps1 status
param(
    [Parameter(Mandatory, Position = 0)][ValidateSet('up', 'down', 'clean', 'wipe', 'status')][string]$Command,
    [ValidateSet('hardened', 'naive')][string]$Responder = 'hardened'
)
$ErrorActionPreference = 'Stop'
$tag = 'v4.14.12'
$docker = Join-Path $PSScriptRoot 'docker'
$wazuh = Join-Path $docker 'wazuh'
$envFile = Join-Path $docker '.env'
$rulesFile = Join-Path (Split-Path $PSScriptRoot) 'detections\wazuh\backfire_rules.xml'
$forwarded = '100200,100201,100210,100220,100230,100231,100232,100234,100240,100290'   # rules the responder gets
$manager = 'backfire-wazuh.manager-1'
$utf8 = New-Object Text.UTF8Encoding $false

function Invoke-Docker {
    # PowerShell 5.1 turns redirected stderr into errors; the exit code is what counts.
    $ErrorActionPreference = 'Continue'
    & docker @args
    if ($LASTEXITCODE) { throw "docker $($args[0]) failed ($LASTEXITCODE)" }
}
function Invoke-Compose {
    Invoke-Docker compose --project-directory $wazuh --env-file $envFile `
        -f "$wazuh\docker-compose.yml" -f "$docker\compose.yml" @args
}
function Wait-Responder {
    $limit = (Get-Date).AddSeconds(60)
    while ($true) {
        try { $null = Invoke-RestMethod http://127.0.0.1:8088/health -TimeoutSec 2; return } catch {
            if ((Get-Date) -gt $limit) { throw 'the responder does not answer' }
            Start-Sleep -Milliseconds 500
        }
    }
}
function New-Secret {
    $bytes = New-Object byte[] 20
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    # The suffix satisfies Wazuh's password policy.
    (($bytes | ForEach-Object { $_.ToString('x2') }) -join '') + 'Aa1.'
}
function Get-Hash([string]$secret) {
    $line = & docker run --rm -e "P=$secret" --entrypoint bash "wazuh/wazuh-indexer:$($tag.Substring(1))" -c `
        'export OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk; bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p $P 2>/dev/null' |
        Where-Object { $_ -match '^\$2[aby]\$' } | Select-Object -Last 1
    if (-not $line) { throw 'could not hash the password' }
    $line.Trim()
}

function Initialize-Soc {
    if (Test-Path $envFile) { return }
    $files = 'docker-compose.yml', 'generate-indexer-certs.yml', 'config/certs.yml',
        'config/wazuh_cluster/wazuh_manager.conf', 'config/wazuh_dashboard/opensearch_dashboards.yml',
        'config/wazuh_dashboard/wazuh.yml', 'config/wazuh_indexer/internal_users.yml',
        'config/wazuh_indexer/wazuh.indexer.yml'
    foreach ($f in $files) {
        $out = Join-Path $wazuh $f
        $null = New-Item -ItemType Directory -Force -Path (Split-Path $out)
        & curl.exe -fsS --retry 3 -o $out "https://raw.githubusercontent.com/wazuh/wazuh-docker/$tag/single-node/$f"
        if ($LASTEXITCODE) { throw "download failed: $f" }
    }

    $s = [ordered]@{}
    foreach ($n in 'INDEXER_PASSWORD', 'DASHBOARD_PASSWORD', 'WAZUH_API_PASSWORD',
        'BACKFIRE_WEBHOOK_KEY', 'BACKFIRE_OPERATOR_TOKEN') { $s[$n] = New-Secret }

    # Only the two accounts the stack uses survive; the demo ones are dropped.
    [IO.File]::WriteAllText("$wazuh\config\wazuh_indexer\internal_users.yml", @"
---
_meta:
  type: "internalusers"
  config_version: 2
admin:
  hash: "$(Get-Hash $s.INDEXER_PASSWORD)"
  reserved: true
  backend_roles:
  - "admin"
kibanaserver:
  hash: "$(Get-Hash $s.DASHBOARD_PASSWORD)"
  reserved: true
"@.Replace("`r", ''), $utf8)

    $file = "$wazuh\config\wazuh_dashboard\wazuh.yml"
    $text = [IO.File]::ReadAllText($file) -replace 'password: ".*"', "password: `"$($s.WAZUH_API_PASSWORD)`""
    [IO.File]::WriteAllText($file, $text, $utf8)

    $file = "$wazuh\config\wazuh_cluster\wazuh_manager.conf"
    $text = [IO.File]::ReadAllText($file)
    # The vulnerability feed takes gigabytes and this lab does not use it.
    $text = $text -replace '(?s)(<vulnerability-detection>\s*<enabled>)yes', '${1}no'
    $text += @"

<ossec_config>
  <integration>
    <name>custom-backfire</name>
    <hook_url>http://responder:8088/alerts</hook_url>
    <api_key>$($s.BACKFIRE_WEBHOOK_KEY)</api_key>
    <rule_id>$forwarded</rule_id>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
"@
    [IO.File]::WriteAllText($file, $text.Replace("`r", ''), $utf8)

    Invoke-Docker compose -f "$wazuh\generate-indexer-certs.yml" run --rm generator
    if (-not (Test-Path "$wazuh\config\wazuh_indexer_ssl_certs\wazuh.manager.pem")) {
        throw 'certificates were not created'
    }
    # Written last: its presence means the setup finished.
    [IO.File]::WriteAllText($envFile,
        (($s.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "`n") + "`n", $utf8)
}

# Wazuh reads its rules only when it starts and Docker does not notice edits inside mounted
# files, so a rule added later would sit in the repository doing nothing. True: needs a restart.
function Update-Rules {
    $file = "$wazuh\config\wazuh_cluster\wazuh_manager.conf"
    $text = [IO.File]::ReadAllText($file)
    $new = [regex]::Replace($text, '(<name>custom-backfire</name>[\s\S]*?<rule_id>)[\d,]+', "`${1}$forwarded")
    if ($new -ne $text) { [IO.File]::WriteAllText($file, $new, $utf8) }
    if (-not (& docker ps -q --filter "name=^$manager`$")) { return $false }   # it will load them as it starts
    $loaded = & docker exec $manager sh -c "sha256sum /var/ossec/etc/rules/backfire_rules.xml; grep -o '<rule_id>1002[0-9,]*' /var/ossec/etc/ossec.conf"
    return "$loaded" -notlike "$((Get-FileHash $rulesFile).Hash)*<rule_id>$forwarded"
}

switch ($Command) {
    'up' {
        Initialize-Soc
        $stale = Update-Rules
        $env:BACKFIRE_PROFILE = $Responder
        Invoke-Compose up -d --build --quiet-pull
        if ($stale) { Write-Host 'Restarting Wazuh to load the new rules'; $null = Invoke-Docker restart $manager }
        Wait-Responder
        Write-Host "Wazuh:     https://127.0.0.1:8443  (admin)"
        Write-Host "Backfire:  http://127.0.0.1:8088   (profile: $Responder)"
        Write-Host "Passwords: $envFile"
    }
    'down' { if (Test-Path $envFile) { Invoke-Compose down } }
    'status' { if (Test-Path $envFile) { Invoke-Compose ps -a } else { 'not initialised' } }
    'clean' {
        Invoke-Compose rm -sf responder
        Invoke-Docker volume rm backfire_responder-data
        $password = ((Get-Content $envFile) -match '^INDEXER_PASSWORD=')[0].Split('=', 2)[1]
        $code = Invoke-Docker exec backfire-wazuh.indexer-1 curl -sk -o /dev/null -w '%{http_code}' `
            -u "admin:$password" -X DELETE 'https://localhost:9200/wazuh-alerts-4.x-*'
        if ($code -ne '200') { throw "could not delete the alerts (HTTP $code)" }
        $env:BACKFIRE_PROFILE = $Responder
        Invoke-Compose up -d responder
        Wait-Responder
    }
    'wipe' {
        if (Test-Path $envFile) { Invoke-Compose down -v }
        Remove-Item -Recurse -Force $wazuh, $envFile -ErrorAction SilentlyContinue
    }
}
