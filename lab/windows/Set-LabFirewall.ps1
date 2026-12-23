#Requires -RunAsAdministrator
# Lets the isolated lab network (VMnet2) reach Wazuh in Docker, and nothing else.
# Undo with: .\Set-LabFirewall.ps1 -Remove
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$name = 'Backfire-Lab-Wazuh'

# Windows often holds a rule that blocks Docker on public networks, and a block always
# beats an allow. That rule stays; it only stops covering the lab's own addresses.
$everyoneElse = '0.0.0.0-10.10.9.255', '10.10.11.0-255.255.255.255', '::/1', '8000::/1'
$blocks = Get-NetFirewallRule -Direction Inbound -Action Block | Where-Object {
    ($_ | Get-NetFirewallApplicationFilter).Program -like '*\com.docker.backend.exe' -and
    ($_ | Get-NetFirewallPortFilter).Protocol -eq 'TCP'
}
foreach ($rule in $blocks) {
    $rule | Set-NetFirewallRule -RemoteAddress $(if ($Remove) { 'Any' } else { $everyoneElse })
}

Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if (-not $Remove) {
    $null = New-NetFirewallRule -Name $name -DisplayName 'Backfire lab: Wazuh agents' `
        -Direction Inbound -Action Allow -Protocol TCP -LocalPort 1514, 1515 `
        -LocalAddress 10.10.10.1 -RemoteAddress 10.10.10.0/24
}
