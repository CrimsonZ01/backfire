# Stage 1: promote the server to a domain controller. The host power-cycles it afterwards.
param([Parameter(Mandatory)][string]$SafeModePassword)
$ErrorActionPreference = 'Stop'
Start-Transcript C:\backfire\stage1.log
$cfg = Get-Content C:\backfire\domain.json -Raw | ConvertFrom-Json
# Only this role for now: a server that already has a certificate authority cannot be promoted.
$null = Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName $cfg.domain -DomainNetbiosName $cfg.netbios -InstallDns `
    -SafeModeAdministratorPassword (ConvertTo-SecureString $SafeModePassword -AsPlainText -Force) `
    -NoRebootOnCompletion -Force | Out-Null
Stop-Transcript
'stage1 ok' | Set-Content C:\backfire\stage1.done
