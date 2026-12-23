# Runs once inside the new server: fixed address and VMware Tools.
# Everything after this is driven from the host through VMware Tools.
$ErrorActionPreference = 'Stop'
$media = Split-Path $PSScriptRoot
Start-Transcript C:\first-boot.log
$nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
$null = Remove-NetIPAddress -InterfaceIndex $nic.ifIndex -Confirm:$false -ErrorAction SilentlyContinue
$null = New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.10.10.10 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 127.0.0.1
$null = New-Item -ItemType Directory -Force C:\backfire
Copy-Item "$media\backfire\*" C:\backfire -Recurse -Force
$tools = Get-Volume | Where-Object DriveLetter | ForEach-Object { "$($_.DriveLetter):" } |
    Where-Object { Test-Path "$_\VMwareToolsUpgrader.exe" } | Select-Object -First 1
if (-not $tools) { throw 'VMware Tools media not found' }
Start-Process "$tools\setup.exe" -ArgumentList '/S /v"/qn REBOOT=R ADDLOCAL=ALL REMOVE=Hgfs"' -Wait
Stop-Transcript
'ok' | Set-Content C:\backfire\first-boot.done
Restart-Computer -Force
