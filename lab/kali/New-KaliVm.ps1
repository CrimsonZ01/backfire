# Prepares the attacker VM from the official Kali VMware archive. Safe to re-run.
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$Destination,
    [int]$MemoryMB = 1536,
    [string]$Network = 'VMnet2'
)
$ErrorActionPreference = 'Stop'
$vmware = 'C:\Program Files (x86)\VMware\VMware Workstation'
$null = New-Item -ItemType Directory -Force -Path $Destination
$vmx = Get-ChildItem $Destination -Recurse -Filter *.vmx | Select-Object -First 1
if (-not $vmx) {
    # Windows' tar cannot read LZMA; VMware ships its own 7-Zip.
    & "$vmware\7za.exe" x -y "-o$Destination" $Archive | Out-Null
    if ($LASTEXITCODE) { throw "extraction failed ($LASTEXITCODE)" }
    $vmx = Get-ChildItem $Destination -Recurse -Filter *.vmx | Select-Object -First 1
}
if ((& "$vmware\vmrun.exe" -T ws list) -contains $vmx.FullName) { throw 'stop the VM first' }

$settings = [ordered]@{
    'displayName' = 'Backfire-KALI'; 'memsize' = "$MemoryMB"; 'numvcpus' = '2'
    'ethernet0.connectionType' = 'custom'; 'ethernet0.vnet' = $Network
    'sound.present' = 'FALSE'; 'usb.vbluetooth.startConnected' = 'FALSE'
    'uuid.action' = 'create'; 'msg.autoAnswer' = 'TRUE'
}
$lines = [IO.File]::ReadAllLines($vmx.FullName) | Where-Object {
    ($_ -split '=', 2)[0].Trim() -notin $settings.Keys
}
$lines += $settings.GetEnumerator() | ForEach-Object { '{0} = "{1}"' -f $_.Key, $_.Value }
[IO.File]::WriteAllLines($vmx.FullName, [string[]]$lines, (New-Object Text.UTF8Encoding $false))
$vmx.FullName
