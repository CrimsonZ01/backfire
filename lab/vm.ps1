# Backfire virtual machines (VMware Workstation).
#   .\vm.ps1 build -ServerIso ... -KaliArchive ... -AgentMsi ...   creates everything once
#   .\vm.ps1 configure  apply the domain scripts again to an existing server
#   .\vm.ps1 test       check the response script on the real server
#   .\vm.ps1 start | stop | status
#   .\vm.ps1 seal      take the clean snapshot (machines must be off)
#   .\vm.ps1 reset     both machines back to the clean snapshot
param(
    [Parameter(Mandatory, Position = 0)][ValidateSet('build', 'configure', 'test', 'start', 'stop', 'seal', 'reset', 'status')][string]$Command,
    [string]$Folder = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Virtual Machines\backfire'),
    [string]$ServerIso, [string]$KaliArchive, [string]$AgentMsi,
    [string]$Network = 'VMnet2'
)
$ErrorActionPreference = 'Stop'
$vmware = 'C:\Program Files (x86)\VMware\VMware Workstation'
$utf8 = New-Object Text.UTF8Encoding $false
$dcDir = Join-Path $Folder 'dc'
$dcVmx = Join-Path $dcDir 'dc01.vmx'
$secretFile = Join-Path $PSScriptRoot 'secrets.json'
$snapshot = 'clean'

function Invoke-Vmrun {
    # PowerShell 5.1 turns redirected stderr into errors; the exit code is what counts.
    $ErrorActionPreference = 'Continue'
    $out = & "$vmware\vmrun.exe" -T ws @args 2>&1
    if ($LASTEXITCODE) { throw "vmrun $(@($args | Where-Object { $_ -cmatch '^[a-z]+[A-Za-z]*$' })[0]) -> $out" }
    $out
}
function Get-KaliVmx { (Get-ChildItem (Join-Path $Folder 'kali') -Recurse -Filter *.vmx | Select-Object -First 1).FullName }
function Test-Running([string]$vmx) { @(Invoke-Vmrun list) -contains $vmx }
function Wait-Until([string]$what, [int]$seconds, [scriptblock]$check) {
    $limit = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $limit) {
        try { if (& $check) { return } } catch { }
        Start-Sleep 5
    }
    throw "timed out waiting for: $what"
}
function Invoke-Dc([string]$user, [string]$command) {
    $password = (Get-Content $secretFile -Raw | ConvertFrom-Json).administrator
    Invoke-Vmrun -gu $user -gp $password runProgramInGuest $dcVmx `
        'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' '-NoProfile' '-ExecutionPolicy' 'Bypass' '-Command' $command
}

function Test-Directory {
    $client = New-Object Net.Sockets.TcpClient
    try { $client.ConnectAsync('10.10.10.10', 9389).Wait(1000) } catch { $false } finally { $client.Dispose() }
}
function Start-Dc {
    # Next to Hyper-V, VMware sometimes leaves the server frozen while it boots, using
    # almost no CPU and never finishing. It is random, and a hard reset clears it.
    if (-not (Test-Running $dcVmx)) { $null = Invoke-Vmrun start $dcVmx nogui }
    foreach ($attempt in 1..8) {
        $limit = (Get-Date).AddSeconds(150)
        while ((Get-Date) -lt $limit) { if (Test-Directory) { return }; Start-Sleep 2 }
        if ($attempt -lt 8) {
            Write-Host "DC01 froze while booting; hard reset ($attempt)"
            $null = Invoke-Vmrun reset $dcVmx hard
        }
    }
    throw 'DC01 does not finish booting'
}

function Start-Kali {
    # Now and then one of Kali's own start-up helpers crashes and its disk stays read-only:
    # no desktop and nothing can be saved. It is random, and a restart clears it.
    $kali = Get-KaliVmx
    if (-not (Test-Running $kali)) { $null = Invoke-Vmrun start $kali nogui }
    foreach ($attempt in 1..4) {
        Wait-Until 'Kali' 120 { $null = Invoke-Vmrun -gu kali -gp kali runProgramInGuest $kali /bin/true; $true }
        try { $null = Invoke-Vmrun -gu kali -gp kali runProgramInGuest $kali /usr/bin/test -w /home/kali; return } catch { }
        if ($attempt -lt 4) {
            Write-Host "Kali started with a read-only disk; hard reset ($attempt)"
            $null = Invoke-Vmrun reset $kali hard
        }
    }
    throw 'Kali does not start properly'
}

# The snapshot keeps the response script of the day it was taken: bring the current one, and
# start its watch over the certificates.
function Update-Response {
    $password = (Get-Content $secretFile -Raw | ConvertFrom-Json).administrator
    Wait-Until 'VMware Tools' 120 {
        foreach ($f in 'backfire-ar.cmd', 'backfire-ar.ps1') {
            $null = Invoke-Vmrun -gu Administrator -gp $password copyFileFromHostToGuest $dcVmx "$PSScriptRoot\windows\$f" "C:\Program Files (x86)\ossec-agent\active-response\bin\$f"
        }
        $true
    }
    $null = Invoke-Dc 'Administrator' "& 'C:\Program Files (x86)\ossec-agent\active-response\bin\backfire-ar.ps1' install"
    $null = Invoke-Dc 'Administrator' 'Set-DnsServerRecursion -Enable $false'   # see Set-Domain.ps1
}

function Invoke-Stage([string]$user, [string]$command, [string]$log) {
    try { $null = Invoke-Dc $user $command } catch {
        $copy = Join-Path $dcDir $log
        $password = (Get-Content $secretFile -Raw | ConvertFrom-Json).administrator
        $null = Invoke-Vmrun -gu $user -gp $password copyFileFromGuestToHost $dcVmx "C:\backfire\$log" $copy
        $detail = Get-Content $copy | Where-Object { $_ -match 'TerminatingError|^At |-> -?\d' } | Select-Object -Last 4
        throw "failed inside the server (full log: $copy)`n$($detail -join "`n")"
    }
}

function New-Dc {
    foreach ($f in $ServerIso, $AgentMsi) { if (-not $f -or -not (Test-Path $f)) { throw "missing file: $f" } }
    if (Test-Path $dcVmx) { throw "$dcVmx already exists; delete the VM first" }
    if (-not (Test-Path $secretFile)) {
        $b = New-Object byte[] 12
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($b); $rng.Dispose()
        $secret = 'Bf-' + (($b | ForEach-Object { $_.ToString('x2') }) -join '')
        [IO.File]::WriteAllText($secretFile, (@{ administrator = $secret } | ConvertTo-Json), $utf8)
    }
    $password = (Get-Content $secretFile -Raw | ConvertFrom-Json).administrator

    # Second CD: answer file at the root, our scripts in \backfire.
    $media = Join-Path $dcDir 'media'
    $null = New-Item -ItemType Directory -Force "$media\backfire"
    $answers = [IO.File]::ReadAllText("$PSScriptRoot\windows\autounattend.xml").Replace('@@ADMIN_PASSWORD@@', $password)
    [IO.File]::WriteAllText("$media\autounattend.xml", $answers, $utf8)
    Copy-Item "$PSScriptRoot\windows\*" "$media\backfire" -Exclude autounattend.xml, Set-LabFirewall.ps1
    Copy-Item $AgentMsi "$media\backfire\wazuh-agent.msi"
    & "$vmware\mkisofs.exe" -quiet -J -r -V BACKFIRE -o "$dcDir\media.iso" $media
    if ($LASTEXITCODE) { throw 'mkisofs failed' }
    Remove-Item $media -Recurse

    & "$vmware\vmware-vdiskmanager.exe" -c -s 40GB -a lsilogic -t 0 "$dcDir\dc01.vmdk" | Out-Null
    if ($LASTEXITCODE) { throw 'disk creation failed' }
    $vmx = [ordered]@{
        '.encoding' = 'UTF-8'; 'config.version' = '8'; 'virtualHW.version' = '19'; 'displayName' = 'Backfire-DC01'
        'guestOS' = 'windows2019srvNext-64'; 'firmware' = 'bios'; 'numvcpus' = '2'; 'memsize' = '3072'
        'pciBridge0.present' = 'TRUE'; 'pciBridge4.present' = 'TRUE'; 'pciBridge4.virtualDev' = 'pcieRootPort'
        'pciBridge4.functions' = '8'; 'vmci0.present' = 'TRUE'
        'scsi0.present' = 'TRUE'; 'scsi0.virtualDev' = 'lsisas1068'
        'scsi0:0.present' = 'TRUE'; 'scsi0:0.fileName' = 'dc01.vmdk'
        'sata0.present' = 'TRUE'
        'sata0:0.present' = 'TRUE'; 'sata0:0.deviceType' = 'cdrom-image'; 'sata0:0.fileName' = $ServerIso
        'sata0:1.present' = 'TRUE'; 'sata0:1.deviceType' = 'cdrom-image'; 'sata0:1.fileName' = "$dcDir\media.iso"
        'sata0:2.present' = 'TRUE'; 'sata0:2.deviceType' = 'cdrom-image'; 'sata0:2.fileName' = "$vmware\windows.iso"
        'ethernet0.present' = 'TRUE'; 'ethernet0.virtualDev' = 'e1000e'; 'ethernet0.addressType' = 'generated'
        'ethernet0.connectionType' = 'custom'; 'ethernet0.vnet' = $Network
        'floppy0.present' = 'FALSE'; 'sound.present' = 'FALSE'; 'usb.present' = 'FALSE'
        'tools.syncTime' = 'TRUE'; 'rtc.diffFromUTC' = '0'   # otherwise the server lives in the host's time zone
        'uuid.action' = 'create'; 'msg.autoAnswer' = 'TRUE'
    }
    [IO.File]::WriteAllLines($dcVmx, [string[]]($vmx.GetEnumerator() | ForEach-Object { '{0} = "{1}"' -f $_.Key, $_.Value }), $utf8)

    Write-Host 'Installing Windows Server (unattended)...'
    $null = Invoke-Vmrun start $dcVmx nogui
    Wait-Until 'Windows and VMware Tools' 2400 {
        # Ready means: first-boot finished and the reboot it asked for already happened.
        $null = Invoke-Dc 'Administrator' '$done = Get-Item C:\backfire\first-boot.done -ErrorAction Stop; if ((Get-CimInstance Win32_OperatingSystem).LastBootUpTime -lt $done.LastWriteTime) { exit 1 }'
        $true
    }
}

function Set-Dc {
    # Fresh copies, so a fixed script can be applied to a machine that already exists.
    $password = (Get-Content $secretFile -Raw | ConvertFrom-Json).administrator
    # Files that came from the CD are read-only.
    $null = Invoke-Dc 'Administrator' 'attrib -R C:\backfire\*'
    foreach ($f in 'New-Domain.ps1', 'Set-Domain.ps1', 'domain.json', 'backfire-ar.cmd', 'backfire-ar.ps1') {
        $null = Invoke-Vmrun -gu Administrator -gp $password copyFileFromHostToGuest $dcVmx "$PSScriptRoot\windows\$f" "C:\backfire\$f"
    }
    $isDomain = try { $null = Invoke-Dc 'Administrator' 'if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ne 5) { exit 1 }'; $true } catch { $false }
    if (-not $isDomain) {
        Write-Host 'Creating the domain...'
        Invoke-Stage 'Administrator' "C:\backfire\New-Domain.ps1 -SafeModePassword '$password'" 'stage1.log'
        # Power cycle instead of a warm reboot: next to Hyper-V, VMware can leave the
        # server almost frozen after a warm one.
        $null = Invoke-Vmrun stop $dcVmx soft
        Start-Dc
    }
    Wait-Until 'the domain' 900 { $null = Invoke-Dc 'CORP\Administrator' '$ErrorActionPreference = "Stop"; $null = Get-ADDomain; $null = Get-ADUser krbtgt'; $true }
    Write-Host 'Configuring users, certificates, auditing and the agent...'
    Invoke-Stage 'CORP\Administrator' 'C:\backfire\Set-Domain.ps1' 'stage2.log'
}

switch ($Command) {
    'build' {
        $null = New-Item -ItemType Directory -Force $dcDir
        $null = & "$PSScriptRoot\kali\New-KaliVm.ps1" -Archive $KaliArchive -Destination (Join-Path $Folder 'kali') -Network $Network
        New-Dc
        Set-Dc
        Write-Host 'Done.'
    }
    'configure' { Set-Dc }
    'test' {
        Update-Response
        $password = (Get-Content $secretFile -Raw | ConvertFrom-Json).administrator
        $user = 'CORP\Administrator'; $out = Join-Path $dcDir 'test-response.txt'
        $null = Invoke-Vmrun -gu $user -gp $password copyFileFromHostToGuest $dcVmx "$PSScriptRoot\windows\Test-Response.ps1" 'C:\backfire\Test-Response.ps1'
        $null = Invoke-Dc $user 'C:\backfire\Test-Response.ps1'
        $null = Invoke-Vmrun -gu $user -gp $password copyFileFromGuestToHost $dcVmx 'C:\backfire\test-response.txt' $out
        Get-Content $out
    }
    'start' {
        Start-Dc
        Update-Response
        Start-Kali
    }
    'stop' { foreach ($v in (Get-KaliVmx), $dcVmx) { if (Test-Running $v) { $null = Invoke-Vmrun stop $v soft } } }
    'seal' {
        foreach ($v in $dcVmx, (Get-KaliVmx)) {
            if (Test-Running $v) { throw "$v is running" }
            if (@(Invoke-Vmrun listSnapshots $v) -contains $snapshot) { throw "$v already has a '$snapshot' snapshot" }
        }
        foreach ($v in $dcVmx, (Get-KaliVmx)) { $null = Invoke-Vmrun snapshot $v $snapshot }
    }
    'reset' {
        $kali = Get-KaliVmx
        foreach ($v in $dcVmx, $kali) { $null = Invoke-Vmrun revertToSnapshot $v $snapshot }
        Start-Dc
        Update-Response
        Start-Kali
    }
    'status' { Invoke-Vmrun list }
}
