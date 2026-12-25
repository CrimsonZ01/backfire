# Checks backfire-ar.ps1 on the real domain controller, with throwaway accounts and certificates.
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$bin = 'C:\Program Files (x86)\ossec-agent\active-response\bin'
$data = 'C:\Program Files (x86)\ossec-agent\backfire'
$report = 'C:\backfire\test-response.txt'
$first = 900000000
$script:n = $first; $script:bad = 0; $script:certs = @()
$lines = New-Object Collections.Generic.List[string]

function Send([string]$verb, [string]$kind, [string]$target, $id) {
    $order = @{ version = 1; command = 'add'; parameters = @{ extra_args = @($verb, $kind, $target, "$id"); alert = @{ } } } | ConvertTo-Json -Compress -Depth 5
    $order | & "$bin\backfire-ar.cmd" | Out-Null
    $last = Get-Content "$data\actions.json" -Tail 1 | ConvertFrom-Json
    if ($last.backfire_action -ne "$id") { return 'no result written' }
    "$($last.backfire_result) $($last.backfire_detail)".Trim()
}
function Check([string]$name, $got, $want) {
    if ("$got" -eq "$want") { $lines.Add("ok    $name") } else { $script:bad++; $lines.Add("FAIL  $name : got '$got', wanted '$want'") }
}
function Next { $script:n++; $script:n }
function Enabled([string]$u) { (Get-ADUser $u).Enabled }
function Rule($id) { @(Get-NetFirewallRule -DisplayName "Backfire-$id" -ErrorAction SilentlyContinue).Count }

$ca = (New-Object -ComObject CertificateAuthority.Config).GetConfig(4)
$work = 'C:\backfire\test-certs'
$watch = 'Backfire certificates'
function New-Cert([string]$template, [string]$names) {
    $null = New-Item -ItemType Directory -Force $work
    $inf = '[Version]', 'Signature="$Windows NT$"', '[NewRequest]', 'Subject="CN=bf.test"', 'KeyLength=2048', 'MachineKeySet=TRUE', 'RequestType=PKCS10', 'Silent=TRUE'
    if ($names) { $inf += '[Extensions]', '2.5.29.17="{text}"', "_continue_=`"$names`"" }
    $inf | Out-File "$work\r.inf" -Encoding ascii
    Remove-Item "$work\r.cer" -ErrorAction SilentlyContinue
    $null = certreq.exe -new -q -f "$work\r.inf" "$work\r.csr"
    $out = certreq.exe -submit -q -f -config $ca -attrib "CertificateTemplate:$template" "$work\r.csr" "$work\r.cer"
    $number = [regex]::Match("$out", 'RequestId: "?(\d+)').Groups[1].Value
    $script:certs += , $number
    @{ number = $number
       cert = $(if (Test-Path "$work\r.cer") { New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$work\r.cer" }) }
}
# What Windows itself thinks of the certificate, with the list the authority publishes.
function Revoked($cert) {
    $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = 'Online'; $chain.ChainPolicy.RevocationFlag = 'ExcludeRoot'
    $null = $chain.Build($cert)
    [bool]@($chain.ChainStatus | Where-Object { "$($_.Status)" -match 'Revoked' }).Count
}

$pw = ConvertTo-SecureString ('T3st!' + [guid]::NewGuid()) -AsPlainText -Force
try {
    foreach ($u in 'bf.on', 'bf.off', 'bf.vip', "bf.o'neil") {
        New-ADUser -Name $u -SamAccountName $u -AccountPassword $pw -Enabled ($u -ne 'bf.off')
    }
    New-ADGroup 'bf.nested' -GroupScope Global
    Add-ADGroupMember 'bf.nested' 'bf.vip'
    Add-ADGroupMember 'Backfire-Protected' 'bf.nested'

    $id = Next
    Check 'disable an account' (Send apply disable_user 'bf.on' $id) 'applied'
    Check '  it is disabled' (Enabled 'bf.on') $false
    Check 'undo' (Send revert disable_user 'bf.on' $id) 'reverted'
    Check '  it is enabled again' (Enabled 'bf.on') $true

    $id = Next
    Check 'account that was already disabled' (Send apply disable_user 'bf.off' $id) 'applied'
    Check '  undo runs' (Send revert disable_user 'bf.off' $id) 'reverted'
    Check '  but does not enable it' (Enabled 'bf.off') $false

    Check 'protected through a nested group' (Send apply disable_user 'bf.vip' (Next)) 'refused protected account'
    Check '  still enabled' (Enabled 'bf.vip') $true
    Check 'built-in administrator' (Send apply disable_user 'Administrator' (Next)) 'refused protected account'
    Check '  still enabled' (Enabled 'Administrator') $true
    Check 'accented administrator' ((Send apply disable_user ('administrat' + [char]0xF6 + 'r') (Next)) -match '^refused') $true
    Check '  still enabled' (Enabled 'Administrator') $true

    $id = Next
    Check 'name with a quote' (Send apply disable_user "bf.o'neil" $id) 'applied'
    Check '  it is disabled' (Enabled "bf.o'neil") $false
    Check 'filter injection' (Send apply disable_user 'x)(sAMAccountName=bf.on' (Next)) 'refused account not found'
    Check '  nobody was disabled' (Enabled 'bf.on') $true
    Check 'wildcard is not a name' (Send apply disable_user '*' (Next)) 'refused account not found'
    Check 'unknown account' (Send apply disable_user 'nobody.here' (Next)) 'refused account not found'

    $id = Next
    Check 'block an address' (Send apply block_ip '10.10.10.250' $id) 'applied'
    Check '  the rule exists' (Rule $id) 1
    $r = Get-NetFirewallRule -DisplayName "Backfire-$id"
    Check '  it blocks that address, inbound' "$($r.Direction) $($r.Action) $($r.Enabled) $(($r | Get-NetFirewallAddressFilter).RemoteAddress)" 'Inbound Block True 10.10.10.250'
    Check 'the same order twice' (Send apply block_ip '10.10.10.250' $id) 'applied'
    Check '  still one rule' (Rule $id) 1
    Check 'unblock' (Send revert block_ip '10.10.10.250' $id) 'reverted'
    Check '  the rule is gone' (Rule $id) 0
    $id = Next
    Check 'something that is not an address' ((Send apply block_ip 'Any' $id) -match '^refused') $true
    Check '  no rule' (Rule $id) 0

    # First the orders on their own: the watch would get there before them.
    Stop-ScheduledTask $watch
    $id = Next
    $forged = New-Cert 'BackfireVPN' 'upn=bf.on&'
    Check 'certificate in another name' (Revoked $forged.cert) $false
    Check '  revoke it' (Send apply revoke_cert $forged.number $id) 'applied'
    Check '  Windows sees it revoked' (Revoked $forged.cert) $true
    Check '  the same order twice' (Send apply revoke_cert $forged.number $id) 'applied'
    Check '  undo' (Send revert revoke_cert $forged.number $id) 'reverted'
    Check '  it is valid again' (Revoked $forged.cert) $false
    $computer = New-Cert 'BackfireVPN' 'upn=Administrator&dns=dc01.corp.lab&'
    Check 'own name first, a computer after' (Send apply revoke_cert $computer.number (Next)) 'applied'
    Check '  Windows sees it revoked' (Revoked $computer.cert) $true
    $id = Next
    $held = New-Cert 'BackfireVPN' 'upn=bf.on&'
    (New-Object -ComObject CertificateAuthority.Admin).RevokeCertificate($ca, $held.cert.SerialNumber, 6, [DateTime]::FromOADate(0))
    Check 'certificate somebody had already revoked' (Send apply revoke_cert $held.number $id) 'applied'
    Check '  undo runs' (Send revert revoke_cert $held.number $id) 'reverted'
    certutil.exe -crl | Out-Null
    Check '  but does not give it back' (Revoked $held.cert) $true
    $harmless = 'refused it does not log on as another account'
    $own = New-Cert 'User' ''
    Check 'certificate in the own name' (Send apply revoke_cert $own.number (Next)) $harmless
    Check '  still valid' (Revoked $own.cert) $false
    Check 'web server certificate' (Send apply revoke_cert (New-Cert 'WebServer' 'dns=dc01.corp.lab&').number (Next)) $harmless
    $kdc = (certutil.exe -view -restrict 'RequesterName=CORP\DC01$,Disposition=20' -out RequestID csv | Select-Object -Last 1) -replace '\D'
    Check 'the certificate of the controller' (Send apply revoke_cert $kdc (Next)) $harmless
    Check 'a request that was turned down' (Send apply revoke_cert (New-Cert 'NoSuchTemplate' '').number (Next)) 'refused no certificate was issued'
    Check 'unknown request' (Send apply revoke_cert '99999999' (Next)) 'refused unknown certificate request'
    Check 'something that is not a number' (Send apply revoke_cert '1;calc' (Next)) 'refused bad certificate request'

    # Now the watch: nobody orders anything. The forged one above is still valid after its undo.
    & "$bin\backfire-ar.ps1" install
    Start-Sleep 2
    Check 'watch: issued while it was stopped' (Revoked $forged.cert) $true
    Check '  the honest one is left alone' (Revoked $own.cert) $false
    $quick = New-Cert 'BackfireVPN' 'upn=bf.on&'
    Start-Sleep 1
    Check 'watch: a new forged certificate' (Revoked $quick.cert) $true
    $said = Get-Content "$data\actions.json" -Tail 1 | ConvertFrom-Json
    Check '  it tells the SOC' "$($said.backfire_revoked) $($said.backfire_named)" "$($quick.number) bf.on"
    $id = Next
    Check '  the late order agrees' (Send apply revoke_cert $quick.number $id) 'applied'
    Check '  a person can undo it' (Send revert revoke_cert $quick.number $id) 'reverted'
    Start-Sleep 1
    Check '  and the watch respects that' (Revoked $quick.cert) $false
    $honest = New-Cert 'User' ''
    Start-Sleep 1
    Check 'watch: a certificate in the own name' (Revoked $honest.cert) $false

    Check 'unknown action' (Send apply format_disk 'C' (Next)) 'refused bad kind'
} catch {
    $script:bad++; $lines.Add("FAIL  stopped: $_ at line $($_.InvocationInfo.ScriptLineNumber)")
} finally {
    Get-ADUser -Filter "sAMAccountName -like 'bf.*'" | Remove-ADUser -Confirm:$false
    Get-ADGroup -Filter "sAMAccountName -eq 'bf.nested'" | Remove-ADGroup -Confirm:$false
    foreach ($c in Get-ChildItem Cert:\LocalMachine\REQUEST | Where-Object Subject -eq 'CN=bf.test') {
        Remove-Item -Path "Cert:\LocalMachine\REQUEST\$($c.Thumbprint)" -DeleteKey
    }
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    $script:certs | ForEach-Object { Remove-Item "$data\cert-$_.undo" -ErrorAction SilentlyContinue }
    $first..$script:n | ForEach-Object {
        Get-NetFirewallRule -DisplayName "Backfire-$_" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Remove-Item "$data\$_.undo" -ErrorAction SilentlyContinue
    }
    $lines.Add("$(@($lines | Where-Object { $_ -like 'ok*' }).Count) ok, $script:bad failed")
    [IO.File]::WriteAllLines($report, $lines)
}
