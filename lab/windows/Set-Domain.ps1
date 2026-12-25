# Stage 2: users, deliberate flaws, certificate authority, auditing and the Wazuh agent.
# Safe to re-run.
$ErrorActionPreference = 'Stop'
Start-Transcript C:\backfire\stage2.log -Force
Import-Module ActiveDirectory
$cfg = Get-Content C:\backfire\domain.json -Raw | ConvertFrom-Json
$root = Get-ADDomain
$dn = $root.DistinguishedName
$configNC = (Get-ADRootDSE).configurationNamingContext

function Invoke-Native([string]$file) {
    # PowerShell 5.1 turns redirected stderr into errors; the exit code is what counts.
    $ErrorActionPreference = 'Continue'
    $out = & $file @args 2>&1
    if ($LASTEXITCODE) { throw "$file $args -> $LASTEXITCODE $out" }
}
function New-RandomPassword {
    $b = New-Object byte[] 24
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    [Convert]::ToBase64String($b) + 'aA1!'
}

# --- users -----------------------------------------------------------------
if (-not (Get-ADOrganizationalUnit -Filter "Name -eq 'Lab'")) { New-ADOrganizationalUnit Lab -Path $dn }
if (-not (Get-ADGroup -Filter "Name -eq 'Backfire-Protected'")) {
    New-ADGroup 'Backfire-Protected' -GroupScope Global -Path "OU=Lab,$dn" `
        -Description 'Accounts the automated response must never disable'
}
foreach ($u in $cfg.users) {
    $password = if ($u.password) { $u.password } else { New-RandomPassword }
    if (-not (Get-ADUser -Filter "sAMAccountName -eq '$($u.name)'")) {
        New-ADUser -Name $u.name -SamAccountName $u.name -UserPrincipalName "$($u.name)@$($cfg.domain)" `
            -Path "OU=Lab,$dn" -Enabled $true -PasswordNeverExpires $true `
            -AccountPassword (ConvertTo-SecureString $password -AsPlainText -Force)
    }
    if ($u.spn) { Set-ADUser $u.name -ServicePrincipalNames @{Add = $u.spn } }
    if ($u.protected) { Add-ADGroupMember 'Backfire-Protected' $u.name }
}
Set-ADAccountControl legacy_app -DoesNotRequirePreAuth $true
foreach ($right in 'Replicating Directory Changes', 'Replicating Directory Changes All') {
    Invoke-Native dsacls.exe $dn /G "$($cfg.netbios)\svc_backup:CA;$right"
}

# --- certificate authority with an ESC1 template ---------------------------
if (-not (Get-Service CertSvc -ErrorAction SilentlyContinue)) {
    $null = Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools
}
if (-not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\Backfire-CA')) {
    $null = Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -CACommonName 'Backfire-CA' `
        -KeyLength 2048 -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 5 -Force
}
$pki = "CN=Public Key Services,CN=Services,$configNC"
$name = 'BackfireVPN'
if (-not (Get-ADObject -SearchBase "CN=Certificate Templates,$pki" -Filter "Name -eq '$name'")) {
    $user = Get-ADObject "CN=User,CN=Certificate Templates,$pki" -Properties *
    $forestOid = (Get-ADObject "CN=OID,$pki" -Properties 'msPKI-Cert-Template-OID').'msPKI-Cert-Template-OID'
    $n1, $n2 = (Get-Random -Minimum 1000000 -Maximum 99999999), (Get-Random -Minimum 1000000 -Maximum 99999999)
    $oid = "$forestOid.$n1.$n2"
    New-ADObject -Type 'msPKI-Enterprise-Oid' -Path "CN=OID,$pki" -Name "$n2.$('{0:X32}' -f $n1)" -OtherAttributes @{
        displayName = $name; flags = 1; 'msPKI-Cert-Template-OID' = $oid
    }
    New-ADObject -Type pKICertificateTemplate -Path "CN=Certificate Templates,$pki" -Name $name -OtherAttributes @{
        displayName = $name; flags = 131642; revision = 100; pKIDefaultKeySpec = 1; pKIMaxIssuingDepth = 0
        pKICriticalExtensions = '2.5.29.15'; pKIExtendedKeyUsage = '1.3.6.1.5.5.7.3.2'
        pKIDefaultCSPs = '1,Microsoft RSA SChannel Cryptographic Provider'
        pKIKeyUsage = [byte[]]$user.pKIKeyUsage
        pKIExpirationPeriod = [byte[]]$user.pKIExpirationPeriod
        pKIOverlapPeriod = [byte[]]$user.pKIOverlapPeriod
        'msPKI-Certificate-Name-Flag' = 1    # the flaw: the requester chooses the subject
        'msPKI-Enrollment-Flag' = 0; 'msPKI-Private-Key-Flag' = 16842768; 'msPKI-RA-Signature' = 0
        'msPKI-Minimal-Key-Size' = 2048; 'msPKI-Template-Schema-Version' = 2
        'msPKI-Template-Minor-Revision' = 1; 'msPKI-Cert-Template-OID' = $oid
        'msPKI-Certificate-Application-Policy' = '1.3.6.1.5.5.7.3.2'
    }
}
# ... and every domain user may enrol.
Invoke-Native dsacls.exe "CN=$name,CN=Certificate Templates,$pki" /G "$($cfg.netbios)\Domain Users:GR" "$($cfg.netbios)\Domain Users:CA;Enroll"
function Wait-Authority {
    # "Running" comes before the service answers requests.
    for ($i = 0; $i -lt 40; $i++) { try { return @(Get-CATemplate) } catch { Start-Sleep 2 } }
    throw 'the certificate authority does not answer'
}
Start-Service CertSvc
$null = Wait-Authority
# Published in the directory: Add-CATemplate checks a cache that does not know new templates yet.
$service = "CN=Backfire-CA,CN=Enrollment Services,$pki"
if ($name -notin (Get-ADObject $service -Properties certificateTemplates).certificateTemplates) {
    Set-ADObject $service -Add @{ certificateTemplates = $name }
}
Invoke-Native certutil.exe -setreg 'CA\AuditFilter' 127
# There is no internet here. Without this, the authority looks for a Microsoft site before
# issuing and waits ten seconds for the answer, more than many clients do.
Set-DnsServerRecursion -Enable $false
Restart-Service CertSvc
$null = Wait-Authority
Invoke-Native certutil.exe -pulse      # the controller needs its own certificate for PKINIT

# --- auditing: Windows does not log most of this by default ----------------
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' SCENoApplyLegacyAuditPolicy 1 -Type DWord
# GUIDs instead of names, so it also works on a non-English server.
$audit = [ordered]@{
    'Kerberos Authentication Service'    = '{0CCE9242-69AE-11D9-BED3-505054503030}'
    'Kerberos Service Ticket Operations' = '{0CCE9240-69AE-11D9-BED3-505054503030}'
    'Logon'                              = '{0CCE9215-69AE-11D9-BED3-505054503030}'
    'Credential Validation'              = '{0CCE923F-69AE-11D9-BED3-505054503030}'
    'Directory Service Access'           = '{0CCE923B-69AE-11D9-BED3-505054503030}'
    'User Account Management'            = '{0CCE9235-69AE-11D9-BED3-505054503030}'
    'Certification Services'             = '{0CCE9221-69AE-11D9-BED3-505054503030}'
}
foreach ($guid in $audit.Values) { Invoke-Native auditpol.exe /set "/subcategory:$guid" /success:enable /failure:enable }
Invoke-Native wevtutil.exe sl Security /ms:268435456

# --- Wazuh agent and the response script -----------------------------------
$agent = 'C:\Program Files (x86)\ossec-agent'
if (-not (Test-Path "$agent\wazuh-agent.exe")) {
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList `
        '/i C:\backfire\wazuh-agent.msi /qn WAZUH_MANAGER=10.10.10.1 WAZUH_REGISTRATION_SERVER=10.10.10.1 WAZUH_AGENT_NAME=DC01'
    if ($p.ExitCode) { throw "agent install failed: $($p.ExitCode)" }
}
Copy-Item C:\backfire\backfire-ar.* "$agent\active-response\bin" -Force
$null = New-Item -ItemType Directory -Force "$agent\backfire"
# It must exist before the agent starts, or the first result is never read.
if (-not (Test-Path "$agent\backfire\actions.json")) { $null = New-Item -ItemType File "$agent\backfire\actions.json" }
$conf = [IO.File]::ReadAllText("$agent\ossec.conf")
if ($conf -notmatch 'backfire\\actions\.json') {
    $conf += "`n<ossec_config>`n  <localfile>`n    <location>$agent\backfire\actions.json</location>`n    <log_format>json</log_format>`n  </localfile>`n</ossec_config>`n"
    [IO.File]::WriteAllText("$agent\ossec.conf", $conf)
}
Set-Service WazuhSvc -StartupType Automatic
& "$agent\active-response\bin\backfire-ar.ps1" install
Restart-Service WazuhSvc
Stop-Transcript
'stage2 ok' | Set-Content C:\backfire\stage2.done
