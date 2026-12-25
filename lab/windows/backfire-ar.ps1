# Runs on the domain controller as SYSTEM.
#   order     started by the Wazuh agent: one JSON line on stdin with verb, kind, target, action id
#   watch     looks at every certificate as soon as it is issued and suspends the forged ones
#   install   keeps "watch" running, now and after every boot
# Last line of defence: whatever the responder says, it refuses protected accounts by SID and
# only revokes certificates that log on as somebody else.
param([ValidateSet('order', 'watch', 'install')][string]$Mode = 'order')
$ErrorActionPreference = 'Stop'
$state = Join-Path $PSScriptRoot '..\..\backfire'
$null = New-Item -ItemType Directory -Force -Path $state

# The agent reads this file and sends each line to Wazuh.
function Write-Line($fields) {
    $fields.time = [DateTime]::UtcNow.ToString('o')
    $line = ($fields | ConvertTo-Json -Compress) + "`n"
    for ($i = 0; ; $i++) {
        try { [IO.File]::AppendAllText((Join-Path $state 'actions.json'), $line); return }
        catch { if ($i -ge 40) { throw }; Start-Sleep -Milliseconds 50 }   # an order and the watch, at once
    }
}
function Write-Result([string]$result, [string]$detail) {
    Write-Line ([ordered]@{
        backfire_action = "$id"; backfire_verb = "$verb"; backfire_kind = "$kind"
        backfire_target = "$target"; backfire_result = $result; backfire_detail = $detail
    })
}

# Plain LDAP instead of the ActiveDirectory module: that one is slow to load and
# fails while its web service is starting, which is minutes after a boot.
function Connect-Directory {
    for ($i = 0; $i -lt 40; $i++) {
        try {
            $dn = [string]([ADSI]'LDAP://localhost/RootDSE').defaultNamingContext
            if ($dn) { return [ADSI]"LDAP://localhost/$dn" }
        } catch { }
        Start-Sleep 3
    }
    throw 'the directory does not answer'
}
function Find-Entry($base, [string]$filter, [string]$scope = 'Subtree') {
    $searcher = New-Object DirectoryServices.DirectorySearcher($base, $filter, @('distinguishedName'), $scope)
    foreach ($found in $searcher.FindAll()) { $found.GetDirectoryEntry() }
}
function Protect-Filter([string]$value) {
    $value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace("`0", '\00')
}
function Get-Sid($entry) { (New-Object Security.Principal.SecurityIdentifier([byte[]]$entry.objectSid[0], 0)).Value }

function Test-Protected($domain, $user) {
    # 500 = built-in Administrator, 501 = Guest, 502 = krbtgt
    if ((Get-Sid $user) -match '-50[012]$') { return $true }
    $group = @(Find-Entry $domain '(&(objectCategory=group)(sAMAccountName=Backfire-Protected))')
    if ($group.Count -ne 1) { throw 'the Backfire-Protected group is missing' }   # refuse rather than guess
    # This matching rule follows nested groups.
    $member = "(memberOf:1.2.840.113556.1.4.1941:=$(Protect-Filter ([string]$group[0].distinguishedName)))"
    return @(Find-Entry $user $member 'Base').Count -gt 0
}

# --- certificates ----------------------------------------------------------
# The authority accepts few connections to its database: release every one at once.
function Close-Com { foreach ($o in $args) { if ($o) { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) } } }
function Get-Authority { (New-Object -ComObject CertificateAuthority.Config).GetConfig(4) }   # 4: the one running here

function Read-Requests([string]$authority, [string[]]$columns, [int]$seek, [int]$number, [int]$disposition) {
    $view = New-Object -ComObject CertificateAuthority.View
    $row = $cell = $null
    try {
        $view.OpenConnection($authority)
        $view.SetResultColumnCount($columns.Count)
        foreach ($c in $columns) { $view.SetResultColumn($view.GetColumnIndex(0, $c)) }
        $view.SetRestriction($view.GetColumnIndex(0, 'RequestID'), $seek, 1, $number)   # 1: ascending
        if ($disposition) { $view.SetRestriction($view.GetColumnIndex(0, 'Request.Disposition'), 1, 0, $disposition) }
        $row = $view.OpenView()
        while ($row.Next() -ge 0) {
            $found = @{}
            $cell = $row.EnumCertViewColumn()
            while ($cell.Next() -ge 0) { $found[$cell.GetName()] = $cell.GetValue(1) }   # 1: base64
            Close-Com $cell; $cell = $null
            $found
        }
    } finally { Close-Com $cell $row $view }
}
function Get-CertRequest([string]$authority, [int]$number) {
    $columns = 'RequestID', 'Request.Disposition', 'Request.RequesterName', 'SerialNumber', 'RawCertificate'
    $found = @(Read-Requests $authority $columns 1 $number)   # 1: equal to
    if (-not $found.Count) { throw 'unknown certificate request' }
    $found[0]
}
function Get-IssuedAfter([string]$authority, [int]$number) {
    foreach ($r in Read-Requests $authority @('RequestID') 16 $number 20) { [int]$r.RequestID }   # 16: greater than, 20: issued
}

function Get-Uses($cert) {
    foreach ($use in $cert.Extensions['2.5.29.37'].EnhancedKeyUsages) { $use.Value }
    $own = $cert.Extensions['1.3.6.1.4.1.311.21.10']   # Microsoft keeps a second list
    if ($own) {
        $list = New-Object -ComObject X509Enrollment.CX509ExtensionMSApplicationPolicies
        $list.InitializeDecode(1, [Convert]::ToBase64String($own.RawData))
        foreach ($policy in $list.Policies) { $policy.ObjectIdentifier.Value }
    }
}
function Get-LogonNames($cert) {
    # Client authentication, smart card, PKINIT and any purpose. An empty list allows everything.
    $logon = '1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.311.20.2.2', '1.3.6.1.5.2.3.4', '2.5.29.37.0'
    $uses = @(Get-Uses $cert)
    if ($uses.Count -and -not @($uses | Where-Object { $_ -in $logon }).Count) { return }
    $san = $cert.Extensions['2.5.29.17']
    if (-not $san) { return }
    $names = New-Object -ComObject X509Enrollment.CX509ExtensionAlternativeNames
    $names.InitializeDecode(1, [Convert]::ToBase64String($san.RawData))
    foreach ($name in $names.AlternativeNames) {
        if ($name.Type -eq 11) { @{ field = 'userPrincipalName'; value = $name.strValue; account = ($name.strValue -split '@')[0] } }
        if ($name.Type -eq 3) { @{ field = 'dNSHostName'; value = $name.strValue; account = ($name.strValue -split '\.')[0] + '$' } }
    }
}
# Read from the certificate itself, not from what the request claimed: the account it logs on
# as, when that is not the one that asked for it. Nothing when the certificate is honest.
function Find-Victim($domain, $request) {
    try {
        $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($request.RawCertificate))
        $names = @(Get-LogonNames $cert)
    } catch { return '(unreadable name)' }   # nobody honest needs one, and suspending it can be undone
    # A requester that no longer exists matches nobody, so its certificate counts as forged.
    $mine = try {
        (New-Object Security.Principal.NTAccount($request.'Request.RequesterName')).Translate([Security.Principal.SecurityIdentifier]).Value
    } catch { '' }
    foreach ($n in $names) {
        $filter = "(|($($n.field)=$(Protect-Filter $n.value))(sAMAccountName=$(Protect-Filter $n.account)))"
        foreach ($owner in @(Find-Entry $domain $filter)) {
            if ((Get-Sid $owner) -ne $mine) { return [string]$owner.sAMAccountName }
        }
    }
}
function Get-Marker($number) { Join-Path $state "cert-$number.undo" }
function Set-Revocation([string]$authority, [string[]]$serials, [int]$reason) {
    $admin = New-Object -ComObject CertificateAuthority.Admin
    $now = [DateTime]::FromOADate(0)   # how these calls write "now" and "the usual period"
    try {
        foreach ($s in $serials) { $admin.RevokeCertificate($authority, $s, $reason, $now) }
        $admin.PublishCRLs($authority, $now, 1)
    } finally { Close-Com $admin }
}
# Reason 6 puts it on hold: the only revocation that can be undone, with -1.
function Suspend-Certificate([string]$authority, $requests) {
    foreach ($r in $requests) { [IO.File]::WriteAllText((Get-Marker $r.RequestID), $r.SerialNumber) }
    Set-Revocation $authority @($requests | ForEach-Object { $_.SerialNumber }) 6
}

# An order from the responder takes seconds to get here, and a person needs fewer to use a
# forged certificate. So this server judges every certificate by itself, in less than a second.
function Watch-Certificates {
    $mark = Join-Path $state 'certificates.last'   # highest request already judged
    $seen = New-Object 'Collections.Generic.HashSet[int]'
    $top = $null
    while ($true) {
        try {
            if ($null -eq $top) {
                $authority = Get-Authority
                $issued = @(Get-IssuedAfter $authority 0)
                # The very first time, what already exists is taken as good. After a stop, whatever
                # was issued meanwhile is judged now.
                $from = if (Test-Path $mark) { [int][IO.File]::ReadAllText($mark) } else { [int]($issued | Measure-Object -Maximum).Maximum }
                foreach ($n in $issued) { if ($n -le $from) { $null = $seen.Add($n) } }
                # Load everything it will need, so that the first real case is not the slow one.
                if ($issued.Count) { $null = Find-Victim (Connect-Directory) (Get-CertRequest $authority $issued[0]) }
                [IO.File]::WriteAllText($mark, "$from")
                $top = $from
                [IO.File]::WriteAllText((Join-Path $state 'watch.ready'), [DateTime]::UtcNow.ToString('o'))
            }
            # A slow request can be issued after a later one, so look back a little.
            $new = @(Get-IssuedAfter $authority ([Math]::Max(0, $top - 50)) | Where-Object { -not $seen.Contains($_) })
            if ($new.Count) {
                $domain = Connect-Directory
                $forged = @(foreach ($n in $new) {
                    $request = Get-CertRequest $authority $n
                    $request.victim = Find-Victim $domain $request
                    if ($request.victim) { $request }
                })
                if ($forged.Count) {
                    Suspend-Certificate $authority $forged
                    foreach ($r in $forged) {
                        Write-Line ([ordered]@{ backfire_revoked = "$($r.RequestID)"; backfire_requester = $r.'Request.RequesterName'; backfire_named = $r.victim })
                    }
                }
                foreach ($n in $new) { $null = $seen.Add($n); $top = [Math]::Max($top, $n) }
                [IO.File]::WriteAllText($mark, "$top")
            }
        } catch { Start-Sleep 1 }   # the authority or the directory are still starting: try again
        Start-Sleep -Milliseconds 100
    }
}
function Install-Watch {
    $name = 'Backfire certificates'
    $ready = Join-Path $state 'watch.ready'
    Stop-ScheduledTask $name -ErrorAction SilentlyContinue
    Remove-Item $ready -ErrorAction SilentlyContinue
    $run = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`" watch"
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -Priority 4
    $null = Register-ScheduledTask $name -Action $run -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings -User SYSTEM -RunLevel Highest -Force
    Start-ScheduledTask $name
    $limit = (Get-Date).AddSeconds(120)
    while (-not (Test-Path $ready)) {
        if ((Get-Date) -gt $limit) { throw 'the certificate watch does not start' }
        Start-Sleep -Milliseconds 500
    }
}

if ($Mode -eq 'watch') { Watch-Certificates; exit }
if ($Mode -eq 'install') { Install-Watch; exit }

$verb = $kind = $target = $id = ''
try {
    $message = [Console]::In.ReadLine() | ConvertFrom-Json
    $verb, $kind, $target, $id = @($message.parameters.extra_args)
    if ($id -notmatch '^\d+$') { throw 'bad action id' }
    if ($verb -notin 'apply', 'revert') { throw 'bad verb' }
    $marker = Join-Path $state "$id.undo"

    switch ($kind) {
        'block_ip' {
            $ip = [Net.IPAddress]::Parse($target).ToString()
            # netsh, not New-NetFirewallRule: the first use of that module after a boot
            # took 50 seconds here. $id is digits only and $ip was parsed above.
            $rule = "name=Backfire-$id"
            $null = netsh.exe advfirewall firewall show rule $rule
            $exists = $LASTEXITCODE -eq 0
            if ($verb -eq 'apply' -and -not $exists) {
                $out = netsh.exe advfirewall firewall add rule $rule dir=in action=block "remoteip=$ip"
                if ($LASTEXITCODE) { throw "netsh: $out" }
            } elseif ($verb -eq 'revert' -and $exists) {
                $out = netsh.exe advfirewall firewall delete rule $rule
                if ($LASTEXITCODE) { throw "netsh: $out" }
            }
        }
        'disable_user' {
            $domain = Connect-Directory
            if ($verb -eq 'apply') {
                $filter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$(Protect-Filter $target)))"
                $user = @(Find-Entry $domain $filter)
                if ($user.Count -ne 1) { throw 'account not found' }
                $user = $user[0]
                if (Test-Protected $domain $user) { throw 'protected account' }
                $flags = [int]$user.userAccountControl[0]
                if (-not ($flags -band 2)) {
                    # Remember only what we change, so revert never enables an account
                    # that somebody else had already disabled.
                    [IO.File]::WriteAllText($marker, (Get-Sid $user))
                    $user.userAccountControl = $flags -bor 2
                    $user.CommitChanges()
                }
            } elseif (Test-Path $marker) {
                $user = [ADSI]"LDAP://localhost/<SID=$([IO.File]::ReadAllText($marker))>"
                $user.userAccountControl = [int]$user.userAccountControl[0] -band (-bnot 2)
                $user.CommitChanges()
                Remove-Item $marker
            }
        }
        'revoke_cert' {
            if ($target -notmatch '^[0-9]{1,9}$') { throw 'bad certificate request' }
            $authority = Get-Authority
            if ($verb -eq 'apply') {
                $request = Get-CertRequest $authority $target
                $disposition = $request.'Request.Disposition'   # 20: issued, 21: already revoked, maybe by the watch
                if ($disposition -eq 20) {
                    if (-not (Find-Victim (Connect-Directory) $request)) { throw 'it does not log on as another account' }
                    Suspend-Certificate $authority $request
                } elseif ($disposition -ne 21) { throw 'no certificate was issued' }
            } elseif (Test-Path (Get-Marker $target)) {
                Set-Revocation $authority @([IO.File]::ReadAllText((Get-Marker $target))) -1
                Remove-Item (Get-Marker $target)
            }
        }
        default { throw 'bad kind' }
    }
    Write-Result $(if ($verb -eq 'apply') { 'applied' } else { 'reverted' }) ''
} catch {
    Write-Result 'refused' "$_"
    exit 1
}
