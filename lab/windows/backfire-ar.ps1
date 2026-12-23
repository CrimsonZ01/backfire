# Runs on the domain controller as SYSTEM, started by the Wazuh agent.
# Input: one JSON line on stdin. Arguments: verb, kind, target, action id.
# Last line of defence: it refuses protected accounts by SID, whatever the responder says.
$ErrorActionPreference = 'Stop'
$state = Join-Path $PSScriptRoot '..\..\backfire'
$null = New-Item -ItemType Directory -Force -Path $state

function Write-Result([string]$result, [string]$detail) {
    $line = [ordered]@{
        backfire_action = "$id"; backfire_verb = "$verb"; backfire_kind = "$kind"
        backfire_target = "$target"; backfire_result = $result; backfire_detail = $detail
        time = [DateTime]::UtcNow.ToString('o')
    } | ConvertTo-Json -Compress
    [IO.File]::AppendAllText((Join-Path $state 'actions.json'), $line + "`n")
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
        default { throw 'bad kind' }
    }
    Write-Result $(if ($verb -eq 'apply') { 'applied' } else { 'reverted' }) ''
} catch {
    Write-Result 'refused' "$_"
    exit 1
}
