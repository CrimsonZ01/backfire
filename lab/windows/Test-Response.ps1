# Checks backfire-ar.ps1 on the real domain controller, with throwaway accounts.
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$bin = 'C:\Program Files (x86)\ossec-agent\active-response\bin'
$data = 'C:\Program Files (x86)\ossec-agent\backfire'
$report = 'C:\backfire\test-response.txt'
$first = 900000000
$script:n = $first; $script:bad = 0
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
    Check 'unknown action' (Send apply format_disk 'C' (Next)) 'refused bad kind'
} catch {
    $script:bad++; $lines.Add("FAIL  stopped: $_ at line $($_.InvocationInfo.ScriptLineNumber)")
} finally {
    Get-ADUser -Filter "sAMAccountName -like 'bf.*'" | Remove-ADUser -Confirm:$false
    Get-ADGroup -Filter "sAMAccountName -eq 'bf.nested'" | Remove-ADGroup -Confirm:$false
    $first..$script:n | ForEach-Object {
        Get-NetFirewallRule -DisplayName "Backfire-$_" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Remove-Item "$data\$_.undo" -ErrorAction SilentlyContinue
    }
    $lines.Add("$(@($lines | Where-Object { $_ -like 'ok*' }).Count) ok, $script:bad failed")
    [IO.File]::WriteAllLines($report, $lines)
}
