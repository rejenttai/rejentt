param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Capture', 'Verify')]
    [string]$Action
)

$ErrorActionPreference = 'Stop'
$stateDir = Join-Path $env:RUNNER_TEMP 'rejentt-native-mxc-host-state'
$testRoot = Join-Path $env:RUNNER_TEMP 'rejentt-native-mxc-sandbox'

function Get-WfpPolicyFingerprint {
    param([Parameter(Mandatory)][string]$Path)

    $raw = Get-Content -LiteralPath $Path -Raw
    if ($raw -notmatch '<\s*(providers|filters)\b') {
        throw 'WFP policy inventory did not contain provider or filter objects'
    }
    # netsh assigns fresh filter IDs whenever it renders the same host state.
    # Keep every other byte in the WFP inventory so changed providers, rules,
    # callouts, contexts, layers, conditions, and actions still change the hash.
    $canonical = [System.Text.RegularExpressions.Regex]::Replace(
        $raw,
        '(?is)<(filterId|runtimeId)\b[^>]*>.*?</\1\s*>',
        ''
    ) -replace "`r`n?", "`n"
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        return [Convert]::ToHexString($sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($canonical)))
    } finally {
        $sha256.Dispose()
    }
}

function Save-WindowsHostState {
    param([Parameter(Mandatory)][ValidateSet('before', 'after')][string]$Suffix)

    Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' |
        Select-Object Name, SID, AccountType, Disabled, Lockout |
        Sort-Object Name | ConvertTo-Json -Compress |
        Set-Content -LiteralPath (Join-Path $stateDir "accounts-$Suffix.json") -Encoding utf8
    Get-Acl -LiteralPath $env:RUNNER_TEMP |
        Select-Object Owner, Group, Sddl | ConvertTo-Json -Compress |
        Set-Content -LiteralPath (Join-Path $stateDir "temp-acl-$Suffix.json") -Encoding utf8
    Get-NetFirewallProfile |
        Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, AllowInboundRules, AllowLocalFirewallRules, AllowLocalIPsecRules, NotifyOnListen, LogFileName, LogMaxSizeKilobytes, LogAllowed, LogBlocked |
        Sort-Object Name | ConvertTo-Json -Compress |
        Set-Content -LiteralPath (Join-Path $stateDir "firewall-profiles-$Suffix.json") -Encoding utf8
    Get-NetFirewallRule -PolicyStore ActiveStore |
        Select-Object Name, Enabled, Direction, Action, Profile, PolicyStoreSourceType, PolicyStoreSource |
        Sort-Object Name, Direction, Action, Profile, PolicyStoreSourceType, PolicyStoreSource |
        ConvertTo-Json -Compress |
        Set-Content -LiteralPath (Join-Path $stateDir "firewall-rules-$Suffix.json") -Encoding utf8
    $wfpPath = Join-Path $stateDir "wfp-$Suffix.xml"
    netsh wfp show state "file=$wfpPath" | Out-Null
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $wfpPath)) {
        throw "Could not record $Suffix WFP state"
    }
    $fingerprint = Get-WfpPolicyFingerprint -Path $wfpPath
    Set-Content -LiteralPath (Join-Path $stateDir "wfp-policy-$Suffix.sha256") -Value $fingerprint -Encoding ascii
}

if ($Action -eq 'Capture') {
    if (Test-Path -LiteralPath $stateDir) { throw 'Refusing to reuse a Windows host-state snapshot directory' }
    if (Test-Path -LiteralPath $testRoot) { throw 'Refusing to reuse a native MXC fixture directory' }
    New-Item -ItemType Directory -Path $stateDir | Out-Null
    try {
        Save-WindowsHostState -Suffix before
        "REJENTT_WINDOWS_SANDBOX_TEST_ROOT=$testRoot" >> $env:GITHUB_ENV
        "REJENTT_WINDOWS_SANDBOX_STATE_DIR=$stateDir" >> $env:GITHUB_ENV
        'Windows 11 x64-emulation native MXC run is isolated; account, ACL, firewall, and WFP policy state were captured.' >> $env:GITHUB_STEP_SUMMARY
    } catch {
        Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
    exit 0
}

$failures = [System.Collections.Generic.List[string]]::new()
try {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force
        $failures.Add('Native MXC test left its isolated fixture directory behind; CI removed the residue.')
    }
    Save-WindowsHostState -Suffix after
    foreach ($name in @('accounts', 'temp-acl', 'firewall-profiles', 'firewall-rules')) {
        $before = Get-Content -LiteralPath (Join-Path $stateDir "$name-before.json") -Raw
        $after = Get-Content -LiteralPath (Join-Path $stateDir "$name-after.json") -Raw
        if ($before -ne $after) { $failures.Add("Windows $name state changed during native MXC verification") }
    }
    $beforeWfpPolicy = Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.sha256') -Raw
    $afterWfpPolicy = Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-after.sha256') -Raw
    if ($beforeWfpPolicy.Trim() -ne $afterWfpPolicy.Trim()) {
        $failures.Add('WFP provider/filter policy inventory changed during native MXC verification')
    }
} catch {
    $failures.Add("Could not verify Windows host security state: $($_.Exception.Message)")
} finally {
    Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures.Count) { throw ($failures -join '; ') }
'Native MXC fixture cleanup completed; accounts, runner temp ACL, Firewall profiles and rules, and the WFP policy inventory matched their pre-test state.' >> $env:GITHUB_STEP_SUMMARY
