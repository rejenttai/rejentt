param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Capture', 'Verify')]
    [string]$Action
)

$ErrorActionPreference = 'Stop'
$stateDir = Join-Path $env:RUNNER_TEMP 'rejentt-native-mxc-host-state'
$testRoot = Join-Path $env:RUNNER_TEMP 'rejentt-native-mxc-sandbox'

function Get-WfpNodeCanonical {
    param([Parameter(Mandatory)][System.Xml.XmlNode]$Node)

    if ($Node.LocalName -ieq 'filterId' -or $Node.LocalName -ieq 'runtimeId') { return '' }
    $parts = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $Node.Attributes) {
        foreach ($attribute in $Node.Attributes) {
            if ($attribute.LocalName -ieq 'filterId' -or $attribute.LocalName -ieq 'runtimeId') { continue }
            [void]$parts.Add("@$($attribute.LocalName)=$($attribute.Value.Trim())")
        }
    }
    foreach ($child in $Node.ChildNodes) {
        if ($child.NodeType -eq [System.Xml.XmlNodeType]::Element) {
            $value = Get-WfpNodeCanonical -Node $child
            if ($value) { [void]$parts.Add($value) }
        } elseif ($child.NodeType -eq [System.Xml.XmlNodeType]::Text -or $child.NodeType -eq [System.Xml.XmlNodeType]::CDATA) {
            $value = $child.Value.Trim()
            if ($value) { [void]$parts.Add("#text=$value") }
        }
    }
    $parts.Sort([System.StringComparer]::Ordinal)
    return "$($Node.LocalName){$($parts.ToArray() -join ';')}"
}

function Get-WfpPolicyFingerprint {
    param([Parameter(Mandatory)][string]$Path)

    $categoryNames = @('providers', 'sublayers', 'layers', 'callouts', 'providerContexts', 'filters')
    $categoryRecords = [ordered]@{}
    $identities = [System.Collections.Generic.List[object]]::new()
    foreach ($category in $categoryNames) {
        $categoryRecords[$category] = [System.Collections.Generic.List[string]]::new()
    }
    $settings = [System.Xml.XmlReaderSettings]::new()
    # WFP state dumps can contain several top-level sections; retain strict
    # XML parsing while accepting the fragment structure emitted by netsh.
    $settings.ConformanceLevel = [System.Xml.ConformanceLevel]::Fragment
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $reader = [System.Xml.XmlReader]::Create($Path, $settings)
    try {
        $document = [System.Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.PreserveWhitespace = $false
        while ($reader.Read()) {
            if ($reader.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
            $root = $document.ReadNode($reader)
            if ($null -eq $root) { continue }
            foreach ($category in $categoryNames) {
                foreach ($group in @($root.SelectNodes('//*') | Where-Object { $_.LocalName -ieq $category })) {
                    foreach ($item in $group.ChildNodes) {
                        if ($item.NodeType -eq [System.Xml.XmlNodeType]::Element) {
                            $canonical = Get-WfpNodeCanonical -Node $item
                            if (!$canonical) { continue }
                            [void]$categoryRecords[$category].Add($canonical)
                            $nameNode = $item.SelectSingleNode(".//*[local-name()='displayData']/*[local-name()='name']")
                            $displayName = if ($null -eq $nameNode) { '' } else { $nameNode.InnerText }
                            $owner = if ($displayName -match '(?i)rejentt') {
                                'rejentt'
                            } elseif ($displayName -match '(?i)codex') {
                                'codex'
                            } elseif ($displayName -match '(?i)mxc|processcontainer|psec') {
                                'mxc'
                            } elseif ($displayName -match '(?i)microsoft|windows') {
                                'windows'
                            } else {
                                'other'
                            }
                            $identityMaterial = [System.Text.Encoding]::UTF8.GetBytes("$category`n$canonical")
                            $identitySha256 = [System.Security.Cryptography.SHA256]::Create()
                            try {
                                $identityHash = [Convert]::ToHexString($identitySha256.ComputeHash($identityMaterial))
                            } finally {
                                $identitySha256.Dispose()
                            }
                            [void]$identities.Add([PSCustomObject]@{
                                Category = $category
                                Owner = $owner
                                Fingerprint = $identityHash
                            })
                        }
                    }
                }
            }
        }
    } finally {
        $reader.Dispose()
    }
    $records = [System.Collections.Generic.List[string]]::new()
    $categoryFingerprints = [System.Collections.Generic.List[object]]::new()
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        foreach ($category in $categoryNames) {
            $items = $categoryRecords[$category]
            $items.Sort([System.StringComparer]::Ordinal)
            foreach ($item in $items) { [void]$records.Add($item) }
            $categoryCanonical = $items.ToArray() -join "`n"
            [void]$categoryFingerprints.Add([PSCustomObject]@{
                Name = $category
                ObjectCount = $items.Count
                Hash = [Convert]::ToHexString($sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($categoryCanonical)))
            })
        }
    } finally {
        $sha256.Dispose()
    }
    if ($records.Count -eq 0) {
        throw 'WFP policy inventory contained no provider, layer, callout, context, or filter objects'
    }
    $records.Sort([System.StringComparer]::Ordinal)
    $canonical = $records.ToArray() -join "`n"
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        return [PSCustomObject]@{
            Hash = [Convert]::ToHexString($sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($canonical)))
            ObjectCount = $records.Count
            Categories = $categoryFingerprints.ToArray()
            Identities = $identities.ToArray()
        }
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
    Set-Content -LiteralPath (Join-Path $stateDir "wfp-policy-$Suffix.sha256") -Value $fingerprint.Hash -Encoding ascii
    Set-Content -LiteralPath (Join-Path $stateDir "wfp-policy-$Suffix.count") -Value $fingerprint.ObjectCount -Encoding ascii
    $fingerprint.Categories | ConvertTo-Json -Depth 3 -Compress |
        Set-Content -LiteralPath (Join-Path $stateDir "wfp-policy-$Suffix.categories.json") -Encoding utf8
    $fingerprint.Identities | ConvertTo-Json -Depth 3 -Compress |
        Set-Content -LiteralPath (Join-Path $stateDir "wfp-policy-$Suffix.identities.json") -Encoding utf8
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
        $beforeCount = (Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.count') -Raw).Trim()
        $afterCount = (Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-after.count') -Raw).Trim()
        $beforeCategories = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.categories.json') -Raw | ConvertFrom-Json)
        $afterCategories = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-after.categories.json') -Raw | ConvertFrom-Json)
        $categoryChanges = [System.Collections.Generic.List[string]]::new()
        foreach ($category in $beforeCategories) {
            $afterCategory = $afterCategories | Where-Object { $_.Name -ceq $category.Name } | Select-Object -First 1
            if ($null -eq $afterCategory) {
                $categoryChanges.Add("$($category.Name) missing-after")
            } elseif ($category.Hash -cne $afterCategory.Hash) {
                $delta = [int]$afterCategory.ObjectCount - [int]$category.ObjectCount
                $categoryChanges.Add("$($category.Name) count-delta=$delta")
            }
        }
        $beforeIdentities = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.identities.json') -Raw | ConvertFrom-Json)
        $afterIdentities = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-after.identities.json') -Raw | ConvertFrom-Json)
        $beforeIdentitySet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $afterIdentitySet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($identity in $beforeIdentities) {
            [void]$beforeIdentitySet.Add("$($identity.Category)|$($identity.Fingerprint)")
        }
        foreach ($identity in $afterIdentities) {
            [void]$afterIdentitySet.Add("$($identity.Category)|$($identity.Fingerprint)")
        }
        $identityDeltas = @{}
        foreach ($identity in $beforeIdentities) {
            if (!$afterIdentitySet.Contains("$($identity.Category)|$($identity.Fingerprint)")) {
                $bucket = "$($identity.Category)/$($identity.Owner)"
                $identityDeltas[$bucket] = [int]$identityDeltas[$bucket] - 1
            }
        }
        foreach ($identity in $afterIdentities) {
            if (!$beforeIdentitySet.Contains("$($identity.Category)|$($identity.Fingerprint)")) {
                $bucket = "$($identity.Category)/$($identity.Owner)"
                $identityDeltas[$bucket] = [int]$identityDeltas[$bucket] + 1
            }
        }
        $identityChanges = @($identityDeltas.Keys | Sort-Object | ForEach-Object {
            if ($identityDeltas[$_] -ne 0) { "$_ count-delta=$($identityDeltas[$_])" }
        } | Where-Object { $_ })
        $failures.Add("WFP provider/filter policy inventory changed during native MXC verification (object count $beforeCount/$afterCount, fingerprints $($beforeWfpPolicy.Trim().Substring(0,12))/$($afterWfpPolicy.Trim().Substring(0,12)); changed categories: $($categoryChanges -join ', '); sanitized ownership buckets: $($identityChanges -join ', '))")
    }
} catch {
    $failures.Add("Could not verify Windows host security state: $($_.Exception.Message)")
} finally {
    Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures.Count) { throw ($failures -join '; ') }
'Native MXC fixture cleanup completed; accounts, runner temp ACL, Firewall profiles and rules, and the WFP policy inventory matched their pre-test state.' >> $env:GITHUB_STEP_SUMMARY
