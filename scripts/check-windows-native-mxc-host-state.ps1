param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Capture', 'Verify', 'Checkpoint')]
    [string]$Action,
    [ValidateSet('IdleControl', 'BeforeNativeEffects', 'AfterAppServer', 'AfterFilesystem', 'AfterHostNetworkControl', 'AfterReferenceNetwork', 'AfterRestrictedNetwork', 'AfterEnabledTcp', 'AfterNetwork', 'BeforeControllerCrash', 'AfterControllerCrash', 'AfterIntegrated')]
    [string]$Phase
)

$ErrorActionPreference = 'Stop'
$stateDir = Join-Path $env:RUNNER_TEMP 'rejentt-native-mxc-host-state'
$testRoot = Join-Path $env:RUNNER_TEMP 'rejentt-native-mxc-sandbox'
$script:WfpPreflightStableSeconds = 300
$script:WfpPreflightTimeoutSeconds = 900
$script:WfpPreflightDiagnosticLimit = 8

# Only deliberate pre-effect stability exhaustion carries the retryable code.
class WfpPreflightStabilityTimeout : System.Exception {
    WfpPreflightStabilityTimeout([string]$message) : base($message) {}
}

function Get-WfpNodeCanonical {
    param(
        [Parameter(Mandatory)][System.Xml.XmlNode]$Node,
        [System.Collections.Generic.Dictionary[string,string]]$ContextMap,
        [switch]$IgnoreFilterKey,
        [switch]$IgnoreContextKey
    )

    # WFP filter keys and provider-context keys are object handles, not policy
    # semantics. Layer and provider-context IDs are engine-assigned identifiers;
    # the stable layer/context contents carry the policy. Context references are
    # replaced by the content fingerprint of the referenced context.
    if ($Node.LocalName -match '^(filterId|runtimeId|layerId|providerContextId)$') { return '' }
    if ($IgnoreFilterKey -and $Node.LocalName -ieq 'filterKey') { return '' }
    if ($Node.LocalName -ieq 'providerContextKey') {
        if ($IgnoreContextKey) { return '' }
        $contextKey = ConvertTo-WfpGuidText $Node.InnerText.Trim()
        if ($contextKey -and $ContextMap -and $ContextMap.ContainsKey($contextKey)) {
            return "@providerContext=$($ContextMap[$contextKey])"
        }
    }
    $parts = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $Node.Attributes) {
        foreach ($attribute in $Node.Attributes) {
            if ($attribute.LocalName -match '^(filterId|runtimeId|layerId|providerContextId)$') { continue }
            [void]$parts.Add("@$($attribute.LocalName)=$($attribute.Value.Trim())")
        }
    }
    foreach ($child in $Node.ChildNodes) {
        if ($child.NodeType -eq [System.Xml.XmlNodeType]::Element) {
            $value = Get-WfpNodeCanonical -Node $child -ContextMap $ContextMap -IgnoreFilterKey:$IgnoreFilterKey -IgnoreContextKey:$IgnoreContextKey
            if ($value) { [void]$parts.Add($value) }
        } elseif ($child.NodeType -eq [System.Xml.XmlNodeType]::Text -or $child.NodeType -eq [System.Xml.XmlNodeType]::CDATA) {
            $value = $child.Value.Trim()
            if ($value) { [void]$parts.Add("#text=$value") }
        }
    }
    $parts.Sort([System.StringComparer]::Ordinal)
    return "$($Node.LocalName){$($parts.ToArray() -join ';')}"
}

function Get-WfpDisplayName {
    param([Parameter(Mandatory)][System.Xml.XmlNode]$Node)

    $nameNode = $Node.SelectSingleNode(".//*[local-name()='displayData']/*[local-name()='name']")
    if ($null -eq $nameNode) { return '' }
    return $nameNode.InnerText.Trim()
}

function Test-WfpMpsSvcName {
    param([AllowNull()][string]$Name)

    return ($Name -and $Name.Trim() -match '(?i)^MPSSVC$')
}

function Get-WfpProviderName {
    param(
        [Parameter(Mandatory)][System.Xml.XmlNode]$Node,
        [Parameter(Mandatory)][System.Collections.Generic.Dictionary[string,string]]$ProviderNames
    )

    $providerNode = $Node.SelectSingleNode(".//*[local-name()='providerKey']")
    if ($null -eq $providerNode) { return '' }
    $providerKey = ConvertTo-WfpGuidText $providerNode.InnerText.Trim()
    if ($providerKey -and $ProviderNames.ContainsKey($providerKey)) {
        return $ProviderNames[$providerKey]
    }
    return ''
}

function Get-WfpProviderKey {
    param([Parameter(Mandatory)][System.Xml.XmlNode]$Node)

    $providerNode = $Node.SelectSingleNode(".//*[local-name()='providerKey']")
    if ($null -eq $providerNode) { return '' }
    return ConvertTo-WfpGuidText $providerNode.InnerText.Trim()
}

function Test-WfpMxcProviderKey {
    param([AllowNull()][string]$Key)

    return (ConvertTo-WfpGuidText $Key) -ceq '2f8c6d14-3b7e-4a59-9c08-1d4e7a6b2f30'
}

function Test-WfpMxcSublayerKey {
    param([AllowNull()][string]$Key)

    return (ConvertTo-WfpGuidText $Key) -ceq '7b1e9a2c-9d4f-4c8a-b321-5e6d2f8a1c44'
}

function Get-WfpPolicyFingerprint {
    param([Parameter(Mandatory)][string]$Path, [switch]$IncludeFieldDiagnostics)

    $fieldCounts = @{}
    $categoryNames = @('providers', 'sublayers', 'layers', 'callouts', 'providerContexts', 'filters')
    $categoryRecords = [ordered]@{}
    $identities = [System.Collections.Generic.List[object]]::new()
    $items = [System.Collections.Generic.List[object]]::new()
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
                            [void]$items.Add([PSCustomObject]@{ Category = $category; Node = $item })
                        }
                    }
                }
            }
        }
    } finally {
        $reader.Dispose()
    }
    $observedObjectCount = $items.Count

    # Map provider ownership for safe diagnostics and exact cleanup planning.
    # MPSSVC context labels never suppress their policy contents, filter
    # references, or associated layer state from this fingerprint.
    $providerNames = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::Ordinal)
    foreach ($entry in $items | Where-Object { $_.Category -ceq 'providers' }) {
        $providerKeyNode = $entry.Node.SelectSingleNode(".//*[local-name()='providerKey']")
        $providerName = Get-WfpDisplayName -Node $entry.Node
        if ($null -eq $providerKeyNode -or !$providerName) { continue }
        $providerKey = ConvertTo-WfpGuidText $providerKeyNode.InnerText.Trim()
        if ($providerKey) { $providerNames[$providerKey] = $providerName }
    }
    $mpssvcContextKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($entry in $items | Where-Object { $_.Category -ceq 'providerContexts' }) {
        $name = Get-WfpDisplayName -Node $entry.Node
        $providerName = Get-WfpProviderName -Node $entry.Node -ProviderNames $providerNames
        # A context is attributable to Windows Firewall only when its provider
        # is MPSSVC, or when it has the exact MPSSVC label and no provider.
        # A third-party provider cannot opt its WFP policy out by copying the
        # display name.
        if (!(Test-WfpMpsSvcName $providerName) -and
            (!(Test-WfpMpsSvcName $name) -or $providerName)) { continue }
        $keyNode = $entry.Node.SelectSingleNode(".//*[local-name()='providerContextKey']")
        if ($null -eq $keyNode) { continue }
        $key = ConvertTo-WfpGuidText $keyNode.InnerText.Trim()
        if (!$key) { continue }
        [void]$mpssvcContextKeys.Add($key)
    }

    $contextMap = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    foreach ($entry in $items | Where-Object { $_.Category -ceq 'providerContexts' }) {
        $keyNode = $entry.Node.SelectSingleNode(".//*[local-name()='providerContextKey']")
        $contextKey = if ($null -eq $keyNode) { '' } else { ConvertTo-WfpGuidText $keyNode.InnerText.Trim() }
        if (!$contextKey) { continue }
        $contextCanonical = Get-WfpNodeCanonical -Node $entry.Node -IgnoreFilterKey -IgnoreContextKey
        $contextSha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $contextHash = [Convert]::ToHexString($contextSha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($contextCanonical)))
        } finally {
            $contextSha256.Dispose()
        }
        $contextMap[$contextKey] = $contextHash
    }
    foreach ($entry in $items) {
        $category = $entry.Category
        $item = $entry.Node
        $canonical = Get-WfpNodeCanonical -Node $item
        $policyCanonical = if ($category -ceq 'providerContexts') {
            Get-WfpNodeCanonical -Node $item -IgnoreFilterKey -IgnoreContextKey
        } else {
            Get-WfpNodeCanonical -Node $item -ContextMap $contextMap -IgnoreFilterKey
        }
        # Diagnostic projection only. The qualification fingerprint below
        # continues to use every complete canonical object as before.
        if ($IncludeFieldDiagnostics) {
            foreach ($child in $item.ChildNodes) {
                if ($child.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
                $field = Get-WfpNodeCanonical -Node $child -ContextMap $contextMap -IgnoreFilterKey -IgnoreContextKey:($category -ceq 'providerContexts')
                if (!$field) { continue }
                # Fixed field labels, never raw node names or contents.
                $fieldGroup = switch -Regex ($child.LocalName) {
                    '^displayData$' { 'displayData'; break }
                    '^providerKey$' { 'providerKey'; break }
                    '^subLayerKey$' { 'subLayerKey'; break }
                    '^layerKey$' { 'layerKey'; break }
                    '^providerContextKey$' { 'providerContextKey'; break }
                    '^providerData$' { 'providerData'; break }
                    '^contextData$' { 'contextData'; break }
                    '^action$' { 'action'; break }
                    '^filterCondition(s)?$' { 'conditions'; break }
                    '^flags$' { 'flags'; break }
                    '^effectiveWeight$' { 'effectiveWeight'; break }
                    '^weight$' { 'weight'; break }
                    '^field(s)?$' { 'fields'; break }
                    default { 'other' }
                }
                $fieldHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($field)))
                $fieldKey = "$category/$fieldGroup/$fieldHash"
                $fieldCounts[$fieldKey] = [int]$fieldCounts[$fieldKey] + 1
            }
        }
        if (!$canonical -or !$policyCanonical) { continue }
        $displayName = Get-WfpDisplayName -Node $item
        $providerName = Get-WfpProviderName -Node $item -ProviderNames $providerNames
        $contextNode = $item.SelectSingleNode(".//*[local-name()='providerContextKey']")
        $contextKey = if ($null -eq $contextNode) { '' } else { ConvertTo-WfpGuidText $contextNode.InnerText.Trim() }
        $sandboxOwnedItem = $displayName -match '(?i)rejentt|codex|mxc|processcontainer|psec|tessera' -or
            (Test-WfpMxcProviderKey (Get-WfpProviderKey -Node $item))
        $isMpsSvcContext = !$sandboxOwnedItem -and $category -ceq 'providerContexts' -and
            $contextKey -and $mpssvcContextKeys.Contains($contextKey)
        # MPSSVC context identities are marked for cleanup attribution only.
        # Keep their canonical contents, every filter that references them,
        # and all layers in the policy fingerprint.
        [void]$categoryRecords[$category].Add("$category|$policyCanonical")
        # Display names are useful for tracing a changed registration to its
        # owner. Keep only a short, path-free form for public CI diagnostics.
        $safeDisplayName = ($displayName -replace '[^A-Za-z0-9 ._()\-]', '?').Trim()
        if ($safeDisplayName.Length -gt 80) { $safeDisplayName = $safeDisplayName.Substring(0, 80) }
        # Names are diagnostic labels only. Cleanup ownership is established
        # below from pinned MXC GUIDs and exact WFP object references.
        $owner = if ($displayName -match '(?i)rejentt') {
            'rejentt'
        } elseif ($displayName -match '(?i)codex') {
            'codex'
        } elseif ($displayName -match '(?i)mxc|processcontainer|psec|tessera') {
            'mxc'
        } elseif ($displayName -match '(?i)microsoft|windows|mpssvc') {
            'windows'
        } else {
            'other'
        }
        # Compare identities by normalized policy content. The exact WFP object
        # keys remain available below for narrowly-scoped cleanup when policy
        # actually references a newly-added provider or sublayer.
        $identityMaterial = [System.Text.Encoding]::UTF8.GetBytes("$category`n$policyCanonical")
        $identitySha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $identityHash = [Convert]::ToHexString($identitySha256.ComputeHash($identityMaterial))
        } finally {
            $identitySha256.Dispose()
        }
        $keyField = switch ($category) {
            'providers' { 'providerKey' }
            'sublayers' { 'subLayerKey' }
            'layers' { 'layerKey' }
            'callouts' { 'calloutKey' }
            'providerContexts' { 'providerContextKey' }
            'filters' { 'filterKey' }
        }
        $keyNode = if ($keyField) {
            $item.SelectSingleNode(".//*[local-name()='$keyField']")
        } else {
            $null
        }
        $providerKeyNode = $item.SelectSingleNode(".//*[local-name()='providerKey']")
        $subLayerKeyNode = $item.SelectSingleNode(".//*[local-name()='subLayerKey']")
        $providerContextKeyNode = $item.SelectSingleNode(".//*[local-name()='providerContextKey']")
        [void]$identities.Add([PSCustomObject]@{
            Category = $category
            Owner = $owner
            DisplayName = $safeDisplayName
            Fingerprint = $identityHash
            Key = if ($null -eq $keyNode) { '' } else { $keyNode.InnerText.Trim() }
            ProviderKey = if ($null -eq $providerKeyNode) { '' } else { $providerKeyNode.InnerText.Trim() }
            SubLayerKey = if ($null -eq $subLayerKeyNode) { '' } else { $subLayerKeyNode.InnerText.Trim() }
            ProviderContextKey = if ($null -eq $providerContextKeyNode) { '' } else { $providerContextKeyNode.InnerText.Trim() }
            IsMpsSvcContext = [bool]$isMpsSvcContext
        })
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
            ObservedObjectCount = $observedObjectCount
            Categories = $categoryFingerprints.ToArray()
            Identities = $identities.ToArray()
            FieldCounts = $fieldCounts
        }
    } finally {
        $sha256.Dispose()
    }
}

function Get-WfpFieldDeltaMessage {
    param(
        [Parameter(Mandatory)][string]$BeforePath,
        [Parameter(Mandatory)][string]$ObservedPath
    )
    $before = (Get-WfpPolicyFingerprint -Path $BeforePath -IncludeFieldDiagnostics).FieldCounts
    $observed = (Get-WfpPolicyFingerprint -Path $ObservedPath -IncludeFieldDiagnostics).FieldCounts
    $buckets = @{}
    foreach ($key in @(@($before.Keys) + @($observed.Keys) | Sort-Object -Unique)) {
        $delta = [int]$observed[$key] - [int]$before[$key]
        if (!$delta) { continue }
        # Even in-memory hashes are not emitted. Restrict output to the
        # static category/field vocabulary and counts; never raw host data.
        $fieldMatch = [regex]::Match($key, '^(providers|sublayers|layers|callouts|providerContexts|filters)/(displayData|providerKey|subLayerKey|layerKey|providerContextKey|providerData|contextData|action|conditions|flags|effectiveWeight|weight|fields|other)/[0-9A-F]{64}$')
        if (!$fieldMatch.Success) {
            throw 'Invalid WFP diagnostic field metadata.'
        }
        $direction = if ($delta -gt 0) { 'added' } else { 'removed' }
        $bucket = "$direction/$($fieldMatch.Groups[1].Value)/$($fieldMatch.Groups[2].Value)"
        $buckets[$bucket] = [int]$buckets[$bucket] + [Math]::Abs($delta)
    }
    $changes = @($buckets.Keys | Sort-Object | ForEach-Object { "$_=$($buckets[$_])" })
    # Unpaired field multisets cannot prove that object relationships,
    # attributes or policy are unchanged, even when the counts match.
    return "WFP semantic field deltas (unpaired field multisets; diagnostic only): $($changes -join ', ')"
}

function Test-WfpSemanticFingerprint {
    param([Parameter(Mandatory)][string]$Root)

    $contextOne = '11111111-1111-4111-8111-111111111111'
    $contextTwo = '22222222-2222-4222-8222-222222222222'
    $filterOne = '33333333-3333-4333-8333-333333333333'
    $filterTwo = '44444444-4444-4444-8444-444444444444'
    $provider = '55555555-5555-4555-8555-555555555555'
    $sublayer = '66666666-6666-4666-8666-666666666666'
    $layerIdOne = '37'
    $layerIdTwo = '91'
    $contextIdOne = '4001'
    $contextIdTwo = '9902'
    $fixture = @'
<state>
  <providers><item><providerKey>{PROVIDER}</providerKey><displayData><name>fixture</name></displayData></item></providers>
  <sublayers><item><subLayerKey>{SUBLAYER}</subLayerKey><providerKey>{PROVIDER}</providerKey><displayData><name>fixture</name></displayData></item></sublayers>
  <layers><item><layerKey>fixture-layer</layerKey><layerId>{LAYER_ID}</layerId><displayData><name>fixture</name></displayData></item></layers>
  <providerContexts><item><providerContextKey>{CONTEXT}</providerContextKey><providerContextId>{CONTEXT_ID}</providerContextId><contextData><value>same-policy</value></contextData></item></providerContexts>
  <filters><item><filterKey>{FILTER}</filterKey><providerKey>{PROVIDER}</providerKey><subLayerKey>{SUBLAYER}</subLayerKey><providerContextKey>{CONTEXT}</providerContextKey><layerKey>fixture-layer</layerKey><action><type>FWP_ACTION_BLOCK</type></action></item></filters>
</state>
'@
    $firstXml = $fixture.Replace('{CONTEXT}', $contextOne).Replace('{FILTER}', $filterOne).Replace('{PROVIDER}', $provider).Replace('{SUBLAYER}', $sublayer).Replace('{LAYER_ID}', $layerIdOne).Replace('{CONTEXT_ID}', $contextIdOne)
    $samePolicyXml = $fixture.Replace('{CONTEXT}', $contextTwo).Replace('{FILTER}', $filterTwo).Replace('{PROVIDER}', $provider).Replace('{SUBLAYER}', $sublayer).Replace('{LAYER_ID}', $layerIdTwo).Replace('{CONTEXT_ID}', $contextIdTwo)
    $changedPolicyXml = $samePolicyXml.Replace('FWP_ACTION_BLOCK', 'FWP_ACTION_PERMIT')
    $firstPath = Join-Path $Root 'wfp-semantic-fixture-first.xml'
    $samePath = Join-Path $Root 'wfp-semantic-fixture-same.xml'
    $changedPath = Join-Path $Root 'wfp-semantic-fixture-changed.xml'
    Set-Content -LiteralPath $firstPath -Value $firstXml -Encoding utf8
    Set-Content -LiteralPath $samePath -Value $samePolicyXml -Encoding utf8
    Set-Content -LiteralPath $changedPath -Value $changedPolicyXml -Encoding utf8
    $first = Get-WfpPolicyFingerprint -Path $firstPath
    $same = Get-WfpPolicyFingerprint -Path $samePath
    $changed = Get-WfpPolicyFingerprint -Path $changedPath
    if ($first.Hash -cne $same.Hash) {
        throw 'WFP semantic fingerprint changed when filter/context GUID handles changed without a policy change.'
    }
    $firstIdentitySet = @($first.Identities | ForEach-Object { "$($_.Category)|$($_.Fingerprint)" } | Sort-Object -Unique)
    $sameIdentitySet = @($same.Identities | ForEach-Object { "$($_.Category)|$($_.Fingerprint)" } | Sort-Object -Unique)
    if (($firstIdentitySet -join "`n") -cne ($sameIdentitySet -join "`n")) {
        throw 'WFP identity comparison changed when engine-assigned IDs and filter/context GUID handles changed without a policy change.'
    }
    if ($first.Hash -ceq $changed.Hash) {
        throw 'WFP semantic fingerprint failed to detect a changed filter action.'
    }
    $withFieldDiagnostics = Get-WfpPolicyFingerprint -Path $firstPath -IncludeFieldDiagnostics
    if ($withFieldDiagnostics.Hash -cne $first.Hash -or $withFieldDiagnostics.ObjectCount -ne $first.ObjectCount) {
        throw 'WFP diagnostic field projection changed the mandatory fingerprint.'
    }
    $sameFields = Get-WfpFieldDeltaMessage -BeforePath $firstPath -ObservedPath $samePath
    $changedFields = Get-WfpFieldDeltaMessage -BeforePath $firstPath -ObservedPath $changedPath
    if ($sameFields -cne 'WFP semantic field deltas (unpaired field multisets; diagnostic only): ' -or
        $changedFields -cne 'WFP semantic field deltas (unpaired field multisets; diagnostic only): added/filters/action=1, removed/filters/action=1') {
        throw 'WFP diagnostic field projection failed to distinguish semantic changes from transient handles or leaked unexpected metadata.'
    }

}

function Test-WfpMpsSvcFingerprintIntegrity {
    $contextOne = '{11111111-1111-4111-8111-111111111111}'
    $contextTwo = '{22222222-2222-4222-8222-222222222222}'
    $filterOne = '{33333333-3333-4333-8333-333333333333}'
    $filterTwo = '{44444444-4444-4444-8444-444444444444}'
    $layerOne = '{55555555-5555-4555-8555-555555555555}'
    $policyProvider = '{77777777-7777-4777-8777-777777777777}'
    $mpssvcProvider = '{88888888-8888-4888-8888-888888888888}'
    $policySubLayer = '{99999999-9999-4999-8999-999999999999}'
    $policyFilter = '{aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa}'
    $fixture = @'
<state>
  <providers>
    <item><providerKey>{POLICY_PROVIDER}</providerKey><displayData><name>fixture policy</name></displayData></item>
    <item><providerKey>{MPSSVC_PROVIDER}</providerKey><displayData><name>MPSSVC</name></displayData></item>
  </providers>
  <sublayers><item><subLayerKey>{POLICY_SUBLAYER}</subLayerKey><providerKey>{POLICY_PROVIDER}</providerKey><displayData><name>fixture policy</name></displayData></item></sublayers>
  <layers>
    <item><layerKey>fixture-policy-layer</layerKey><displayData><name>fixture policy</name></displayData></item>
    <item><layerKey>{MPSSVC_LAYER}</layerKey><providerKey>{MPSSVC_PROVIDER}</providerKey><displayData><name>MPSSVC runtime layer</name></displayData></item>
  </layers>
  <providerContexts><item><providerContextKey>{MPSSVC_CONTEXT}</providerContextKey><displayData><name>MPSSVC</name></displayData><contextData><value>{MPSSVC_CONTEXT_DATA}</value></contextData></item></providerContexts>
  <filters>
    <item><filterKey>{POLICY_FILTER}</filterKey><providerKey>{POLICY_PROVIDER}</providerKey><subLayerKey>{POLICY_SUBLAYER}</subLayerKey><layerKey>fixture-policy-layer</layerKey><action><type>FWP_ACTION_BLOCK</type></action></item>
    <item><filterKey>{MPSSVC_FILTER}</filterKey><providerKey>{MPSSVC_PROVIDER}</providerKey><providerContextKey>{MPSSVC_CONTEXT}</providerContextKey><layerKey>{MPSSVC_LAYER}</layerKey><displayData><name>MPSSVC runtime filter</name></displayData><action><type>{MPSSVC_ACTION}</type></action></item>
  </filters>
</state>
'@
    $beforeValues = @{
        '{POLICY_PROVIDER}' = $policyProvider
        '{MPSSVC_PROVIDER}' = $mpssvcProvider
        '{POLICY_SUBLAYER}' = $policySubLayer
        '{POLICY_FILTER}' = $policyFilter
        '{MPSSVC_CONTEXT}' = $contextOne
        '{MPSSVC_FILTER}' = $filterOne
        '{MPSSVC_LAYER}' = $layerOne
        '{MPSSVC_CONTEXT_DATA}' = 'stable context contents'
        '{MPSSVC_ACTION}' = 'FWP_ACTION_BLOCK'
    }
    $afterValues = @{
        '{POLICY_PROVIDER}' = $policyProvider
        '{MPSSVC_PROVIDER}' = $mpssvcProvider
        '{POLICY_SUBLAYER}' = $policySubLayer
        '{POLICY_FILTER}' = $policyFilter
        '{MPSSVC_CONTEXT}' = $contextTwo
        '{MPSSVC_FILTER}' = $filterTwo
        '{MPSSVC_LAYER}' = $layerOne
        '{MPSSVC_CONTEXT_DATA}' = 'stable context contents'
        '{MPSSVC_ACTION}' = 'FWP_ACTION_BLOCK'
    }
    $beforeXml = $fixture
    $afterXml = $fixture
    foreach ($token in $beforeValues.Keys) {
        $beforeXml = $beforeXml.Replace($token, [string]$beforeValues[$token])
        $afterXml = $afterXml.Replace($token, [string]$afterValues[$token])
    }
    $beforePath = Join-Path $stateDir 'wfp-mpssvc-before.xml'
    $afterPath = Join-Path $stateDir 'wfp-mpssvc-after.xml'
    Set-Content -LiteralPath $beforePath -Value $beforeXml -Encoding utf8
    Set-Content -LiteralPath $afterPath -Value $afterXml -Encoding utf8
    $before = Get-WfpPolicyFingerprint -Path $beforePath
    $after = Get-WfpPolicyFingerprint -Path $afterPath
    if ($before.Hash -cne $after.Hash) {
        throw 'WFP policy fingerprint changed when MPSSVC and filter GUID handles changed without a policy change.'
    }
    if (@($before.Identities | Where-Object { $_.IsMpsSvcContext }).Count -ne 1 -or
        @($after.Identities | Where-Object { $_.IsMpsSvcContext }).Count -ne 1) {
        throw 'WFP policy fingerprint failed to attribute only the exact MPSSVC provider context.'
    }
    if ($before.ObservedObjectCount -ne $before.ObjectCount -or $after.ObservedObjectCount -ne $after.ObjectCount) {
        throw 'WFP policy fingerprint omitted observed provider contexts, filters, or layers.'
    }

    $changedContextXml = $beforeXml.Replace('stable context contents', 'changed context contents')
    $changedContextPath = Join-Path $stateDir 'wfp-mpssvc-changed-context.xml'
    Set-Content -LiteralPath $changedContextPath -Value $changedContextXml -Encoding utf8
    $changedContext = Get-WfpPolicyFingerprint -Path $changedContextPath
    if ($before.Hash -ceq $changedContext.Hash) {
        throw 'WFP policy fingerprint ignored changed MPSSVC provider-context contents.'
    }

    $changedFilterXml = $beforeXml.Replace('FWP_ACTION_BLOCK', 'FWP_ACTION_PERMIT')
    $changedFilterPath = Join-Path $stateDir 'wfp-mpssvc-changed-filter.xml'
    Set-Content -LiteralPath $changedFilterPath -Value $changedFilterXml -Encoding utf8
    $changedFilter = Get-WfpPolicyFingerprint -Path $changedFilterPath
    if ($before.Hash -ceq $changedFilter.Hash) {
        throw 'WFP policy fingerprint ignored a changed filter action associated with an MPSSVC context.'
    }

    $unownedFilterXml = $beforeXml.Replace("<providerKey>$mpssvcProvider</providerKey><providerContextKey>", "<providerKey>$policyProvider</providerKey><providerContextKey>").Replace('MPSSVC runtime filter', 'Third-party filter')
    $unownedFilterChangedXml = $unownedFilterXml.Replace('<name>Third-party filter</name></displayData><action><type>FWP_ACTION_BLOCK</type>', '<name>Third-party filter</name></displayData><action><type>FWP_ACTION_PERMIT</type>')
    $unownedFilterPath = Join-Path $stateDir 'wfp-mpssvc-unowned-filter.xml'
    $unownedFilterChangedPath = Join-Path $stateDir 'wfp-mpssvc-unowned-filter-changed.xml'
    Set-Content -LiteralPath $unownedFilterPath -Value $unownedFilterXml -Encoding utf8
    Set-Content -LiteralPath $unownedFilterChangedPath -Value $unownedFilterChangedXml -Encoding utf8
    $unownedFilter = Get-WfpPolicyFingerprint -Path $unownedFilterPath
    $unownedFilterChanged = Get-WfpPolicyFingerprint -Path $unownedFilterChangedPath
    if (@($unownedFilter.Identities | Where-Object {
        $_.Category -ceq 'filters' -and $_.ProviderKey -ceq $policyProvider -and $_.DisplayName -ceq 'Third-party filter'
    }).Count -ne 1) {
        throw 'WFP fingerprint fixture did not create the intended unowned filter referencing an MPSSVC context.'
    }
    if ($unownedFilter.Hash -ceq $unownedFilterChanged.Hash) {
        throw 'WFP policy fingerprint ignored an unowned filter change merely because it references an MPSSVC context.'
    }

    $spoofedContextXml = $beforeXml.Replace("<providerContextKey>$contextOne</providerContextKey><displayData>", "<providerContextKey>$contextOne</providerContextKey><providerKey>$policyProvider</providerKey><displayData>")
    $spoofedContextXml = $spoofedContextXml.Replace('stable context contents', 'spoofed context contents')
    $spoofedContextPath = Join-Path $stateDir 'wfp-mpssvc-spoofed-context.xml'
    Set-Content -LiteralPath $spoofedContextPath -Value $spoofedContextXml -Encoding utf8
    $spoofedContext = Get-WfpPolicyFingerprint -Path $spoofedContextPath
    if (@($spoofedContext.Identities | Where-Object { $_.Category -ceq 'providerContexts' -and $_.IsMpsSvcContext }).Count) {
        throw 'WFP policy fingerprint misattributed a third-party provider context using an MPSSVC display name.'
    }
    if ($before.Hash -ceq $spoofedContext.Hash) {
        throw 'WFP policy fingerprint ignored changed third-party provider-context contents.'
    }

    $borrowedXml = $beforeXml.Replace("<providerKey>$mpssvcProvider</providerKey><providerContextKey>", "<providerKey>$policyProvider</providerKey><providerContextKey>").Replace('MPSSVC runtime filter', 'MXC Sandbox Filter')
    $borrowedPath = Join-Path $stateDir 'wfp-mpssvc-borrowed-by-mxc.xml'
    Set-Content -LiteralPath $borrowedPath -Value $borrowedXml -Encoding utf8
    $borrowed = Get-WfpPolicyFingerprint -Path $borrowedPath
    if ($before.Hash -ceq $borrowed.Hash) {
        throw 'WFP policy fingerprint hid an MXC-owned filter or context merely because it used the MPSSVC label.'
    }
}

function Update-WfpPreflightWindow {
    param(
        [Parameter(Mandatory)][string]$Hash,
        [Parameter(Mandatory)][double]$ElapsedSeconds,
        [object]$Previous
    )

    if ($null -eq $Previous -or $Previous.Hash -cne $Hash) {
        return [PSCustomObject]@{ Hash = $Hash; StableSince = $ElapsedSeconds; Count = 1 }
    }
    return [PSCustomObject]@{
        Hash = $Hash
        StableSince = $Previous.StableSince
        Count = $Previous.Count + 1
    }
}

function Test-WfpPreflightWindowReady {
    param(
        [Parameter(Mandatory)][object]$Window,
        [Parameter(Mandatory)][double]$ElapsedSeconds
    )

    return ($ElapsedSeconds -lt $script:WfpPreflightTimeoutSeconds -and $Window.Count -ge 3 -and
        ($ElapsedSeconds - $Window.StableSince) -ge $script:WfpPreflightStableSeconds)
}

function New-WfpPreflightExhaustionException {
    param([int]$SampleCount, [int]$TransitionCount)
    if ($SampleCount -lt 3 -or $TransitionCount -le 0) {
        return [System.InvalidOperationException]::new('WFP preflight samples were insufficient to establish a stability timeout; native qualification was not started.')
    }
    return [WfpPreflightStabilityTimeout]::new(('WFP inventory did not sustain matching samples spanning {0} seconds within the {1}-second preflight deadline; native qualification was not started.' -f $script:WfpPreflightStableSeconds, $script:WfpPreflightTimeoutSeconds))
}

function Test-WfpPreflightStability {
    if ((New-WfpPreflightExhaustionException -SampleCount 3 -TransitionCount 1) -isnot [WfpPreflightStabilityTimeout] -or
        (New-WfpPreflightExhaustionException -SampleCount 2 -TransitionCount 1) -is [WfpPreflightStabilityTimeout] -or
        (New-WfpPreflightExhaustionException -SampleCount 5 -TransitionCount 0) -is [WfpPreflightStabilityTimeout]) {
        throw 'WFP preflight exhaustion classification accepted insufficient stability evidence.'
    }
    # A quiet first minute does not establish a stable native-test baseline.
    $window = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 0
    $window = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 0.5 -Previous $window
    if (Test-WfpPreflightWindowReady -Window $window -ElapsedSeconds 0.5) {
        throw 'WFP preflight accepted a brief two-sample match.'
    }
    $window = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 60 -Previous $window
    if (Test-WfpPreflightWindowReady -Window $window -ElapsedSeconds 60) {
        throw 'WFP preflight accepted the previous short observation window.'
    }

    $sparse = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 300 -Previous (Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 0)
    if (Test-WfpPreflightWindowReady -Window $sparse -ElapsedSeconds 300) {
        throw 'WFP preflight accepted only two samples across the full interval.'
    }

    # Late pre-execution host drift invalidates the entire earlier window.
    $window = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 120 -Previous $window
    $window = Update-WfpPreflightWindow -Hash 'B' -ElapsedSeconds 240 -Previous $window
    $window = Update-WfpPreflightWindow -Hash 'B' -ElapsedSeconds 300 -Previous $window
    $window = Update-WfpPreflightWindow -Hash 'B' -ElapsedSeconds 539 -Previous $window
    if (Test-WfpPreflightWindowReady -Window $window -ElapsedSeconds 539) {
        throw 'WFP preflight accepted a changed inventory before its full new interval.'
    }
    $window = Update-WfpPreflightWindow -Hash 'B' -ElapsedSeconds 540 -Previous $window
    if (!(Test-WfpPreflightWindowReady -Window $window -ElapsedSeconds 540)) {
        throw 'WFP preflight failed to accept a complete unchanged observation window.'
    }

    # Returning to an earlier fingerprint still resets the stable window.
    $window = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 550 -Previous $window
    $window = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 580 -Previous $window
    $window = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 599 -Previous $window
    if (Test-WfpPreflightWindowReady -Window $window -ElapsedSeconds 599) {
        throw 'WFP preflight reused an earlier interval across changing inventories.'
    }

    # Hosted admission has observed inventory transitions near 345 seconds.
    # Allow the entire new stable window, never reuse an earlier interval.
    $window = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 0
    $window = Update-WfpPreflightWindow -Hash 'B' -ElapsedSeconds 57 -Previous $window
    $window = Update-WfpPreflightWindow -Hash 'C' -ElapsedSeconds 329 -Previous $window
    $window = Update-WfpPreflightWindow -Hash 'D' -ElapsedSeconds 344 -Previous $window
    $window = Update-WfpPreflightWindow -Hash 'D' -ElapsedSeconds 600 -Previous $window
    $window = Update-WfpPreflightWindow -Hash 'D' -ElapsedSeconds 643 -Previous $window
    if (Test-WfpPreflightWindowReady -Window $window -ElapsedSeconds 643) {
        throw 'WFP preflight accepted a late transition before its full new interval.'
    }
    $window = Update-WfpPreflightWindow -Hash 'D' -ElapsedSeconds 644 -Previous $window
    if (!(Test-WfpPreflightWindowReady -Window $window -ElapsedSeconds 644)) {
        throw 'WFP preflight failed to accept a complete late stable window.'
    }

    $lastAdmissibleSecond = $script:WfpPreflightTimeoutSeconds - 1
    $window = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 0
    $window = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds 300 -Previous $window
    $window = Update-WfpPreflightWindow -Hash 'A' -ElapsedSeconds $lastAdmissibleSecond -Previous $window
    if (!(Test-WfpPreflightWindowReady -Window $window -ElapsedSeconds $lastAdmissibleSecond)) {
        throw 'WFP preflight failed to admit matching inventory samples within its deadline.'
    }
    if (Test-WfpPreflightWindowReady -Window $window -ElapsedSeconds $script:WfpPreflightTimeoutSeconds) {
        throw 'WFP preflight accepted a sample after its bounded deadline.'
    }
}

function Get-WfpPreflightCandidate {
    # Hosted Windows policy can change before a native sandbox has run. Do not
    # turn a brief initial observation into a cleanup baseline: sample the
    # complete semantic inventory for at least 300 seconds of matching samples,
    # refusing admission if no such window is observed within 900 seconds. A
    # standalone runner control observed drift after a quiet first minute, even
    # before its socket probes and without launching any native sandbox. Admission
    # happens strictly before native fixture effects; the baseline is never rebased.
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $window = $null
    $attempt = 0
    $previous = $null
    $transitions = 0
    while ($clock.Elapsed.TotalSeconds -lt $script:WfpPreflightTimeoutSeconds) {
        $attempt++
        $samplePath = Join-Path $stateDir "wfp-preflight-$attempt.xml"
        try {
            netsh wfp show state "file=$samplePath" | Out-Null
            if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $samplePath -PathType Leaf)) {
                throw "Could not record preflight WFP state sample $attempt"
            }
            $fingerprint = Get-WfpPolicyFingerprint -Path $samplePath
            $elapsed = $clock.Elapsed.TotalSeconds
            if ($null -ne $previous -and $previous.Hash -cne $fingerprint.Hash) {
                $transitions++
                if ($transitions -le $script:WfpPreflightDiagnosticLimit) {
                    # Only the existing fixed category/owner labels, counts and
                    # fingerprint prefixes reach the public diagnostic.
                    $message = Get-WfpDiagnosticMessage -Phase PreflightTransition -Evidence PointInTime -BeforeHash $previous.Hash -ObservedHash $fingerprint.Hash -ObjectCount $fingerprint.ObjectCount -Baseline $previous.Identities -Observed $fingerprint.Identities
                    Write-Host ("WFP preflight sample {0}, elapsed {1:F1}s: {2}" -f $attempt, $elapsed, $message)
                }
            }
            $previous = $fingerprint
            $window = Update-WfpPreflightWindow -Hash $fingerprint.Hash -ElapsedSeconds $elapsed -Previous $window
            if (Test-WfpPreflightWindowReady -Window $window -ElapsedSeconds $elapsed) {
                Write-Host ("WFP preflight admitted matching inventory samples spanning {0:F1}s across {1} samples (elapsed {2:F1}s, total samples {3}, transitions {4})." -f ($elapsed - $window.StableSince), $window.Count, $elapsed, $attempt, $transitions)
                return $fingerprint
            }
        } finally {
            if (Test-Path -LiteralPath $samplePath) {
                Remove-Item -LiteralPath $samplePath -Force -ErrorAction SilentlyContinue
            }
        }
        Start-Sleep -Seconds 5
    }
    # A malformed snapshot, unavailable sampling or failed command is not a
    # proven stability timeout. Only a meaningful set of valid samples enters
    # the dedicated failure classification.
    Write-Host ("WFP preflight exhausted: samples {0}, elapsed {1:F1}s, transitions {2} (at most {3} transition records emitted)." -f $attempt, $clock.Elapsed.TotalSeconds, $transitions, $script:WfpPreflightDiagnosticLimit)
    throw (New-WfpPreflightExhaustionException -SampleCount $attempt -TransitionCount $transitions)
}

function Save-StableWfpHostState {
    param([Parameter(Mandatory)][ValidateSet('before', 'observed', 'after')][string]$Suffix)

    # netsh can observe short-lived WFP objects while connections and provider
    # registrations are being torn down. Require two consecutive equal
    # semantic inventories so a transient sample cannot drive cleanup or make
    # an unchanged host look modified. A persistently changing inventory still
    # fails closed after the bounded observation window.
    $previousPath = $null
    $previousHash = $null
    $stablePath = Join-Path $stateDir "wfp-$Suffix.xml"
    $stableFingerprint = $null
    $attempts = 24
    try {
        for ($attempt = 1; $attempt -le $attempts; $attempt++) {
            $samplePath = Join-Path $stateDir "wfp-$Suffix-sample-$attempt.xml"
            netsh wfp show state "file=$samplePath" | Out-Null
            if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $samplePath)) {
                throw "Could not record $Suffix WFP state sample $attempt"
            }
            $fingerprint = Get-WfpPolicyFingerprint -Path $samplePath
            if ($previousHash -and $previousHash -ceq $fingerprint.Hash) {
                $stableFingerprint = $fingerprint
                if ($previousPath -and (Test-Path -LiteralPath $previousPath)) {
                    Remove-Item -LiteralPath $previousPath -Force
                }
                Move-Item -LiteralPath $samplePath -Destination $stablePath -Force
                break
            }
            if ($previousPath -and (Test-Path -LiteralPath $previousPath)) {
                Remove-Item -LiteralPath $previousPath -Force
            }
            $previousHash = $fingerprint.Hash
            $previousPath = $samplePath
            Start-Sleep -Milliseconds 500
        }
        if ($null -eq $stableFingerprint) {
            throw "WFP inventory did not remain stable across two consecutive samples for $Suffix after $attempts attempts"
        }
        $previousPath = $null
        Set-Content -LiteralPath (Join-Path $stateDir "wfp-policy-$Suffix.sha256") -Value $stableFingerprint.Hash -Encoding ascii
        Set-Content -LiteralPath (Join-Path $stateDir "wfp-policy-$Suffix.count") -Value $stableFingerprint.ObjectCount -Encoding ascii
        $stableFingerprint.Categories | ConvertTo-Json -Depth 3 -Compress |
            Set-Content -LiteralPath (Join-Path $stateDir "wfp-policy-$Suffix.categories.json") -Encoding utf8
        $stableFingerprint.Identities | ConvertTo-Json -Depth 3 -Compress |
            Set-Content -LiteralPath (Join-Path $stateDir "wfp-policy-$Suffix.identities.json") -Encoding utf8
    } finally {
        if ($previousPath -and (Test-Path -LiteralPath $previousPath)) {
            Remove-Item -LiteralPath $previousPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-WfpBaselineRestored {
    param(
        [Parameter(Mandatory)][string]$ExpectedHash,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )

    # WFP and networking can retain short-lived policy objects after the
    # sandbox process exits. Accept cleanup only after the complete semantic
    # inventory matches the pre-test baseline twice consecutively. If it does
    # not return within the bounded window, the caller captures the remaining
    # state and applies the strict registration/reference checks below.
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    $previousHash = $null
    $attempt = 0
    while ([DateTime]::UtcNow -lt $deadline) {
        $attempt++
        $samplePath = Join-Path $stateDir "wfp-observed-baseline-wait-$attempt.xml"
        try {
            netsh wfp show state "file=$samplePath" | Out-Null
            if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $samplePath)) {
                throw "Could not record WFP baseline-wait sample $attempt"
            }
            $fingerprint = Get-WfpPolicyFingerprint -Path $samplePath
            if ($previousHash -ceq $ExpectedHash -and $fingerprint.Hash -ceq $ExpectedHash) {
                return $true
            }
            $previousHash = $fingerprint.Hash
        } finally {
            if (Test-Path -LiteralPath $samplePath) {
                Remove-Item -LiteralPath $samplePath -Force -ErrorAction SilentlyContinue
            }
        }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Save-WindowsHostState {
    param([Parameter(Mandatory)][ValidateSet('before', 'observed', 'after')][string]$Suffix)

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
    Save-StableWfpHostState -Suffix $Suffix
}

function ConvertTo-WfpGuidText {
    param([AllowNull()][string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    try { return ([Guid]::Parse($Value)).ToString('D').ToLowerInvariant() }
    catch { return '' }
}

function Get-WfpMxcCleanupPlan {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$AddedIdentities,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$ObservedIdentities,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$BaselineIdentities,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$RemovedIdentities
    )

    $unsafe = [System.Collections.Generic.List[string]]::new()
    $baselineKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $registrationKeys = @{
        providers = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        sublayers = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        providerContexts = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    }
    $filterKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $mxcProviderKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $mxcSublayerKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $mxcReferencedContextKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $mpssvcContextKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

    # These stable WFP identities are documented by the pinned MXC source.
    # Display names are never accepted as cleanup authority.
    [void]$mxcProviderKeys.Add('2f8c6d14-3b7e-4a59-9c08-1d4e7a6b2f30')
    [void]$mxcSublayerKeys.Add('7b1e9a2c-9d4f-4c8a-b321-5e6d2f8a1c44')

    foreach ($identity in $ObservedIdentities | Where-Object {
        $_.Category -ceq 'providerContexts' -and $_.IsMpsSvcContext
    }) {
        $key = ConvertTo-WfpGuidText $identity.Key
        if ($key) { [void]$mpssvcContextKeys.Add($key) }
    }

    foreach ($identity in $BaselineIdentities) {
        $key = ConvertTo-WfpGuidText $identity.Key
        if ($key) { [void]$baselineKeys.Add("$($identity.Category)|$key") }
    }
    $removedRegistrations = @($RemovedIdentities | Where-Object {
        $_.Category -in @('providers', 'sublayers', 'providerContexts') -and !$_.IsMpsSvcContext
    })
    if ($removedRegistrations.Count) {
        $unsafe.Add("$($removedRegistrations.Count) pre-test WFP registrations disappeared during the test")
    }

    foreach ($identity in $AddedIdentities | Where-Object { $_.Category -ceq 'providers' }) {
        $key = ConvertTo-WfpGuidText $identity.Key
        if (!(Test-WfpMxcProviderKey $key)) {
            if ($identity.Owner -ceq 'mxc') {
                $unsafe.Add('new MXC-labeled provider does not use the pinned MXC provider GUID')
            }
            continue
        }
        if ($baselineKeys.Contains("providers|$key")) {
            $unsafe.Add('changed MXC provider reused a GUID present in the pre-test baseline')
            continue
        }
        [void]$registrationKeys.providers.Add($key)
    }

    foreach ($identity in $AddedIdentities | Where-Object { $_.Category -ceq 'sublayers' }) {
        $key = ConvertTo-WfpGuidText $identity.Key
        $providerKey = ConvertTo-WfpGuidText $identity.ProviderKey
        $ownedByMxc = $mxcProviderKeys.Contains($providerKey)
        if (!$ownedByMxc) {
            if ($identity.Owner -ceq 'mxc' -or (Test-WfpMxcSublayerKey $key)) {
                $unsafe.Add('new MXC-labeled sublayer has no exact MXC provider linkage')
            }
            continue
        }
        if (!$key) {
            $unsafe.Add('new MXC sublayer has no valid GUID')
            continue
        }
        if ($baselineKeys.Contains("sublayers|$key")) {
            $unsafe.Add('changed MXC sublayer reused a GUID present in the pre-test baseline')
            continue
        }
        [void]$registrationKeys.sublayers.Add($key)
        [void]$mxcSublayerKeys.Add($key)
    }

    # Track context references only to refuse ambiguous cleanup. A filter
    # reference proves use, not registration ownership.
    foreach ($identity in $AddedIdentities | Where-Object { $_.Category -ceq 'filters' }) {
        $providerKey = ConvertTo-WfpGuidText $identity.ProviderKey
        if (Test-WfpMxcProviderKey $providerKey) {
            $contextKey = ConvertTo-WfpGuidText $identity.ProviderContextKey
            if ($contextKey) { [void]$mxcReferencedContextKeys.Add($contextKey) }
        }
    }

    foreach ($identity in $AddedIdentities | Where-Object { $_.Category -ceq 'providerContexts' }) {
        # MPSSVC contexts are never cleanup targets and are not sandbox-owned.
        if ($identity.IsMpsSvcContext) { continue }
        $key = ConvertTo-WfpGuidText $identity.Key
        $providerKey = ConvertTo-WfpGuidText $identity.ProviderKey
        $ownedByMxc = Test-WfpMxcProviderKey $providerKey
        if (!$ownedByMxc) {
            if ($identity.Owner -ceq 'mxc' -or $mxcReferencedContextKeys.Contains($key)) {
                $unsafe.Add('new MXC-referenced provider context has no exact MXC provider linkage')
            }
            continue
        }
        if (!$key) {
            $unsafe.Add('new MXC provider context has no valid GUID')
            continue
        }
        if ($baselineKeys.Contains("providerContexts|$key")) {
            $unsafe.Add('changed MXC provider context reused a GUID present in the pre-test baseline')
            continue
        }
        [void]$registrationKeys.providerContexts.Add($key)
    }

    foreach ($identity in $AddedIdentities | Where-Object { $_.Category -ceq 'filters' }) {
        $providerKey = ConvertTo-WfpGuidText $identity.ProviderKey
        $subLayerKey = ConvertTo-WfpGuidText $identity.SubLayerKey
        $contextKey = ConvertTo-WfpGuidText $identity.ProviderContextKey
        $isExactMxcFilter = Test-WfpMxcProviderKey $providerKey
        $referencesMxcRegistration = $isExactMxcFilter -or
            ($subLayerKey -and $mxcSublayerKeys.Contains($subLayerKey)) -or
            ($contextKey -and $registrationKeys.providerContexts.Contains($contextKey))
        if (!$referencesMxcRegistration) { continue }

        if ($contextKey -and $mpssvcContextKeys.Contains($contextKey)) {
            $unsafe.Add('a newly added MXC filter references a Windows Firewall runtime provider context')
            continue
        }

        $key = ConvertTo-WfpGuidText $identity.Key
        if ($key -and $baselineKeys.Contains("filters|$key")) {
            $unsafe.Add('changed MXC-referencing filter reused a GUID present in the pre-test baseline')
            continue
        }
        if (!$isExactMxcFilter -or !$key) {
            $unsafe.Add('an added filter references MXC state without an exact MXC provider GUID')
            continue
        }
        [void]$filterKeys.Add($key)
    }

    foreach ($identity in $ObservedIdentities) {
        $key = ConvertTo-WfpGuidText $identity.Key
        $isCleanupRegistration =
            ($identity.Category -ceq 'providers' -and $registrationKeys.providers.Contains($key)) -or
            ($identity.Category -ceq 'sublayers' -and $registrationKeys.sublayers.Contains($key)) -or
            ($identity.Category -ceq 'providerContexts' -and $registrationKeys.providerContexts.Contains($key))
        if ($isCleanupRegistration) { continue }

        $providerKey = ConvertTo-WfpGuidText $identity.ProviderKey
        $subLayerKey = ConvertTo-WfpGuidText $identity.SubLayerKey
        $contextKey = ConvertTo-WfpGuidText $identity.ProviderContextKey
        $referencesNewRegistration =
            ($providerKey -and $registrationKeys.providers.Contains($providerKey)) -or
            ($subLayerKey -and $registrationKeys.sublayers.Contains($subLayerKey)) -or
            ($contextKey -and $registrationKeys.providerContexts.Contains($contextKey))
        if (!$referencesNewRegistration) { continue }

        $isCleanupFilter = $identity.Category -ceq 'filters' -and
            $filterKeys.Contains((ConvertTo-WfpGuidText $identity.Key))
        if (!$isCleanupFilter) {
            $unsafe.Add('an unowned WFP object references a newly added MXC registration')
        }
    }

    [PSCustomObject]@{
        ProviderKeys = [Guid[]]@($registrationKeys.providers | ForEach-Object { [Guid]::Parse($_) })
        SubLayerKeys = [Guid[]]@($registrationKeys.sublayers | ForEach-Object { [Guid]::Parse($_) })
        ProviderContextKeys = [Guid[]]@($registrationKeys.providerContexts | ForEach-Object { [Guid]::Parse($_) })
        FilterKeys = [Guid[]]@($filterKeys | ForEach-Object { [Guid]::Parse($_) })
        Unsafe = @($unsafe | Sort-Object -Unique)
    }
}

function Test-WfpMxcCleanupPlanner {
    $providerKey = '{2f8c6d14-3b7e-4a59-9c08-1d4e7a6b2f30}'
    $subLayerKey = '{7b1e9a2c-9d4f-4c8a-b321-5e6d2f8a1c44}'
    $contextKey = '{8d6a28d7-e0d2-48ea-9389-026e79c84936}'
    $filterKey = '{8d6a28d7-e0d2-48ea-9389-026e79c84933}'
    $unrelatedFilterKey = '{8d6a28d7-e0d2-48ea-9389-026e79c84934}'
    $provider = [PSCustomObject]@{
        Category = 'providers'; Owner = 'mxc'; DisplayName = 'Tessera Sandbox Provider';
        Key = $providerKey; ProviderKey = ''; SubLayerKey = ''; ProviderContextKey = ''
    }
    $subLayer = [PSCustomObject]@{
        Category = 'sublayers'; Owner = 'mxc'; DisplayName = 'Tessera Sandbox SubLayer';
        Key = $subLayerKey; ProviderKey = $providerKey; SubLayerKey = ''; ProviderContextKey = ''
    }
    $context = [PSCustomObject]@{
        Category = 'providerContexts'; Owner = 'other'; DisplayName = '';
        Key = $contextKey; ProviderKey = $providerKey; SubLayerKey = ''; ProviderContextKey = ''
    }
    $filter = [PSCustomObject]@{
        Category = 'filters'; Owner = 'mxc'; DisplayName = 'MXC Sandbox Filter';
        Key = $filterKey; ProviderKey = $providerKey; SubLayerKey = $subLayerKey; ProviderContextKey = $contextKey
    }
    $unrelatedFilter = [PSCustomObject]@{
        Category = 'filters'; Owner = 'windows'; DisplayName = 'Windows Network Filter';
        Key = $unrelatedFilterKey; ProviderKey = ''; SubLayerKey = ''; ProviderContextKey = ''
    }
    $plan = Get-WfpMxcCleanupPlan -AddedIdentities @($provider, $subLayer, $context, $filter, $unrelatedFilter) -ObservedIdentities @($provider, $subLayer, $context, $filter, $unrelatedFilter) -BaselineIdentities @() -RemovedIdentities @()
    if ($plan.Unsafe.Count -or @($plan.ProviderKeys).Count -ne 1 -or @($plan.SubLayerKeys).Count -ne 1 -or @($plan.ProviderContextKeys).Count -ne 1 -or @($plan.FilterKeys).Count -ne 1) {
        throw 'WFP cleanup planner did not isolate exact MXC registrations and their referencing filter.'
    }
    if (@($plan.FilterKeys | Where-Object { $_ -eq [Guid]::Parse($unrelatedFilterKey) }).Count) {
        throw 'WFP cleanup planner selected an unrelated Windows filter.'
    }

    $foreignFilter = [PSCustomObject]@{
        Category = 'filters'; Owner = 'windows'; DisplayName = 'Unowned filter';
        Key = '{8d6a28d7-e0d2-48ea-9389-026e79c84935}'; ProviderKey = ''; SubLayerKey = $subLayerKey; ProviderContextKey = ''
    }
    $unsafePlan = Get-WfpMxcCleanupPlan -AddedIdentities @($provider, $subLayer, $context, $filter, $foreignFilter) -ObservedIdentities @($provider, $subLayer, $context, $filter, $foreignFilter) -BaselineIdentities @() -RemovedIdentities @()
    if (!$unsafePlan.Unsafe.Count) {
        throw 'WFP cleanup planner accepted a non-MXC filter that references an MXC registration.'
    }

    $foreignProviderKey = '{8d6a28d7-e0d2-48ea-9389-026e79c84937}'
    $foreignProvider = [PSCustomObject]@{
        Category = 'providers'; Owner = 'mxc'; DisplayName = 'Tessera Sandbox Provider';
        Key = $foreignProviderKey; ProviderKey = ''; SubLayerKey = ''; ProviderContextKey = ''
    }
    $foreignChildSublayer = [PSCustomObject]@{
        Category = 'sublayers'; Owner = 'mxc'; DisplayName = 'Tessera Sandbox SubLayer';
        Key = '{8d6a28d7-e0d2-48ea-9389-026e79c84938}'; ProviderKey = $foreignProviderKey; SubLayerKey = ''; ProviderContextKey = ''
    }
    $foreignChildPlan = Get-WfpMxcCleanupPlan -AddedIdentities @($foreignChildSublayer) -ObservedIdentities @($foreignChildSublayer) -BaselineIdentities @($foreignProvider) -RemovedIdentities @()
    if (!$foreignChildPlan.Unsafe.Count -or @($foreignChildPlan.SubLayerKeys).Count) {
        throw 'WFP cleanup planner trusted an MXC-like name inherited from a pre-existing foreign provider.'
    }
    $foreignKnownSublayer = [PSCustomObject]@{
        Category = 'sublayers'; Owner = 'other'; DisplayName = '';
        Key = $subLayerKey; ProviderKey = $foreignProviderKey; SubLayerKey = ''; ProviderContextKey = ''
    }
    $foreignKnownSublayerPlan = Get-WfpMxcCleanupPlan -AddedIdentities @($foreignKnownSublayer) -ObservedIdentities @($foreignKnownSublayer) -BaselineIdentities @($foreignProvider) -RemovedIdentities @()
    if (!$foreignKnownSublayerPlan.Unsafe.Count -or @($foreignKnownSublayerPlan.SubLayerKeys).Count) {
        throw 'WFP cleanup planner accepted a known MXC sublayer GUID linked to a different provider.'
    }

    $changedProvider = [PSCustomObject]@{
        Category = 'providers'; Owner = 'mxc'; DisplayName = 'Tessera Sandbox Provider changed';
        Key = $providerKey; ProviderKey = ''; SubLayerKey = ''; ProviderContextKey = ''
    }
    $baselineProvider = [PSCustomObject]@{
        Category = 'providers'; Owner = 'mxc'; DisplayName = 'Tessera Sandbox Provider';
        Key = $providerKey; ProviderKey = ''; SubLayerKey = ''; ProviderContextKey = ''
    }
    $changedProviderPlan = Get-WfpMxcCleanupPlan -AddedIdentities @($changedProvider) -ObservedIdentities @($changedProvider) -BaselineIdentities @($baselineProvider) -RemovedIdentities @($baselineProvider)
    if (!$changedProviderPlan.Unsafe.Count -or @($changedProviderPlan.ProviderKeys).Count) {
        throw 'WFP cleanup planner selected a provider GUID present in the pre-test baseline.'
    }

    $removedProviderArguments = @{
        AddedIdentities = @()
        ObservedIdentities = @()
        BaselineIdentities = @($baselineProvider)
        RemovedIdentities = @($baselineProvider)
    }
    $removedProviderPlan = Get-WfpMxcCleanupPlan @removedProviderArguments
    if (
        !$removedProviderPlan.Unsafe.Count -or
        @($removedProviderPlan.ProviderKeys).Count -or
        @($removedProviderPlan.SubLayerKeys).Count -or
        @($removedProviderPlan.ProviderContextKeys).Count -or
        @($removedProviderPlan.FilterKeys).Count
    ) {
        throw 'WFP cleanup planner accepted a removed baseline provider without replacement.'
    }

    $mpssvcBefore = [PSCustomObject]@{
        Category = 'providerContexts'; Owner = 'windows'; DisplayName = 'MPSSVC'; IsMpsSvcContext = $true
        Key = '{8d6a28d7-e0d2-48ea-9389-026e79c84941}'; ProviderKey = ''; SubLayerKey = ''; ProviderContextKey = ''
    }
    $mpssvcAfter = [PSCustomObject]@{
        Category = 'providerContexts'; Owner = 'windows'; DisplayName = 'MPSSVC'; IsMpsSvcContext = $true
        Key = '{8d6a28d7-e0d2-48ea-9389-026e79c84942}'; ProviderKey = ''; SubLayerKey = ''; ProviderContextKey = ''
    }
    $mpssvcChurnPlan = Get-WfpMxcCleanupPlan -AddedIdentities @($provider, $subLayer, $context, $filter, $unrelatedFilter, $mpssvcAfter) -ObservedIdentities @($provider, $subLayer, $context, $filter, $unrelatedFilter, $mpssvcAfter) -BaselineIdentities @($mpssvcBefore) -RemovedIdentities @($mpssvcBefore)
    if ($mpssvcChurnPlan.Unsafe.Count -or
        @($mpssvcChurnPlan.ProviderKeys).Count -ne 1 -or
        @($mpssvcChurnPlan.SubLayerKeys).Count -ne 1 -or
        @($mpssvcChurnPlan.ProviderContextKeys).Count -ne 1 -or
        @($mpssvcChurnPlan.FilterKeys).Count -ne 1) {
        throw 'WFP cleanup planner failed to isolate exact MXC cleanup targets alongside MPSSVC context churn.'
    }
    $mpssvcReferencedFilter = [PSCustomObject]@{
        Category = 'filters'; Owner = 'mxc'; DisplayName = 'MXC Sandbox Filter'; IsMpsSvcContext = $false
        Key = $filterKey; ProviderKey = $providerKey; SubLayerKey = $subLayerKey; ProviderContextKey = $mpssvcAfter.Key
    }
    $mpssvcReferencePlan = Get-WfpMxcCleanupPlan -AddedIdentities @($provider, $subLayer, $mpssvcAfter, $mpssvcReferencedFilter) -ObservedIdentities @($provider, $subLayer, $mpssvcAfter, $mpssvcReferencedFilter) -BaselineIdentities @() -RemovedIdentities @()
    if (!$mpssvcReferencePlan.Unsafe.Count -or @($mpssvcReferencePlan.ProviderContextKeys).Count) {
        throw 'WFP cleanup planner accepted a native MXC filter that borrows a Windows Firewall runtime context.'
    }

    $ambiguousContext = [PSCustomObject]@{
        Category = 'providerContexts'; Owner = 'other'; DisplayName = '';
        Key = '{8d6a28d7-e0d2-48ea-9389-026e79c84943}'; ProviderKey = ''; SubLayerKey = ''; ProviderContextKey = ''
        IsMpsSvcContext = $false
    }
    $ambiguousContextFilter = [PSCustomObject]@{
        Category = 'filters'; Owner = 'mxc'; DisplayName = 'MXC Sandbox Filter';
        Key = '{8d6a28d7-e0d2-48ea-9389-026e79c84944}'; ProviderKey = $providerKey; SubLayerKey = $subLayerKey; ProviderContextKey = $ambiguousContext.Key
    }
    $ambiguousContextPlan = Get-WfpMxcCleanupPlan -AddedIdentities @($provider, $subLayer, $ambiguousContext, $ambiguousContextFilter) -ObservedIdentities @($provider, $subLayer, $ambiguousContext, $ambiguousContextFilter) -BaselineIdentities @() -RemovedIdentities @()
    if (!$ambiguousContextPlan.Unsafe.Count -or @($ambiguousContextPlan.ProviderContextKeys).Count) {
        throw 'WFP cleanup planner deleted an MXC-referenced context without exact MXC provider ownership.'
    }

    $changedFilter = [PSCustomObject]@{
        Category = 'filters'; Owner = 'mxc'; DisplayName = 'MXC Sandbox Filter changed';
        Key = $filterKey; ProviderKey = $providerKey; SubLayerKey = $subLayerKey; ProviderContextKey = $contextKey
    }
    $baselineFilter = [PSCustomObject]@{
        Category = 'filters'; Owner = 'mxc'; DisplayName = 'MXC Sandbox Filter';
        Key = $filterKey; ProviderKey = $providerKey; SubLayerKey = $subLayerKey; ProviderContextKey = $contextKey
    }
    $changedFilterPlan = Get-WfpMxcCleanupPlan -AddedIdentities @($provider, $subLayer, $context, $changedFilter) -ObservedIdentities @($provider, $subLayer, $context, $changedFilter) -BaselineIdentities @($baselineFilter) -RemovedIdentities @($baselineFilter)
    if (!$changedFilterPlan.Unsafe.Count -or @($changedFilterPlan.FilterKeys).Count) {
        throw 'WFP cleanup planner selected a filter GUID present in the pre-test baseline.'
    }
}

function Restore-NewTestFirewallRules {
    param(
        [Parameter(Mandatory)][string]$BeforePath,
        [Parameter(Mandatory)][string]$ObservedPath
    )

    if ($env:GITHUB_ACTIONS -cne 'true' -or !$env:RUNNER_TEMP) {
        throw 'Refusing firewall-rule cleanup outside an isolated GitHub Actions runner.'
    }
    $testRuleNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($name in @(
        'rejentt_sandbox_offline_block_outbound',
        'rejentt_sandbox_offline_block_inbound',
        'rejentt_sandbox_offline_block_loopback_tcp',
        'rejentt_sandbox_offline_block_loopback_udp',
        'rejentt_sandbox_offline_allow_loopback_proxy'
    )) { [void]$testRuleNames.Add($name) }

    $beforeRules = @(Get-Content -LiteralPath $BeforePath -Raw | ConvertFrom-Json)
    $observedRules = @(Get-Content -LiteralPath $ObservedPath -Raw | ConvertFrom-Json)
    $beforeByName = @{}
    $observedByName = @{}
    foreach ($rule in $beforeRules) {
        $name = [string]$rule.Name
        if (!$beforeByName.ContainsKey($name)) { $beforeByName[$name] = [System.Collections.Generic.List[string]]::new() }
        $record = [ordered]@{
            Name = $rule.Name
            Enabled = $rule.Enabled
            Direction = $rule.Direction
            Action = $rule.Action
            Profile = $rule.Profile
            PolicyStoreSourceType = $rule.PolicyStoreSourceType
            PolicyStoreSource = $rule.PolicyStoreSource
        }
        [void]$beforeByName[$name].Add(($record | ConvertTo-Json -Compress))
    }
    foreach ($rule in $observedRules) {
        $name = [string]$rule.Name
        if (!$observedByName.ContainsKey($name)) { $observedByName[$name] = [System.Collections.Generic.List[string]]::new() }
        $record = [ordered]@{
            Name = $rule.Name
            Enabled = $rule.Enabled
            Direction = $rule.Direction
            Action = $rule.Action
            Profile = $rule.Profile
            PolicyStoreSourceType = $rule.PolicyStoreSourceType
            PolicyStoreSource = $rule.PolicyStoreSource
        }
        [void]$observedByName[$name].Add(($record | ConvertTo-Json -Compress))
    }
    $allNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $beforeByName.Keys) { [void]$allNames.Add($name) }
    foreach ($name in $observedByName.Keys) { [void]$allNames.Add($name) }
    $addedTestRuleNames = [System.Collections.Generic.List[string]]::new()
    $unknownAddedRuleCount = 0
    $removedRuleCount = 0
    $modifiedRuleCount = 0
    foreach ($name in $allNames) {
        $beforeRecords = if ($beforeByName.ContainsKey($name)) { @($beforeByName[$name] | Sort-Object) -join "`n" } else { '' }
        $observedRecords = if ($observedByName.ContainsKey($name)) { @($observedByName[$name] | Sort-Object) -join "`n" } else { '' }
        if (!$beforeRecords -and $observedRecords) {
            if ($testRuleNames.Contains($name)) {
                [void]$addedTestRuleNames.Add($name)
            } else {
                $unknownAddedRuleCount++
            }
        } elseif ($beforeRecords -and !$observedRecords) {
            $removedRuleCount++
        } elseif ($beforeRecords -cne $observedRecords) {
            $modifiedRuleCount++
        }
    }
    if ($unknownAddedRuleCount -or $removedRuleCount -or $modifiedRuleCount) {
        throw "Firewall state contained $unknownAddedRuleCount added rules outside the native fixture's exact rule names, $removedRuleCount removed rules, and $modifiedRuleCount modified existing rules."
    }
    if ($addedTestRuleNames.Count) {
        Remove-NetFirewallRule -Name $addedTestRuleNames.ToArray() -ErrorAction Stop
    }
    return $addedTestRuleNames.Count
}

function Remove-WfpRegistrations {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][Guid[]]$ProviderKeys,
        [Parameter(Mandatory)][AllowEmptyCollection()][Guid[]]$SubLayerKeys,
        [Parameter(Mandatory)][AllowEmptyCollection()][Guid[]]$ProviderContextKeys,
        [Parameter(Mandatory)][AllowEmptyCollection()][Guid[]]$FilterKeys
    )

    if ($ProviderKeys.Count -eq 0 -and $SubLayerKeys.Count -eq 0 -and $ProviderContextKeys.Count -eq 0 -and $FilterKeys.Count -eq 0) { return }
    if ($env:GITHUB_ACTIONS -cne 'true' -or !$env:RUNNER_TEMP) {
        throw 'Refusing WFP cleanup outside an isolated GitHub Actions runner.'
    }
    if (-not ('RejenttWfpCleanup' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class RejenttWfpCleanup
{
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint FwpmEngineOpen0(
        string serverName, uint authnService, IntPtr authIdentity,
        IntPtr session, out IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmEngineClose0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmProviderContextDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll", ExactSpelling = true)] private static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);

    private static void EnsureSuccess(uint result, string operation)
    {
        if (result != 0) throw new InvalidOperationException(operation + " returned 0x" + result.ToString("X8"));
    }

    public static void Remove(Guid[] subLayerKeys, Guid[] providerContextKeys, Guid[] providerKeys, Guid[] filterKeys)
    {
        IntPtr engine;
        EnsureSuccess(FwpmEngineOpen0(null, 0xffffffffu, IntPtr.Zero, IntPtr.Zero, out engine), "FwpmEngineOpen0");
        bool transactionStarted = false;
        bool committed = false;
        try
        {
            EnsureSuccess(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
            transactionStarted = true;
            // PSEC owns filter lifetime, but a controller crash can leave
            // persistent filters behind after its process environment closes.
            // Delete only filter GUIDs proven absent from the pre-test snapshot,
            // before removing the exact newly-created registrations they use.
            foreach (var key in filterKeys)
            {
                var deleteKey = key;
                var result = FwpmFilterDeleteByKey0(engine, ref deleteKey);
                if (result != 0 && result != 0x80320003u && result != 0x80320008u)
                    EnsureSuccess(result, "FwpmFilterDeleteByKey0");
            }
            foreach (var key in subLayerKeys)
            {
                var deleteKey = key;
                var result = FwpmSubLayerDeleteByKey0(engine, ref deleteKey);
                if (result != 0 && result != 0x80320007u) EnsureSuccess(result, "FwpmSubLayerDeleteByKey0");
            }
            foreach (var key in providerContextKeys)
            {
                var deleteKey = key;
                var result = FwpmProviderContextDeleteByKey0(engine, ref deleteKey);
                if (result != 0 && result != 0x80320006u) EnsureSuccess(result, "FwpmProviderContextDeleteByKey0");
            }
            foreach (var key in providerKeys)
            {
                var deleteKey = key;
                var result = FwpmProviderDeleteByKey0(engine, ref deleteKey);
                if (result != 0 && result != 0x80320005u) EnsureSuccess(result, "FwpmProviderDeleteByKey0");
            }
            EnsureSuccess(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0");
            committed = true;
        }
        finally
        {
            if (transactionStarted && !committed) FwpmTransactionAbort0(engine);
            FwpmEngineClose0(engine);
        }
    }
}
'@
    }
    [RejenttWfpCleanup]::Remove($SubLayerKeys, $ProviderContextKeys, $ProviderKeys, $FilterKeys)
}

function Get-WfpDiagnosticMessage {
    param(
        [Parameter(Mandatory)][string]$Phase,
        [Parameter(Mandatory)][ValidateSet('PointInTime', 'SavedPreEffect')][string]$Evidence,
        [Parameter(Mandatory)][string]$BeforeHash,
        [Parameter(Mandatory)][string]$ObservedHash,
        [Parameter(Mandatory)][int]$ObjectCount,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Baseline,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Observed
    )

    # Only fixed labels and actual hash prefixes may reach CI output. Verify
    # even the persisted identity records before forming printable buckets.
    $categories = @('providers', 'sublayers', 'layers', 'callouts', 'providerContexts', 'filters')
    $owners = @('rejentt', 'codex', 'mxc', 'windows', 'other')
    if ($Phase -cnotin @('PreEffectCollection', 'PreflightTransition', 'IdleControl', 'BeforeNativeEffects', 'AfterAppServer', 'AfterFilesystem', 'AfterHostNetworkControl', 'AfterReferenceNetwork', 'AfterRestrictedNetwork', 'AfterEnabledTcp', 'AfterNetwork', 'BeforeControllerCrash', 'AfterControllerCrash', 'AfterIntegrated', 'AfterCleanup') -or
        $BeforeHash -cnotmatch '^[0-9A-F]{64}$' -or $ObservedHash -cnotmatch '^[0-9A-F]{64}$' -or
        $ObjectCount -lt 0 -or $ObjectCount -ne $Observed.Count) {
        throw 'Invalid WFP diagnostic comparison metadata.'
    }
    $beforeCounts = @{}
    $observedCounts = @{}
    foreach ($entry in @(
        @{ Identities = $Baseline; Counts = $beforeCounts },
        @{ Identities = $Observed; Counts = $observedCounts }
    )) {
        foreach ($identity in $entry.Identities) {
            if ($identity.Category -isnot [string] -or $identity.Owner -isnot [string] -or
                $identity.Fingerprint -isnot [string] -or $identity.Category -cnotin $categories -or
                $identity.Owner -cnotin $owners -or $identity.Fingerprint -cnotmatch '^[0-9A-F]{64}$') {
                throw 'Invalid WFP diagnostic identity metadata.'
            }
            # Multiplicity is semantic: generated WFP object handles, display
            # names, account information and raw XML never enter the message.
            $key = "$($identity.Category)|$($identity.Owner)|$($identity.Fingerprint)"
            $entry.Counts[$key] = [int]$entry.Counts[$key] + 1
        }
    }
    $buckets = @{}
    foreach ($key in @(@($beforeCounts.Keys) + @($observedCounts.Keys) | Sort-Object -Unique)) {
        $delta = [int]$observedCounts[$key] - [int]$beforeCounts[$key]
        if ($delta -ne 0) {
            $parts = $key.Split('|')
            $category = $parts[0]
            $owner = $parts[1]
            $direction = if ($delta -gt 0) { 'added' } else { 'removed' }
            $bucket = "$direction/$category/$owner"
            $buckets[$bucket] = [int]$buckets[$bucket] + [Math]::Abs($delta)
        }
    }
    $changes = @($buckets.Keys | Sort-Object | ForEach-Object { "$_=$($buckets[$_])" })
    $description = if ($Evidence -ceq 'SavedPreEffect') {
        'saved pre-effect comparison, not qualification or cleanup evidence'
    } else {
        'point-in-time, not stability or cleanup evidence'
    }
    return "WFP diagnostic $Phase ($description): objects=$ObjectCount, fingerprint=$($ObservedHash.Substring(0,12)), baseline=$($BeforeHash.Substring(0,12)), deltas=$($changes -join ', ')"
}

function Test-WfpDiagnosticMessage {
    # Deterministic semantic multiplicity, order and redaction checks without
    # capturing WFP state or reading any real host identity.
    $privateCanary = 'PRIVATE-WFP-IDENTIFIER-DO-NOT-LOG'
    $first = [PSCustomObject]@{
        Category = 'filters'; Owner = 'mxc'; Fingerprint = ('1' * 64)
        DisplayName = $privateCanary; Key = $privateCanary; ProviderKey = $privateCanary
    }
    $second = [PSCustomObject]@{
        Category = 'filters'; Owner = 'windows'; Fingerprint = ('2' * 64)
        DisplayName = $privateCanary; Key = $privateCanary; ProviderKey = $privateCanary
    }
    $before = ('A' * 64)
    $observed = ('B' * 64)
    $message = Get-WfpDiagnosticMessage -Phase BeforeNativeEffects -Evidence SavedPreEffect -BeforeHash $before -ObservedHash $observed -ObjectCount 3 -Baseline @($first, $first) -Observed @($second, $first, $second)
    $expected = 'WFP diagnostic BeforeNativeEffects (saved pre-effect comparison, not qualification or cleanup evidence): objects=3, fingerprint=BBBBBBBBBBBB, baseline=AAAAAAAAAAAA, deltas=added/filters/windows=2, removed/filters/mxc=1'
    if ($message -cne $expected -or $message.Contains($privateCanary) -or $message.Contains($before) -or $message.Contains($observed)) {
        throw 'WFP diagnostic semantic multiplicity or redaction regression.'
    }
    # The final saved snapshots can have equal totals while registrations have
    # changed. Keep duplicate identities and never print their raw metadata.
    $final = Get-WfpDiagnosticMessage -Phase AfterCleanup -Evidence PointInTime -BeforeHash $before -ObservedHash $observed -ObjectCount 3 -Baseline @($first, $first, $second) -Observed @($second, $second, $second)
    $finalExpected = 'WFP diagnostic AfterCleanup (point-in-time, not stability or cleanup evidence): objects=3, fingerprint=BBBBBBBBBBBB, baseline=AAAAAAAAAAAA, deltas=added/filters/windows=2, removed/filters/mxc=2'
    if ($final -cne $finalExpected) { throw 'Final WFP diagnostic multiplicity or redaction regression.' }
    $transition = Get-WfpDiagnosticMessage -Phase PreflightTransition -Evidence PointInTime -BeforeHash $before -ObservedHash $observed -ObjectCount 3 -Baseline @($first, $first) -Observed @($second, $first, $second)
    $transitionExpected = 'WFP diagnostic PreflightTransition (point-in-time, not stability or cleanup evidence): objects=3, fingerprint=BBBBBBBBBBBB, baseline=AAAAAAAAAAAA, deltas=added/filters/windows=2, removed/filters/mxc=1'
    if ($transition -cne $transitionExpected -or $transition.Contains($privateCanary) -or $transition.Contains($before) -or $transition.Contains($observed)) {
        throw 'WFP preflight transition diagnostic redaction or multiplicity regression.'
    }
    $preflight = Get-WfpDiagnosticMessage -Phase PreEffectCollection -Evidence PointInTime -BeforeHash $before -ObservedHash $observed -ObjectCount 0 -Baseline @($first) -Observed @()
    if ($preflight -cne 'WFP diagnostic PreEffectCollection (point-in-time, not stability or cleanup evidence): objects=0, fingerprint=BBBBBBBBBBBB, baseline=AAAAAAAAAAAA, deltas=removed/filters/mxc=1') {
        throw 'Pre-effect WFP diagnostic phase or empty-inventory regression.'
    }
    $unchanged = Get-WfpDiagnosticMessage -Phase IdleControl -Evidence PointInTime -BeforeHash $before -ObservedHash $before -ObjectCount 2 -Baseline @($first, $second) -Observed @($second, $first)
    if ($unchanged -cne 'WFP diagnostic IdleControl (point-in-time, not stability or cleanup evidence): objects=2, fingerprint=AAAAAAAAAAAA, baseline=AAAAAAAAAAAA, deltas=') {
        throw 'WFP diagnostic order or checkpoint behavior regression.'
    }
    $rejected = $false
    try {
        $invalid = [PSCustomObject]@{ Category = $privateCanary; Owner = 'mxc'; Fingerprint = ('3' * 64) }
        $null = Get-WfpDiagnosticMessage -Phase BeforeNativeEffects -Evidence SavedPreEffect -BeforeHash $before -ObservedHash $observed -ObjectCount 1 -Baseline @($first) -Observed @($invalid)
    } catch {
        if ($_.Exception.Message -cne 'Invalid WFP diagnostic identity metadata.') {
            throw 'WFP diagnostic rejected metadata without safe redaction.'
        }
        $rejected = $true
    }
    if (!$rejected) { throw 'WFP diagnostic accepted an unrecognized identity label.' }
}

function Write-WfpDiagnosticCheckpoint {
    param(
        [Parameter(Mandatory)][string]$Phase,
        [switch]$RequireBaseline
    )

    # Ordinary checkpoints are diagnostic only. Capture also calls this with
    # RequireBaseline before admission, so known drift during the final full host
    # snapshot cannot be mistaken for a native execution cleanup failure.
    if ($env:GITHUB_ACTIONS -cne 'true' -or !(Test-Path -LiteralPath $stateDir -PathType Container)) {
        throw 'WFP checkpoint requires the captured disposable CI state directory.'
    }
    $beforeHash = (Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.sha256') -Raw).Trim()
    $baseline = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.identities.json') -Raw | ConvertFrom-Json)
    $samplePath = Join-Path $stateDir ("diagnostic-" + [Guid]::NewGuid().ToString('N') + '.xml')
    try {
        netsh wfp show state "file=$samplePath" | Out-Null
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $samplePath -PathType Leaf)) {
            throw 'Could not record point-in-time WFP checkpoint.'
        }
        $sample = Get-WfpPolicyFingerprint -Path $samplePath
        $message = Get-WfpDiagnosticMessage -Phase $Phase -Evidence PointInTime -BeforeHash $beforeHash -ObservedHash $sample.Hash -ObjectCount $sample.ObjectCount -Baseline $baseline -Observed $sample.Identities
        Write-Output $message
        $message >> $env:GITHUB_STEP_SUMMARY
        if ($sample.Hash -cne $beforeHash) {
            try {
                $fields = Get-WfpFieldDeltaMessage -BeforePath (Join-Path $stateDir 'wfp-before.xml') -ObservedPath $samplePath
                Write-Output "WFP checkpoint $Phase field comparison: $fields"
                "WFP checkpoint $Phase field comparison: $fields" >> $env:GITHUB_STEP_SUMMARY
            } catch {
                Write-Warning "WFP checkpoint $Phase field comparison INCONCLUSIVE."
            }
        }
        if ($RequireBaseline -and $sample.Hash -cne $beforeHash) {
            throw 'WFP policy changed after the preflight baseline; native qualification was not started.'
        }
    } finally {
        if (Test-Path -LiteralPath $samplePath) {
            Remove-Item -LiteralPath $samplePath -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($Action -eq 'Checkpoint') {
    if (!$Phase) { throw 'WFP diagnostic checkpoint requires a phase.' }
    try {
        Write-WfpDiagnosticCheckpoint -Phase $Phase
    } catch {
        # An unavailable diagnostic never relaxes the original Verify gate.
        $message = "WFP diagnostic $Phase INCONCLUSIVE: point-in-time sample unavailable."
        Write-Warning $message
        if ($env:GITHUB_STEP_SUMMARY) { $message >> $env:GITHUB_STEP_SUMMARY }
    }
    exit 0
}

if ($Action -eq 'Capture') {
    if (Test-Path -LiteralPath $stateDir) { throw 'Refusing to reuse a Windows host-state snapshot directory' }
    if (Test-Path -LiteralPath $testRoot) { throw 'Refusing to reuse a native MXC fixture directory' }
    New-Item -ItemType Directory -Path $stateDir | Out-Null
    try {
        Test-WfpDiagnosticMessage
        Test-WfpSemanticFingerprint -Root $stateDir
        Test-WfpMpsSvcFingerprintIntegrity
        Test-WfpMxcCleanupPlanner
        Test-WfpPreflightStability
        $candidate = Get-WfpPreflightCandidate
        Save-WindowsHostState -Suffix before
        $baseline = (Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.sha256') -Raw).Trim()
        if ($baseline -cne $candidate.Hash) {
            $baselineIdentities = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.identities.json') -Raw | ConvertFrom-Json)
            $baselineCount = [int](Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.count') -Raw)
            $message = Get-WfpDiagnosticMessage -Phase PreEffectCollection -Evidence PointInTime -BeforeHash $candidate.Hash -ObservedHash $baseline -ObjectCount $baselineCount -Baseline $candidate.Identities -Observed $baselineIdentities
            Write-Output $message
            $message >> $env:GITHUB_STEP_SUMMARY
            throw 'WFP policy changed during the full pre-test host snapshot; native qualification was not started.'
        }
        Write-WfpDiagnosticCheckpoint -Phase IdleControl -RequireBaseline
        if (Test-Path -LiteralPath $testRoot) { throw 'Native MXC fixture directory appeared during preflight; native qualification was not started.' }
        ('WFP preflight observed matching inventory samples spanning at least {0} seconds, confirmed against the complete pre-test host snapshot before native qualification.' -f $script:WfpPreflightStableSeconds) >> $env:GITHUB_STEP_SUMMARY
        "REJENTT_WINDOWS_SANDBOX_TEST_ROOT=$testRoot" >> $env:GITHUB_ENV
        "REJENTT_WINDOWS_SANDBOX_STATE_DIR=$stateDir" >> $env:GITHUB_ENV
        'Native x64 Windows MXC run is isolated; account, ACL, firewall, and WFP policy state were captured.' >> $env:GITHUB_STEP_SUMMARY
    } catch [WfpPreflightStabilityTimeout] {
        # Do not report the specialized outcome if admission left any native
        # fixture or snapshot state behind. No workload has been authorized.
        Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction Stop
        if ((Test-Path -LiteralPath $stateDir) -or (Test-Path -LiteralPath $testRoot)) {
            throw 'WFP stability timeout could not be isolated to pre-effect admission.'
        }
        Write-Warning $_.Exception.Message
        exit 42
    } catch {
        Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
    exit 0
}

$failures = [System.Collections.Generic.List[string]]::new()
try {
    Test-WfpSemanticFingerprint -Root $stateDir
    Test-WfpMxcCleanupPlanner
    if (Test-Path -LiteralPath $testRoot) {
        $failures.Add('The isolated native MXC fixture directory remains after packaged sandbox cleanup; preserving it for diagnosis and retry.')
    }
    try {
        Save-WindowsHostState -Suffix observed
    } catch {
        $failures.Add("Could not capture Windows host state after native MXC verification: $($_.Exception.Message)")
    }
    try {
        if (!(Test-Path -LiteralPath (Join-Path $stateDir 'firewall-rules-observed.json'))) {
            throw 'The post-test firewall-rule inventory is unavailable; refusing unverified cleanup.'
        }
        $removedFirewallRules = Restore-NewTestFirewallRules -BeforePath (Join-Path $stateDir 'firewall-rules-before.json') -ObservedPath (Join-Path $stateDir 'firewall-rules-observed.json')
        if ($removedFirewallRules) {
            "Removed $removedFirewallRules newly-added, exact-name native sandbox firewall rules from the temporary runner." >> $env:GITHUB_STEP_SUMMARY
        }
    } catch {
        $failures.Add("Could not safely restore Windows firewall rules after native MXC verification: $($_.Exception.Message)")
    }
    # Firewall cleanup can remove its own WFP filters. Base registration
    # cleanup on a stable post-firewall inventory rather than the earlier
    # snapshot, which is retained only to identify exact firewall rule deltas.
    $stableObservedWfp = $false
    $wfpBaselineRestoredAfterWait = $false
    $beforeWfpPolicy = Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.sha256') -Raw
    $beforeCount = (Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.count') -Raw).Trim()
    try {
        # Allow PSEC process-environment teardown to drain, then remove only
        # exact WFP GUIDs proven absent from the pre-test inventory.
        $wfpBaselineRestoredAfterWait = Test-WfpBaselineRestored -ExpectedHash $beforeWfpPolicy.Trim() -TimeoutSeconds 60
        if (!$wfpBaselineRestoredAfterWait) {
            Save-StableWfpHostState -Suffix observed
        }
        $stableObservedWfp = $true
    } catch {
        $failures.Add("Could not capture a stable WFP state after temporary firewall cleanup: $($_.Exception.Message)")
    }
    if ($stableObservedWfp -and !$wfpBaselineRestoredAfterWait) {
        $observedWfpPolicy = Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-observed.sha256') -Raw
        if ($beforeWfpPolicy.Trim() -ne $observedWfpPolicy.Trim()) {
            $observedCount = (Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-observed.count') -Raw).Trim()
            $beforeCategories = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.categories.json') -Raw | ConvertFrom-Json)
            $observedCategories = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-observed.categories.json') -Raw | ConvertFrom-Json)
            $categoryChanges = [System.Collections.Generic.List[string]]::new()
            $changedCategoryNames = [System.Collections.Generic.List[string]]::new()
            foreach ($category in $beforeCategories) {
                $observedCategory = $observedCategories | Where-Object { $_.Name -ceq $category.Name } | Select-Object -First 1
                if ($null -eq $observedCategory) {
                    $categoryChanges.Add("$($category.Name) missing-after")
                    $changedCategoryNames.Add($category.Name)
                } elseif ($category.Hash -cne $observedCategory.Hash) {
                    $delta = [int]$observedCategory.ObjectCount - [int]$category.ObjectCount
                    $categoryChanges.Add("$($category.Name) count-delta=$delta")
                    $changedCategoryNames.Add($category.Name)
                }
            }
            $beforeIdentities = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.identities.json') -Raw | ConvertFrom-Json)
            $observedIdentities = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-observed.identities.json') -Raw | ConvertFrom-Json)
            $beforeIdentitySet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $observedIdentitySet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($identity in $beforeIdentities) {
                [void]$beforeIdentitySet.Add("$($identity.Category)|$($identity.Fingerprint)")
            }
            foreach ($identity in $observedIdentities) {
                [void]$observedIdentitySet.Add("$($identity.Category)|$($identity.Fingerprint)")
            }
            $addedIdentities = @($observedIdentities | Where-Object {
                !$beforeIdentitySet.Contains("$($_.Category)|$($_.Fingerprint)")
            })
            $removedIdentities = @($beforeIdentities | Where-Object {
                !$observedIdentitySet.Contains("$($_.Category)|$($_.Fingerprint)")
            })
            $identityDeltas = @{}
            foreach ($identity in $beforeIdentities) {
                if (!$observedIdentitySet.Contains("$($identity.Category)|$($identity.Fingerprint)")) {
                    $bucket = "removed/$($identity.Category)/$($identity.Owner)"
                    $identityDeltas[$bucket] = [int]$identityDeltas[$bucket] + 1
                }
            }
            foreach ($identity in $observedIdentities) {
                if (!$beforeIdentitySet.Contains("$($identity.Category)|$($identity.Fingerprint)")) {
                    $bucket = "added/$($identity.Category)/$($identity.Owner)"
                    $identityDeltas[$bucket] = [int]$identityDeltas[$bucket] + 1
                }
            }
            $identityChanges = @($identityDeltas.Keys | Sort-Object | ForEach-Object {
                if ($identityDeltas[$_] -ne 0) { "$_ count=$($identityDeltas[$_])" }
            } | Where-Object { $_ })
            $registrationLabels = @($addedIdentities | Where-Object {
                $_.Category -in @('providers', 'sublayers')
            } | ForEach-Object {
                $name = if ($_.DisplayName) { $_.DisplayName } else { '(unnamed)' }
                "$($_.Category)/$($_.Owner)/$name"
            } | Sort-Object -Unique)
            $registrationDetails = @(
                (@($addedIdentities) + @($removedIdentities)) | Where-Object {
                    $_.Category -in @('providers', 'sublayers', 'providerContexts')
                } | Select-Object -First 12 | ForEach-Object {
                    $key = ConvertTo-WfpGuidText $_.Key
                    $providerKey = ConvertTo-WfpGuidText $_.ProviderKey
                    $subLayerKey = ConvertTo-WfpGuidText $_.SubLayerKey
                    "$($_.Category)/$($_.Owner)/$($_.DisplayName)/key=$key/provider=$providerKey/sublayer=$subLayerKey"
                }
            )
            $cleanupPlan = Get-WfpMxcCleanupPlan -AddedIdentities $addedIdentities -ObservedIdentities $observedIdentities -BaselineIdentities $beforeIdentities -RemovedIdentities $removedIdentities
            if ($cleanupPlan.Unsafe.Count) {
                $failures.Add("WFP state could not be safely restored after native MXC verification (object count $beforeCount/$observedCount, fingerprints $($beforeWfpPolicy.Trim().Substring(0,12))/$($observedWfpPolicy.Trim().Substring(0,12)); changed categories: $($categoryChanges -join ', '); sanitized ownership buckets: $($identityChanges -join ', '); added registration labels: $($registrationLabels -join ', '); registration GUID details: $($registrationDetails -join ', '); exact MXC cleanup refused: $($cleanupPlan.Unsafe -join ', '))")
            } else {
                try {
                    Remove-WfpRegistrations -ProviderKeys $cleanupPlan.ProviderKeys -SubLayerKeys $cleanupPlan.SubLayerKeys -ProviderContextKeys $cleanupPlan.ProviderContextKeys -FilterKeys $cleanupPlan.FilterKeys
                    if ($cleanupPlan.FilterKeys.Count -or $cleanupPlan.ProviderKeys.Count -or $cleanupPlan.SubLayerKeys.Count -or $cleanupPlan.ProviderContextKeys.Count) {
                        "Removed only $($cleanupPlan.FilterKeys.Count) exact newly-added MXC-owned WFP filters and $($cleanupPlan.ProviderKeys.Count) providers, $($cleanupPlan.SubLayerKeys.Count) sublayers, and $($cleanupPlan.ProviderContextKeys.Count) provider contexts on the temporary runner. Unrelated WFP churn remained untouched." >> $env:GITHUB_STEP_SUMMARY
                    }
                    if (!(Test-WfpBaselineRestored -ExpectedHash $beforeWfpPolicy.Trim() -TimeoutSeconds 60)) {
                        Save-StableWfpHostState -Suffix observed
                    }
                } catch {
                    $failures.Add("Could not remove exact newly added MXC-owned WFP registrations or confirm restoration: $($_.Exception.Message)")
                }
            }
        }
    }
    Save-WindowsHostState -Suffix after
    foreach ($name in @('accounts', 'temp-acl', 'firewall-profiles', 'firewall-rules')) {
        $before = Get-Content -LiteralPath (Join-Path $stateDir "$name-before.json") -Raw
        $after = Get-Content -LiteralPath (Join-Path $stateDir "$name-after.json") -Raw
        if ($before -ne $after) { $failures.Add("Windows $name state changed during native MXC verification") }
    }
    $afterWfpPolicy = Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-after.sha256') -Raw
    if ($beforeWfpPolicy.Trim() -ne $afterWfpPolicy.Trim()) {
        $afterCount = (Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-after.count') -Raw).Trim()
        $failures.Add("WFP inventory still differs after temporary cleanup (object count $beforeCount/$afterCount, fingerprints $($beforeWfpPolicy.Trim().Substring(0,12))/$($afterWfpPolicy.Trim().Substring(0,12)))")
        # Supplement the existing failure with *final* identity deltas. The
        # earlier observed snapshot precedes cleanup and cannot identify what
        # remains. Reporting (or failing to report) never affects the gate.
        try {
            $finalBaseline = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-before.identities.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop)
            $finalObserved = @(Get-Content -LiteralPath (Join-Path $stateDir 'wfp-policy-after.identities.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop)
            if ($finalBaseline.Count -ne [int]$beforeCount) { throw 'Invalid saved WFP baseline count.' }
            $finalMessage = Get-WfpDiagnosticMessage -Phase AfterCleanup -Evidence PointInTime -BeforeHash $beforeWfpPolicy.Trim() -ObservedHash $afterWfpPolicy.Trim() -ObjectCount ([int]$afterCount) -Baseline $finalBaseline -Observed $finalObserved
            $failures.Add($finalMessage)
            try {
                $finalFields = Get-WfpFieldDeltaMessage -BeforePath (Join-Path $stateDir 'wfp-before.xml') -ObservedPath (Join-Path $stateDir 'wfp-after.xml')
                $failures.Add($finalFields)
            } catch {
                $failures.Add('WFP semantic field comparison AfterCleanup INCONCLUSIVE.')
            }
        } catch {
            $failures.Add('WFP diagnostic AfterCleanup INCONCLUSIVE: saved inventory comparison unavailable.')
        }
    }
} catch {
    $failures.Add("Could not verify Windows host security state: $($_.Exception.Message)")
} finally {
    Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures.Count) { throw ($failures -join '; ') }
'Native MXC fixture cleanup completed; accounts, runner temp ACL, Firewall profiles and rules, and the semantic WFP policy matched their pre-test state.' >> $env:GITHUB_STEP_SUMMARY
