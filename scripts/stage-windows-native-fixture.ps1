# Qualification-only helpers. Resolve exact Cargo artifact executables rather
# than guessing target/debug/deps (Cargo may place outputs under build/out).
function Get-ExactNativeCargoExecutable {
    param([string[]]$Lines, [string]$Name, [string]$Kind, [bool]$IsTest)
    $paths = @($Lines | ForEach-Object { ConvertFrom-Json -InputObject $_ } | Where-Object {
        $_.reason -ceq 'compiler-artifact' -and $_.target.name -ceq $Name -and
        $_.target.kind -contains $Kind -and $_.profile.test -eq $IsTest -and $_.executable
    } | ForEach-Object { $_.executable } | Sort-Object -Unique)
    if ($paths.Count -ne 1) { throw "Expected exactly one Cargo executable for $Name." }
    $item = Get-Item -LiteralPath $paths[0] -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing non-regular Cargo executable: $Name"
    }
    return $item.FullName
}

function Stage-NativeCargoFixture {
    param(
        [string[]]$HelperJson, [string[]]$TestJson,
        [string]$SetupName, [string]$RunnerName, [string]$TestName
    )
    foreach ($name in @($SetupName, $RunnerName, $TestName)) {
        if ($name -cnotmatch '^[a-zA-Z0-9_-]+$') { throw "Invalid native fixture target name." }
    }
    $stage = Join-Path $env:RUNNER_TEMP ('native-proxy-binaries-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
    $sources = @(
        @{ Path = (Get-ExactNativeCargoExecutable $HelperJson $SetupName 'bin' $false); Name = "$SetupName.exe" },
        @{ Path = (Get-ExactNativeCargoExecutable $HelperJson $RunnerName 'bin' $false); Name = "$RunnerName.exe" },
        @{ Path = (Get-ExactNativeCargoExecutable $TestJson $TestName 'test' $true); Name = "$TestName.exe" }
    )
    $files = @()
    foreach ($entry in $sources) {
        $destination = Join-Path $stage $entry.Name
        Copy-Item -LiteralPath $entry.Path -Destination $destination -ErrorAction Stop
        $digest = (Get-FileHash -LiteralPath $entry.Path -Algorithm SHA256).Hash
        if ($digest -cne (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash) {
            throw "Native qualification binary hash mismatch: $destination"
        }
        $files += @{ name = $entry.Name; sha256 = $digest }
        Write-Host "Staged $destination : SHA256 $digest"
    }
    $manifest = Join-Path $stage 'fixture.json'
    $files | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifest -Encoding utf8
    return @{ Path = $manifest; Sha256 = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash }
}

function Get-VerifiedNativeCargoFixture {
    param([string]$Manifest, [string]$ManifestSha256, [string]$SetupName, [string]$RunnerName, [string]$TestName)
    if (!$Manifest -or $ManifestSha256 -cnotmatch '^[A-Fa-f0-9]{64}$') {
        throw 'Native qualification manifest missing.'
    }
    $item = Get-Item -LiteralPath $Manifest -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -cne $ManifestSha256) {
        throw 'Native qualification manifest changed.'
    }
    $directory = $item.Directory
    if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Native qualification directory is a reparse point.'
    }
    $entries = @(Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json)
    if ($entries.Count -ne 3) { throw 'Expected exactly three native qualification artifacts.' }
    foreach ($name in @("$SetupName.exe", "$RunnerName.exe", "$TestName.exe")) {
        $entry = @($entries | Where-Object { $_.name -ceq $name })
        if ($entry.Count -ne 1 -or $entry[0].sha256 -cnotmatch '^[A-Fa-f0-9]{64}$') {
            throw "Native qualification manifest entry missing: $name"
        }
        $file = Get-Item -LiteralPath (Join-Path $directory.FullName $name) -ErrorAction Stop
        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -cne $entry[0].sha256) {
            throw "Native qualification artifact changed: $name"
        }
    }
    return (Join-Path $directory.FullName "$TestName.exe")
}
