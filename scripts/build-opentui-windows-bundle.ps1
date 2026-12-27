# Build a local Windows x64 OpenTUI companion and headless CLI. No publication.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputDirectory,
    [ValidateSet('debug', 'release')][string]$Profile = 'debug'
)
$ErrorActionPreference = 'Stop'
$target = 'x86_64-pc-windows-msvc'
$toolchain = '+1.94.1-x86_64-pc-windows-msvc'
$root = Split-Path -Parent $PSScriptRoot
$out = [System.IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $out) { throw 'Choose a new output directory.' }
if ([Environment]::OSVersion.Platform -ne 'Win32NT' -or
    [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'Native x64 Windows is required.'
}
function Invoke-Cargo {
    & cargo.exe $toolchain @args
    if ($LASTEXITCODE -ne 0) { throw "Cargo exited with $LASTEXITCODE" }
}

$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("rejentt-opentui-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $stage | Out-Null
$oldLib = $env:REJENTT_OPENTUI_NO_VIDEO_DIR
$oldTarget = $env:CARGO_TARGET_DIR
try {
    $qualifier = Join-Path $root 'scripts/qualify-opentui-no-video.py'
    & python.exe -u $qualifier --stage-native $stage
    if ($LASTEXITCODE -ne 0) { throw 'OpenTUI no-video source build failed.' }
    $native = Join-Path $stage 'qualified-no-video'
    $env:REJENTT_OPENTUI_NO_VIDEO_DIR = $native
    # MSVC OpenTUI checks its generated ABI against opentui.h and links the
    # static archive. The local bundle never includes a DLL or import library.
    if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $root 'target' }
    $shell = Join-Path $root 'examples/opentui-shell/Cargo.toml'
    $cli = Join-Path $root 'Cargo.toml'
    $rendererPackages = Invoke-Cargo tree --locked --target $target --manifest-path $shell --features runtime-host -e normal --prefix none --format '{p}'
    $cliPackages = Invoke-Cargo tree --locked --target $target --manifest-path $cli --no-default-features --features opentui-launcher -e normal --prefix none --format '{p}'
    # Crossterm is intentional in the companion only: it normalizes Windows
    # input records. Rendering is exclusively OpenTUI.
    if ($rendererPackages -match '^ratatui(-[^ ]+)? v' -or
        $cliPackages -match '^(ratatui(-[^ ]+)?|crossterm) v') {
        throw 'Unexpected compatibility renderer in an installed executable.'
    }
    $release = @()
    if ($Profile -eq 'release') { $release = @('--release') }
    else {
        Invoke-Cargo test --locked --target $target --manifest-path $shell --features runtime-host
        Invoke-Cargo build --locked --target $target --manifest-path $shell --features runtime-host --example tui_windows_key_probe
    }

    $evidence = $env:REJENTT_OPENTUI_LINK_EVIDENCE
    if ($evidence) {
        if (Test-Path -LiteralPath $evidence) { throw 'Choose a new linkage evidence file.' }
        $map = Join-Path $stage 'renderer.map'
        $linkTrace = Join-Path $stage 'link-private.txt'
        # Pass Cargo's separator as data, not as PowerShell wrapper-call syntax.
        $mapArgs = @('rustc', '--locked', '--target', $target, '--manifest-path', $shell, '--features', 'runtime-host') +
            $release + @('--bin', 'rejentt-opentui-shell', '--', "--print=link-args=$linkTrace", '-C', "link-arg=/MAP:$map")
        & cargo.exe $toolchain @mapArgs
        if ($LASTEXITCODE -ne 0) { throw "Cargo exited with $LASTEXITCODE" }
    } else {
        Invoke-Cargo build --locked --target $target --manifest-path $shell --features runtime-host @release
    }
    Invoke-Cargo build --locked --target $target --manifest-path $cli --no-default-features --features opentui-launcher --bin rejentt @release
    Invoke-Cargo build --locked --target $target --manifest-path $cli -p rejentt-windows-sandbox --bin rejentt-command-runner --bin rejentt-windows-sandbox-setup @release
    $built = Join-Path (Join-Path $env:CARGO_TARGET_DIR $target) $Profile
    & python.exe $qualifier --inspect-binary (Join-Path $built 'rejentt-opentui-shell.exe')
    if ($LASTEXITCODE -ne 0) { throw 'OpenTUI companion link inspection failed.' }
    $notices = Join-Path $out 'notices/opentui'
    New-Item -ItemType Directory -Path $notices | Out-Null
    Copy-Item -LiteralPath (Join-Path $built 'rejentt-opentui-shell.exe') -Destination (Join-Path $out 'rejentt-tui.exe')
    foreach ($entry in @('rejentt.exe', 'rejentt-command-runner.exe', 'rejentt-windows-sandbox-setup.exe')) {
        Copy-Item -LiteralPath (Join-Path $built $entry) -Destination $out
    }
    if ($evidence) {
        $report = & python.exe (Join-Path $root 'scripts/opentui_elf_link_evidence.py') `
            --link-map $map --archive (Join-Path $native 'opentui-static.lib') `
            --link-cwd (Split-Path -Parent $shell) --binary (Join-Path $built 'rejentt-opentui-shell.exe') `
            --packaged-binary (Join-Path $out 'rejentt-tui.exe') --windows-target-dir $env:CARGO_TARGET_DIR --windows-link-trace $linkTrace
        if ($LASTEXITCODE -ne 0) { throw 'OpenTUI linkage evidence generation failed.' }
        $report | Out-File -LiteralPath $evidence -Encoding utf8 -NoClobber
    }
    Get-ChildItem -LiteralPath (Join-Path $native 'notices') -File | Copy-Item -Destination $notices
} finally {
    $env:REJENTT_OPENTUI_NO_VIDEO_DIR = $oldLib
    $env:CARGO_TARGET_DIR = $oldTarget
    Remove-Item -LiteralPath $stage -Recurse -Force
}
