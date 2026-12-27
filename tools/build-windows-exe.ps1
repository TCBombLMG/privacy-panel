# Build the portable Privacy Panel exe for x86_64 Windows.
#
#   tools/build-windows-exe.ps1   ->  dist\Privacy_Panel-<version>-x86_64.exe
#
# One file, no installer and nothing to install first: the C runtime is linked in
# (static CRT), there are no side-by-side DLLs, and the exe starts its own elevated
# copy for the UAC prompt. Settings history stays in %LOCALAPPDATA%\privacy-panel, so
# the exe itself can be copied to a USB stick or any folder and removed cleanly.
#
# Every run cleans the build tree for this target and old exes of this name first.
# The release stops if the exe still has symbols/debug info, imports the Visual C++
# runtime, or does not start and find the Windows privacy settings.

$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

function Find-Cargo {
    $candidates = @()
    $cmd = Get-Command cargo.exe -ErrorAction SilentlyContinue
    if ($cmd) { $candidates += $cmd.Source }
    if ($env:USERPROFILE) { $candidates += (Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe') }
    if ($env:CARGO_HOME) { $candidates += (Join-Path $env:CARGO_HOME 'bin\cargo.exe') }
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) { return $c }
    }
    throw 'cargo is needed: install Rust from https://rustup.rs'
}

function Get-U16([byte[]]$b, [int]$o) { return [BitConverter]::ToUInt16($b, $o) }
function Get-U32([byte[]]$b, [int]$o) { return [BitConverter]::ToUInt32($b, $o) }

# Read the PE headers of an x64 exe and return its imported DLL names and whether it
# carries debug info or COFF symbols.
function Read-Pe {
    param([string]$Path)
    $b = [System.IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 0x40 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { throw "$Path is not a PE file" }
    $pe = [int](Get-U32 $b 0x3C)
    if ($b[$pe] -ne 0x50 -or $b[$pe + 1] -ne 0x45 -or $b[$pe + 2] -ne 0 -or $b[$pe + 3] -ne 0) {
        throw "$Path has no PE signature"
    }
    $machine = Get-U16 $b ($pe + 4)
    if ($machine -ne 0x8664) { throw "$Path is not an x86_64 exe (machine 0x$('{0:x4}' -f $machine))" }
    $numSections = Get-U16 $b ($pe + 6)
    $symPtr = Get-U32 $b ($pe + 4 + 8)
    $symCount = Get-U32 $b ($pe + 4 + 12)
    $optSize = Get-U16 $b ($pe + 20)
    $opt = $pe + 24
    $magic = Get-U16 $b $opt
    if ($magic -eq 0x20B) { $dir = $opt + 112 }
    elseif ($magic -eq 0x10B) { $dir = $opt + 96 }
    else { throw "$Path has an unknown optional header" }

    $sections = @()
    $sec = $opt + $optSize
    for ($i = 0; $i -lt $numSections; $i++) {
        $o = $sec + $i * 40
        $sections += [pscustomobject]@{
            VSize   = [uint32](Get-U32 $b ($o + 8))
            VA      = [uint32](Get-U32 $b ($o + 12))
            RawSize = [uint32](Get-U32 $b ($o + 16))
            RawPtr  = [uint32](Get-U32 $b ($o + 20))
        }
    }
    $toOff = {
        param([uint32]$rva)
        foreach ($s in $sections) {
            $span = [Math]::Max([uint64]$s.VSize, [uint64]$s.RawSize)
            if ([uint64]$rva -ge [uint64]$s.VA -and [uint64]$rva -lt ([uint64]$s.VA + $span)) {
                return [int]([uint64]$rva - [uint64]$s.VA + [uint64]$s.RawPtr)
            }
        }
        return -1
    }

    # Import directory is data directory entry 1.
    $imports = @()
    $impRva = Get-U32 $b ($dir + 8)
    if ($impRva -ne 0) {
        $off = & $toOff $impRva
        if ($off -lt 0) { throw "$Path has an unreadable import table" }
        for ($i = 0; $i -lt 4096; $i++) {
            $d = $off + $i * 20
            $nameRva = Get-U32 $b ($d + 12)
            $thunk = Get-U32 $b ($d + 16)
            if ($nameRva -eq 0 -and $thunk -eq 0) { break }
            $no = & $toOff $nameRva
            if ($no -lt 0) { break }
            $end = $no
            while ($end -lt $b.Length -and $b[$end] -ne 0) { $end++ }
            $imports += [Text.Encoding]::ASCII.GetString($b, $no, $end - $no)
        }
    }

    # Debug directory is data directory entry 6: entries of 28 bytes each.
    $debugRva = Get-U32 $b ($dir + 48)
    $debugSize = Get-U32 $b ($dir + 52)
    $debugEntries = @()
    if ($debugSize -ne 0) {
        $doff = & $toOff $debugRva
        if ($doff -lt 0) { throw "$Path has an unreadable debug directory" }
        for ($i = 0; $i -lt [int]($debugSize / 28); $i++) {
            $e = $doff + $i * 28
            $type = [uint32](Get-U32 $b ($e + 12))
            $size = [uint32](Get-U32 $b ($e + 16))
            $ptr = [uint32](Get-U32 $b ($e + 24))
            $magic = ''
            if ($ptr -ne 0 -and $size -ge 4 -and ([uint64]$ptr + 4) -le [uint64]$b.Length) {
                $magic = '{0:x2}{1:x2}{2:x2}{3:x2}' -f $b[$ptr], $b[$ptr + 1], $b[$ptr + 2], $b[$ptr + 3]
            }
            $debugEntries += [pscustomobject]@{ Type = $type; Size = $size; Magic = $magic }
        }
    }
    return [pscustomobject]@{
        Imports        = $imports
        DebugEntries   = $debugEntries
        SymPtr         = $symPtr
        SymCount       = $symCount
    }
}

function Assert-Portable {
    param([string]$Path)
    $pe = Read-Pe $Path
    if ($pe.SymPtr -ne 0 -or $pe.SymCount -ne 0) {
        throw "$Path is not stripped: COFF symbols at $($pe.SymPtr) ($($pe.SymCount))"
    }
    # The MSVC linker always leaves one type 13 (ILTCG) entry: a section layout map
    # with no names, paths or code. Every other debug entry is debug info that must
    # not ship, including type 2 (CodeView, whose data starts with "RSDS" and holds
    # the build machine's .pdb path).
    $bad = @($pe.DebugEntries | Where-Object { $_.Type -ne 13 -or $_.Magic -eq '52534453' })
    if ($bad.Count -gt 0) {
        $list = ($bad | ForEach-Object { "type $($_.Type) ($($_.Size) bytes)" }) -join ', '
        throw "$Path is not stripped: debug info present: $list"
    }
    $crt = $pe.Imports | Where-Object { $_ -match '^(api-ms-win-crt-|vcruntime|msvcp|ucrtbase|concrt)' }
    if ($crt) {
        throw "$Path imports the Visual C++ runtime, so it is not portable: $($crt -join ', ')"
    }
    return $pe.Imports
}

$cargo = Find-Cargo
$env:Path = (Split-Path $cargo) + ';' + $env:Path

$line = Select-String -Path 'Cargo.toml' -Pattern '^version = "([^"]+)"' | Select-Object -First 1
if (-not $line) { throw 'cannot read the version from Cargo.toml' }
$version = $line.Matches[0].Groups[1].Value
$name = "Privacy_Panel-$version-x86_64.exe"
$dist = Join-Path (Get-Location) 'dist'
$outDir = 'target\x86_64-pc-windows-msvc\release'

# Clean build tree for this target and old portable exes: only fresh output is kept.
if (Test-Path 'target\x86_64-pc-windows-msvc') { Remove-Item -Recurse -Force 'target\x86_64-pc-windows-msvc' }
New-Item -ItemType Directory -Force -Path $dist | Out-Null
Get-ChildItem $dist -Filter 'Privacy_Panel-*-x86_64.exe' -ErrorAction SilentlyContinue | Remove-Item -Force

$start = Get-Date
# Static CRT: the C runtime is linked into the exe, so no VC++ redistributable is
# needed on the computer that runs it. /DEBUG:NONE keeps the linker from writing a
# CodeView record with the build machine's .pdb path into the exe.
$env:RUSTFLAGS = '-C target-feature=+crt-static -C link-arg=/DEBUG:NONE -C link-arg=/INCREMENTAL:NO'
Write-Host "building Privacy Panel $version (x86_64-pc-windows-msvc, static CRT)..."
& $cargo build --release --target x86_64-pc-windows-msvc -p privacy-panel
if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }

$built = Join-Path $outDir 'privacy-panel.exe'
if (-not (Test-Path $built)) { throw 'no exe was made' }

$imports = Assert-Portable $built

$final = Join-Path $dist $name
Copy-Item $built $final -Force

# Fresh and the right variant.
if ((Get-Item $final).LastWriteTime -lt $start.AddSeconds(-2)) {
    throw "$final is older than this build"
}
$null = Assert-Portable $final

# It starts, reads the Windows privacy settings and answers --dump-json.
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $final
$psi.Arguments = '--dump-json'
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true
$p = [System.Diagnostics.Process]::Start($psi)
$stdout = $p.StandardOutput.ReadToEnd()
$stderr = $p.StandardError.ReadToEnd()
if (-not $p.WaitForExit(180000)) {
    try { $p.Kill() } catch {}
    throw 'the portable exe did not finish --dump-json in 3 minutes'
}
if ($p.ExitCode -ne 0) { throw "the portable exe failed --dump-json (exit $($p.ExitCode)): $stderr" }
try { $model = $stdout | ConvertFrom-Json } catch { throw "the portable exe printed unreadable JSON: $($_.Exception.Message)" }
$count = @($model.settings).Count
if ($count -eq 0) { throw 'the portable exe found no settings' }

$hash = (Get-FileHash $final -Algorithm SHA256).Hash.ToLower()
$size = [Math]::Round((Get-Item $final).Length / 1MB, 1)
Write-Host ''
Write-Host "portable exe: $final"
Write-Host "size: $size MB, settings found: $count"
Write-Host "imports: $((($imports | Sort-Object -Unique) -join ', '))"
Write-Host "sha256: $hash"
