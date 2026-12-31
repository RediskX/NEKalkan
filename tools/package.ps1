# Packs available NEKalkan binaries into a 1C external component ZIP (MANIFEST.XML + binaries).
# Includes every platform binary present in out/:
#   out\NEKalkan.dll     -> Windows x86_64
#   out\NEKalkan32.dll   -> Windows i386
#   out\NEKalkan64.so    -> Linux x86_64
#   out\NEKalkan64.dylib -> MacOS x86_64 (and arm64 if universal)
param(
    [string]$OutDir = 'out',
    [string]$Out = 'out\NEKalkan_bundle.zip'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $stage = Join-Path $root 'build\package'
    Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $stage -Force | Out-Null

    $entries = @()
    # Версия 1_1 в имени файлов исключает коллизию с кэшем 1С (ExtCompT) от предыдущих сборок.
    $map = @(
        @{ File = 'NEKalkan.dll';     Pkg = 'NEKalkan64_1_1.dll';   Os = 'Windows'; Arch = 'x86_64' },
        @{ File = 'NEKalkan32.dll';   Pkg = 'NEKalkan32_1_1.dll';   Os = 'Windows'; Arch = 'i386'   },
        @{ File = 'NEKalkan64.so';    Pkg = 'NEKalkan64_1_1.so';    Os = 'Linux';   Arch = 'x86_64' },
        @{ File = 'NEKalkan64.dylib'; Pkg = 'NEKalkan64_1_1.dylib'; Os = 'MacOS';   Arch = 'x86_64' },
        @{ File = 'NEKalkan64.dylib'; Pkg = 'NEKalkan64_1_1.dylib'; Os = 'MacOS';   Arch = 'ARM64'  }
    )
    $copied = @{}
    foreach ($m in $map) {
        $src = Join-Path $OutDir $m.File
        if (Test-Path $src) {
            if (-not $copied.ContainsKey($m.Pkg)) {
                Copy-Item $src (Join-Path $stage $m.Pkg)
                $copied[$m.Pkg] = $true
            }
            $entries += "  <component os=`"$($m.Os)`" path=`"$($m.Pkg)`" type=`"native`" arch=`"$($m.Arch)`"/>"
        }
    }
    if ($entries.Count -eq 0) {
        throw "No NEKalkan binaries found in $OutDir - run tools\build.ps1 first"
    }

    $manifest = "<?xml version=`"1.0`" encoding=`"UTF-8`"?>`n<bundle xmlns=`"http://v8.1c.ru/8.2/addin/bundle`">`n" +
        ($entries -join "`n") + "`n</bundle>`n"
    [System.IO.File]::WriteAllText((Join-Path $stage 'MANIFEST.XML'), $manifest, (New-Object System.Text.UTF8Encoding($false)))
    Remove-Item $Out -Force -ErrorAction SilentlyContinue
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $Out -CompressionLevel Optimal
    $hash = (Get-FileHash $Out -Algorithm SHA256).Hash
    Write-Host "OK: $Out ($((Get-Item $Out).Length) bytes, $($entries.Count) platforms) SHA256=$hash"
} finally { Pop-Location }
