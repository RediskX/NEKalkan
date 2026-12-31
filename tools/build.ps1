# NEKalkan build (Windows x64 / x86): LLVM only, no CRT, no Windows SDK.
#   .\tools\build.ps1                - x64: out\NEKalkan.dll + out\NEKalkan_test.dll
#   .\tools\build.ps1 -Arch x86      - x86: out\NEKalkan32.dll + out\NEKalkan32_test.dll
#   .\tools\build.ps1 -All           - оба варианта (x64 + x86)
#   .\tools\build.ps1 -Debug         - без оптимизации, с отладочной информацией
#   .\tools\build.ps1 -Guard         - дополнительно *_guard_test.dll (охранная куча)
param(
    [string]$LlvmBin = 'C:\Program Files\LLVM\bin',
    [ValidateSet('x64', 'x86')]
    [string]$Arch = 'x64',
    [switch]$All,
    [switch]$Debug,
    [switch]$Guard,
    [string]$Out = ''
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    New-Item -ItemType Directory -Path build, out -Force | Out-Null
    $cc = Join-Path $LlvmBin 'clang++.exe'
    $link = Join-Path $LlvmBin 'lld-link.exe'
    $dlltool = Join-Path $LlvmBin 'llvm-dlltool.exe'

    function Build-Arch([string]$targetArch, [string]$customOut) {
        $isX86 = ($targetArch -eq 'x86')
        $triple = if ($isX86) { 'i686-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
        $machine = if ($isX86) { 'x86' } else { 'x64' }
        $entry = if ($isX86) { 'DllMain@12' } else { 'DllMain' }
        $defSuffix = if ($isX86) { '_x86' } else { '' }
        $buildDir = if ($isX86) { 'build/x86' } else { 'build' }
        $dllOut = if ($customOut) { $customOut } elseif ($isX86) { 'out\NEKalkan32.dll' } else { 'out\NEKalkan.dll' }
        $outDir = Split-Path -Parent $dllOut
        $baseName = if ($isX86) { 'NEKalkan32' } else { 'NEKalkan' }
        $testOut = Join-Path $outDir "${baseName}_test.dll"

        New-Item -ItemType Directory -Path $buildDir, $outDir -Force | Out-Null
        $libs = @()
        foreach ($lib in @('kernel32', 'advapi32')) {
            $libPath = "$buildDir/$lib.lib"
            if ($isX86) {
                & $dlltool -k -m i386 -d "tools/${lib}${defSuffix}.def" -l $libPath
            } else {
                & $link /lib "/machine:$machine" "/def:tools/${lib}${defSuffix}.def" "/out:$libPath"
            }
            if ($LASTEXITCODE) { throw "Import library failed: $lib ($targetArch)" }
            $libs += $libPath
        }

        $opt = if ($Debug) { @('-O0', '-g') } else { @('-O2') }
        $flags = @("--target=$triple", '-std=c++17', '-fms-extensions', '-fno-rtti', '-fno-exceptions',
            '-fno-stack-protector', '-fno-asynchronous-unwind-tables', '-ffreestanding', '-nostdlib', '-mno-stack-arg-probe',
            '-Wall', '-Wextra', '-Wno-unused-parameter', '-Werror', '-Isrc') + $opt

        function Compile-All([string]$dir, [string[]]$extra) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $r = @{ common = @(); native = @(); testapi = @() }
            foreach ($src in Get-ChildItem src -Filter *.cpp | Where-Object { $_.Name -notmatch '_(linux|posix)\.cpp$' }) {
                $obj = "$dir/$($src.BaseName).obj"
                & $cc @flags @extra -c $src.FullName -o $obj
                if ($LASTEXITCODE) { throw "Compilation failed ($targetArch): $($src.Name)" }
                if ($src.Name -eq 'native1c.cpp') { $r.native += $obj } elseif ($src.Name -eq 'capi.cpp') { $r.testapi += $obj } else { $r.common += $obj }
            }
            return $r
        }
        function Link-Dll([string]$dll, [string]$implib, [string[]]$objs) {
            & $link /dll /timestamp:0 /nodefaultlib "/machine:$machine" "/entry:$entry" "/out:$dll" "/implib:$implib" @objs @libs
            if ($LASTEXITCODE) { throw "Link failed ($targetArch): $dll" }
        }

        $o = Compile-All $buildDir @()
        Link-Dll $dllOut "$buildDir/${baseName}.lib" ($o.common + $o.native)
        Link-Dll $testOut "$buildDir/${baseName}_test.lib" ($o.common + $o.testapi)
        Write-Host "OK [$targetArch]: $dllOut ($((Get-Item $dllOut).Length) bytes), $testOut ($((Get-Item $testOut).Length) bytes)"

        if ($Guard) {
            $g = Compile-All "$buildDir/guard" @('-DNEK_GUARD_HEAP')
            $guardOut = Join-Path $outDir "${baseName}_guard_test.dll"
            Link-Dll $guardOut "$buildDir/${baseName}_guard_test.lib" ($g.common + $g.testapi)
            Write-Host "OK [$targetArch guard]: $guardOut ($((Get-Item $guardOut).Length) bytes)"
        }
    }

    if ($All) {
        Build-Arch 'x64' ''
        Build-Arch 'x86' ''
    } else {
        Build-Arch $Arch $Out
    }
} finally { Pop-Location }
