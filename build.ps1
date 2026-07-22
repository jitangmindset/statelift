[CmdletBinding()]
param(
    [string]$Version = '0.1.0',
    [string]$QtDir = $env:QT_ROOT_DIR
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath($PSScriptRoot)
$artifactRoot = [System.IO.Path]::GetFullPath((Join-Path $projectRoot 'artifacts'))
$buildPath = [System.IO.Path]::GetFullPath((Join-Path $artifactRoot 'release-build'))
$publishPath = [System.IO.Path]::GetFullPath((Join-Path $artifactRoot 'publish\win-x64'))
$archivePath = [System.IO.Path]::GetFullPath((Join-Path $artifactRoot "StateLift-v$Version-win-x64.zip"))

foreach ($path in @($buildPath, $publishPath, $archivePath)) {
    if (-not $path.StartsWith($artifactRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'A calculated build path escaped the artifacts directory.'
    }
}

if ([string]::IsNullOrWhiteSpace($QtDir)) {
    throw 'Qt was not found. Pass -QtDir or set QT_ROOT_DIR to the Qt 6.10 MinGW directory.'
}
$QtDir = [System.IO.Path]::GetFullPath($QtDir)
$windeployqt = Join-Path $QtDir 'bin\windeployqt.exe'
if (-not (Test-Path -LiteralPath $windeployqt -PathType Leaf)) {
    throw "windeployqt.exe was not found under $QtDir"
}

$toolsRoot = [System.IO.Path]::GetFullPath((Join-Path $QtDir '..\..\Tools'))
$cmake = Get-Item -LiteralPath (Join-Path $toolsRoot 'CMake_64\bin\cmake.exe') -ErrorAction SilentlyContinue
$ctest = Get-Item -LiteralPath (Join-Path $toolsRoot 'CMake_64\bin\ctest.exe') -ErrorAction SilentlyContinue
$ninja = Get-Item -LiteralPath (Join-Path $toolsRoot 'Ninja\ninja.exe') -ErrorAction SilentlyContinue
$compiler = Get-ChildItem -LiteralPath $toolsRoot -Directory -Filter 'mingw*_64' -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending |
    ForEach-Object { Get-Item -LiteralPath (Join-Path $_.FullName 'bin\g++.exe') -ErrorAction SilentlyContinue } |
    Select-Object -First 1
if ($null -eq $cmake -or $null -eq $ctest -or $null -eq $ninja -or $null -eq $compiler) {
    throw 'CMake, CTest, Ninja, or the MinGW compiler was not found below the Qt Tools directory.'
}

$compilerBin = Split-Path -Parent $compiler.FullName
$resourceCompiler = Join-Path $compilerBin 'windres.exe'
if (-not (Test-Path -LiteralPath $resourceCompiler -PathType Leaf)) {
    throw 'windres.exe was not found next to the compiler.'
}

foreach ($directory in @($buildPath, $publishPath)) {
    if (Test-Path -LiteralPath $directory) {
        Remove-Item -LiteralPath $directory -Recurse -Force
    }
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
}

$previousPath = $env:Path
try {
    $env:Path = "$compilerBin;$($QtDir)\bin;$previousPath"
    & $cmake.FullName `
        -S $projectRoot `
        -B $buildPath `
        -G Ninja `
        '-DCMAKE_BUILD_TYPE=Release' `
        "-DCMAKE_PREFIX_PATH=$($QtDir.Replace('\', '/'))" `
        "-DCMAKE_MAKE_PROGRAM=$($ninja.FullName.Replace('\', '/'))" `
        "-DCMAKE_CXX_COMPILER=$($compiler.FullName.Replace('\', '/'))" `
        "-DCMAKE_RC_COMPILER=$($resourceCompiler.Replace('\', '/'))" `
        "-DSTATELIFT_VERSION=$Version"
    if ($LASTEXITCODE -ne 0) { throw 'CMake configuration failed.' }

    & $cmake.FullName --build $buildPath --parallel
    if ($LASTEXITCODE -ne 0) { throw 'StateLift compilation failed.' }

    & $ctest.FullName --test-dir $buildPath --output-on-failure
    if ($LASTEXITCODE -ne 0) { throw 'StateLift tests failed.' }

    $executable = Join-Path $buildPath 'statelift.exe'
    if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) {
        throw 'statelift.exe was not created.'
    }
    Copy-Item -LiteralPath $executable -Destination $publishPath
    & $windeployqt --release --no-translations (Join-Path $publishPath 'statelift.exe')
    if ($LASTEXITCODE -ne 0) { throw 'windeployqt failed.' }
}
finally {
    $env:Path = $previousPath
}

Copy-Item -LiteralPath (Join-Path $projectRoot 'distribution\README.txt') -Destination $publishPath
Copy-Item -LiteralPath (Join-Path $projectRoot 'distribution\THIRD_PARTY_NOTICES.txt') -Destination $publishPath
Copy-Item -LiteralPath (Join-Path $projectRoot 'LICENSE') -Destination (Join-Path $publishPath 'StateLift-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $projectRoot 'recipes') -Destination (Join-Path $publishPath 'recipes') -Recurse
$licenseDestination = Join-Path $publishPath 'ThirdParty-Licenses'
New-Item -ItemType Directory -Path $licenseDestination -Force | Out-Null
$lgplSource = Get-ChildItem -LiteralPath (Join-Path $toolsRoot 'CMake_64\share') -Recurse -Filter 'LGPLv3.txt' -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($null -ne $lgplSource) {
    Copy-Item -LiteralPath $lgplSource.FullName -Destination (Join-Path $licenseDestination 'LGPLv3.txt')
}
$compilerRoot = Split-Path -Parent $compilerBin
$gccLicenseRoot = Join-Path $compilerRoot 'licenses\gcc'
foreach ($licenseName in @('COPYING3', 'COPYING3.LIB', 'COPYING.RUNTIME')) {
    $licensePath = Join-Path $gccLicenseRoot $licenseName
    if (Test-Path -LiteralPath $licensePath -PathType Leaf) {
        Copy-Item -LiteralPath $licensePath -Destination (Join-Path $licenseDestination "GCC-$licenseName.txt")
    }
}
$mingwLicenseRoot = Join-Path $compilerRoot 'licenses\mingw-w64'
foreach ($licenseName in @('COPYING', 'COPYING.MinGW-w64-runtime.txt', 'COPYING.MinGW-w64.txt')) {
    $licensePath = Join-Path $mingwLicenseRoot $licenseName
    if (Test-Path -LiteralPath $licensePath -PathType Leaf) {
        Copy-Item -LiteralPath $licensePath -Destination (Join-Path $licenseDestination "MinGW-$licenseName")
    }
}

if (Test-Path -LiteralPath $archivePath) {
    Remove-Item -LiteralPath $archivePath -Force
}
Compress-Archive -Path (Join-Path $publishPath '*') -DestinationPath $archivePath -CompressionLevel Optimal
$hash = Get-FileHash -LiteralPath $archivePath -Algorithm SHA256
$checksumPath = Join-Path $artifactRoot 'SHA256SUMS.txt'
"$($hash.Hash.ToLowerInvariant())  $([System.IO.Path]::GetFileName($archivePath))" |
    Set-Content -LiteralPath $checksumPath -Encoding ascii

Write-Host "Created $archivePath"
Write-Host "SHA-256 $($hash.Hash.ToLowerInvariant())"
