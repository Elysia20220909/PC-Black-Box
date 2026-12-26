#Requires -Version 7.0
[CmdletBinding()]
param([Parameter(Mandatory)][string] $Destination)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The x64 ZIP hashes come from Microsoft's .NET 10 release metadata. Keep each
# pair in its own dotnet root so a newer host runtime cannot mask a regression.
$fixtures = @(
    @{
        Version = '10.0.15'
        Core = '06f0bedd59ae4ac722ada805a6d6bbf605bcdc790c71f59b7003878072902b5cde5dec8c40c0baa81192660d4748e9d79afdbdcb0c0ea9d6b821d0a044c4c6dd'
        Desktop = 'd82ee2e70f0c1ee7af3a908a944541993782aa80a3fd2b2e02a3fdf27edc81c0ad946f14a3fe34bae295f1b7a23f5d35a466239726e4457bb200de0344e077c4'
    }
    @{
        Version = '10.0.16'
        Core = '49d59abed15d08c1369a9b8b4441dc472ef95a915d38c0c1090d0b2d6b5fa9e430cf4e6a410629afeab54dac4b3b0d102ebcdc07ae3930f5954dcf8fe0c30858'
        Desktop = '081637c3a6da892d79d44b7590bbfb5d773788999b91b56dc3a944bc292f5c52a158861b3d71f685037702604aec89e48b2d938407d44b582eb80513de361a76'
    }
)

function Expand-VerifiedRuntime([string] $RelativeUrl, [string] $Sha512, [string] $Root) {
    $archive = Join-Path $Destination ([IO.Path]::GetFileName($RelativeUrl))
    Invoke-WebRequest -Uri "https://builds.dotnet.microsoft.com/dotnet/$RelativeUrl" -OutFile $archive -TimeoutSec 120
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA512).Hash -ne $Sha512) {
        throw "Runtime fixture checksum mismatch for $RelativeUrl."
    }
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $Root)
}

# Require a fresh destination. A partial download or extraction must never be reused.
$null = New-Item -ItemType Directory -Path $Destination
foreach ($fixture in $fixtures) {
    $version = $fixture.Version
    $root = Join-Path $Destination $version
    Expand-VerifiedRuntime "Runtime/$version/dotnet-runtime-$version-win-x64.zip" $fixture.Core $root
    Expand-VerifiedRuntime "WindowsDesktop/$version/windowsdesktop-runtime-$version-win-x64.zip" $fixture.Desktop $root
}
