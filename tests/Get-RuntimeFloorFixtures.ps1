#Requires -Version 7.0
[CmdletBinding()]
param([Parameter(Mandatory)][string] $Destination)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The x64 ZIP hashes come from Microsoft's .NET 10 release metadata. Keep each
# pair in its own dotnet root so a newer host runtime cannot mask a regression.
$fixtures = @(
    @{
        Version = '10.0.14'
        Core = 'a176095f1db69b42c81acc60940744078d6bf2d2ac643e418342aa9c81889f4bd13e42f4621b131f9e77e4bc781ad46e375956219df9a4f979031d2a5a8d93cd'
        Desktop = '3214913702264452ac4b283b6fb2f6c14ab748cea36c7561608245c4a7d8cc10436a160032038865d039a016eab4975f65f1ae906de7615953fbec760f764ac4'
    }
    @{
        Version = '10.0.15'
        Core = '06f0bedd59ae4ac722ada805a6d6bbf605bcdc790c71f59b7003878072902b5cde5dec8c40c0baa81192660d4748e9d79afdbdcb0c0ea9d6b821d0a044c4c6dd'
        Desktop = 'd82ee2e70f0c1ee7af3a908a944541993782aa80a3fd2b2e02a3fdf27edc81c0ad946f14a3fe34bae295f1b7a23f5d35a466239726e4457bb200de0344e077c4'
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
