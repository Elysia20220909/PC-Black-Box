#Requires -Version 7.0
[CmdletBinding()]
param([string] $DotNetPath)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Targeting and apphost packs are outside packages.lock.json. The SDK takes each one from its own packs
# folder or has NuGet download it (project.assets.json "downloadDependencies"), so locked restore pins
# neither. This gate pins them in tests/pack-manifest.json. It asks MSBuild which pack directory each
# project resolved, and for every pack NuGet downloaded it requires the .nupkg bytes, the .nupkg.sha512
# record and the .nupkg.metadata content hash to match the manifest. Every downloaded or resolved pack
# must be listed with the same version, and every listed pack must still be used.
#
# Limits: a pack the SDK supplies from <dotnet root>\packs has no .nupkg or NuGet hash, and its installer
# layout differs from the package, so it cannot be compared with the manifest hashes. The gate checks its
# version and that it sits in the packs folder of the dotnet that runs the build, and reports it as
# source=sdk-packs; its integrity rests on that SDK installation, which also supplies the compiler. MSBuild
# reports no NuGet id or version for an apphost taken from that folder, so the gate derives them from the
# runtime identifier and the directory name and still requires the exact <root>\<id>\<version> location.
# Files extracted beside a verified .nupkg are not hashed again; NuGet extracted them from that package.

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$manifestPath = Join-Path $PSScriptRoot 'pack-manifest.json'
$projects = @('Destiny2BlackBox.csproj', 'tests\RuntimeBoundaryProbe\RuntimeBoundaryProbe.csproj')

function Read-JsonFile {
    param([Parameter(Mandatory)][string] $Path)

    if (-not [IO.File]::Exists($Path)) { throw 'pack-input-missing' }
    try { return [IO.File]::ReadAllText($Path) | ConvertFrom-Json -AsHashtable -Depth 64 }
    catch { throw 'pack-input-invalid' }
}

function Test-Sha512Text {
    param([AllowNull()] $Text)

    if ($Text -isnot [string]) { return $false }
    try { return [Convert]::FromBase64String($Text).Length -eq 64 -and $Text -cmatch '^[A-Za-z0-9+/]{86}==$' }
    catch { return $false }
}

function Read-PackManifest {
    param([Parameter(Mandatory)][string] $Path)

    $manifest = Read-JsonFile $Path
    if ($manifest.schemaVersion -ne 1 -or $manifest.packs -isnot [Collections.IList] -or $manifest.packs.Count -eq 0) { throw 'pack-manifest-invalid' }
    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($pack in $manifest.packs)
    {
        if ($pack -isnot [Collections.IDictionary] -or $pack.Count -ne 4 -or
            $pack.id -isnot [string] -or $pack.id -cnotmatch '^[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*$' -or
            $pack.version -isnot [string] -or $pack.version -cnotmatch '^[0-9]{1,9}(?:\.[0-9]{1,9}){2,3}$' -or
            -not (Test-Sha512Text $pack.nupkgSha512) -or -not (Test-Sha512Text $pack.contentHash) -or
            -not $ids.Add($pack.id))
        {
            throw 'pack-manifest-invalid'
        }
    }
    return , $manifest.packs
}

function Get-FileSha512 {
    param([Parameter(Mandatory)][string] $Path)

    $stream = [IO.File]::OpenRead($Path)
    try { return [Convert]::ToBase64String([Security.Cryptography.SHA512]::HashData($stream)) }
    finally { $stream.Dispose() }
}

function Assert-PackSet {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][Collections.IList] $Manifest,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Downloads,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Resolved,
        [Parameter(Mandatory)][string] $NuGetRoot,
        [Parameter(Mandatory)][string] $SdkPacksRoot
    )

    $nugetFull = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($NuGetRoot))
    $sdkFull = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($SdkPacksRoot))
    $observed = [Collections.Generic.SortedDictionary[string, string]]::new([StringComparer]::Ordinal)

    function Find-ManifestPack {
        param([string] $Id, [string] $Version)

        $entry = @($Manifest | Where-Object { $_.id -ieq $Id })
        if ($entry.Count -ne 1) { throw 'pack-unexpected' }
        if ($entry[0].version -cne $Version) { throw 'pack-version-mismatch' }
        return $entry[0]
    }

    function Assert-NuGetPack {
        param($Entry, [string] $Directory)

        $name = $Entry.id.ToLowerInvariant() + '.' + $Entry.version
        $nupkg = Join-Path $Directory "$name.nupkg"
        if (-not [IO.File]::Exists($nupkg)) { throw 'pack-nupkg-missing' }
        if ((Get-FileSha512 $nupkg) -cne $Entry.nupkgSha512) { throw 'pack-nupkg-hash-mismatch' }
        $record = Join-Path $Directory "$name.nupkg.sha512"
        $metadataPath = Join-Path $Directory '.nupkg.metadata'
        if (-not [IO.File]::Exists($record) -or [IO.File]::ReadAllText($record).Trim() -cne $Entry.nupkgSha512 -or
            -not [IO.File]::Exists($metadataPath) -or (Read-JsonFile $metadataPath).contentHash -cne $Entry.contentHash)
        {
            throw 'pack-metadata-mismatch'
        }
    }

    function Add-Observation {
        param($Entry, [string] $Source)

        $key = $Entry.id
        if ($observed.ContainsKey($key) -and $observed[$key] -cne $Source) { $observed[$key] = 'nuget+sdk-packs' }
        elseif (-not $observed.ContainsKey($key)) { $observed[$key] = $Source }
    }

    # Everything NuGet downloaded: an exact version, listed, and the package bytes the manifest pins.
    foreach ($download in $Downloads)
    {
        $range = [regex]::Match([string]$download.Range, '^\[\s*([0-9A-Za-z.+-]+)\s*,\s*([0-9A-Za-z.+-]+)\s*\]$')
        if (-not $range.Success -or $range.Groups[1].Value -cne $range.Groups[2].Value) { throw 'pack-download-range-invalid' }
        $entry = Find-ManifestPack $download.Id $range.Groups[1].Value
        Assert-NuGetPack $entry (Join-Path $nugetFull $entry.id.ToLowerInvariant() $entry.version)
        Add-Observation $entry 'nuget'
    }
    # Everything the SDK resolved for compilation and the apphost, wherever it came from.
    foreach ($pack in $Resolved)
    {
        $entry = Find-ManifestPack $pack.Id $pack.Version
        $directory = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([string]$pack.Directory))
        if ($directory -ieq (Join-Path $nugetFull $entry.id.ToLowerInvariant() $entry.version))
        {
            Assert-NuGetPack $entry $directory
            Add-Observation $entry 'nuget'
        }
        elseif ($directory -ieq (Join-Path $sdkFull $entry.id $entry.version)) { Add-Observation $entry 'sdk-packs' }
        else { throw 'pack-source-unexpected' }
    }
    foreach ($entry in $Manifest)
    {
        if (-not $observed.ContainsKey($entry.id)) { throw 'pack-manifest-stale' }
    }
    $rows = foreach ($key in $observed.Keys)
    {
        $entry = @($Manifest | Where-Object { $_.id -ceq $key })[0]
        [pscustomobject]@{ id = $entry.id; version = $entry.version; source = $observed[$key] }
    }
    return , @($rows)
}

function ConvertTo-ResolvedPack {
    param([Parameter(Mandatory)][string] $ItemType, [AllowNull()] $Item)

    if ($Item -isnot [Collections.IDictionary]) { throw 'pack-query-invalid' }
    $metadata = { param([string] $Name) if ($Item.Contains($Name) -and $Item[$Name] -is [string] -and $Item[$Name].Length -gt 0) { $Item[$Name] } }
    $directory = & $metadata 'PackageDirectory'
    $id = & $metadata 'NuGetPackageId'
    $version = & $metadata 'NuGetPackageVersion'
    if ($null -eq $directory) { throw 'pack-query-invalid' }
    if ($ItemType -ceq 'ResolvedAppHostPack' -and $null -eq $id -and $null -eq $version)
    {
        # The SDK leaves NuGet metadata off an apphost it takes from its own packs folder. The id then
        # follows from the runtime identifier and the version from the directory name; Assert-PackSet
        # requires the directory to be exactly <packs root or NuGet folder>\<id>\<version>.
        $runtimeIdentifier = & $metadata 'RuntimeIdentifier'
        # A missing value is tested on its own: an empty left operand makes -cnotmatch return nothing.
        if ($null -eq $runtimeIdentifier -or $runtimeIdentifier -cnotmatch '^[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*$') { throw 'pack-query-invalid' }
        $id = 'Microsoft.NETCore.App.Host.' + $runtimeIdentifier
        $version = [IO.Path]::GetFileName([IO.Path]::TrimEndingDirectorySeparator($directory))
    }
    if ($null -eq $id -or $null -eq $version) { throw 'pack-query-invalid' }
    return @{ Id = $id; Version = $version; Directory = $directory }
}

function Get-AlteredHash {
    param([Parameter(Mandatory)][string] $Hash)

    # Always changes the first character, even when it is already the replacement.
    return $(if ($Hash[0] -ceq 'A') { 'B' } else { 'A' }) + $Hash.Substring(1)
}

function Assert-Rejected {
    param([scriptblock] $Action, [string] $Reason)

    $rejected = $false
    try { & $Action | Out-Null }
    catch
    {
        if ($_.Exception.Message -cne $Reason) { throw "unexpected-rejection expected=$Reason actual=$($_.Exception.Message)" }
        $rejected = $true
    }
    if (-not $rejected) { throw "tamper-accepted expected=$Reason" }
}

function Invoke-RejectionSelfTest {
    $work = Join-Path ([IO.Path]::GetTempPath()) ('pcb-pack-selftest-' + [Guid]::NewGuid().ToString('N'))
    $nugetRoot = Join-Path $work 'nuget'
    $sdkPacks = Join-Path $work 'dotnet\packs'
    $checks = 0
    try
    {
        # A synthetic package folder laid out as NuGet extracts one, and a synthetic SDK packs folder.
        $hostId = 'Microsoft.NETCore.App.Host.win-x64'
        $nugetDirectory = Join-Path $nugetRoot 'fixture.pack.ref\1.2.3'
        $sdkDirectory = Join-Path $sdkPacks "$hostId\1.2.3"
        [void][IO.Directory]::CreateDirectory($nugetDirectory)
        [void][IO.Directory]::CreateDirectory($sdkDirectory)
        $nupkgPath = Join-Path $nugetDirectory 'fixture.pack.ref.1.2.3.nupkg'
        $recordPath = Join-Path $nugetDirectory 'fixture.pack.ref.1.2.3.nupkg.sha512'
        $metadataPath = Join-Path $nugetDirectory '.nupkg.metadata'
        $bytes = [Security.Cryptography.RandomNumberGenerator]::GetBytes(4096)
        $sha512 = [Convert]::ToBase64String([Security.Cryptography.SHA512]::HashData($bytes))
        $contentHash = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(64))
        $metadata = (@{ version = 2; contentHash = $contentHash; source = 'https://api.nuget.org/v3/index.json' } | ConvertTo-Json)

        function Reset-Fixture {
            [IO.File]::WriteAllBytes($nupkgPath, $bytes)
            [IO.File]::WriteAllText($recordPath, $sha512)
            [IO.File]::WriteAllText($metadataPath, $metadata)
        }
        function New-Manifest {
            return [Collections.ArrayList]@(
                [ordered]@{ id = 'Fixture.Pack.Ref'; version = '1.2.3'; nupkgSha512 = $sha512; contentHash = $contentHash },
                [ordered]@{ id = $hostId; version = '1.2.3'; nupkgSha512 = $sha512; contentHash = $contentHash }
            )
        }
        # Item shapes as MSBuild reports them: a targeting pack carries its NuGet id and version, while
        # an apphost the SDK takes from its own packs folder has only a directory and a runtime identifier.
        function New-AppHostItem {
            param([string] $Directory, [string] $RuntimeIdentifier = 'win-x64')
            return @{ Identity = 'AppHost'; PackageDirectory = $Directory; RuntimeIdentifier = $RuntimeIdentifier; PathInPackage = 'runtimes\win-x64\native\apphost.exe' }
        }
        $download = @{ Id = 'Fixture.Pack.Ref'; Range = '[1.2.3, 1.2.3]' }
        $fromNuGet = ConvertTo-ResolvedPack 'ResolvedTargetingPack' @{ Identity = 'Fixture.Pack'; NuGetPackageId = 'Fixture.Pack.Ref'; NuGetPackageVersion = '1.2.3'; PackageDirectory = $nugetDirectory }
        $fromSdk = ConvertTo-ResolvedPack 'ResolvedAppHostPack' (New-AppHostItem $sdkDirectory)

        function Invoke-Case {
            param([Collections.IList] $Manifest, [object[]] $Downloads, [object[]] $Resolved, [string] $Reason)

            if ($Reason) { Assert-Rejected { Assert-PackSet $Manifest $Downloads $Resolved $nugetRoot $sdkPacks } $Reason }
            else
            {
                $rows = Assert-PackSet $Manifest $Downloads $Resolved $nugetRoot $sdkPacks
                $sources = @($rows | ForEach-Object { "$($_.id)=$($_.source)" }) -join ','
                if ($sources -cne "Fixture.Pack.Ref=nuget,$hostId=sdk-packs") { throw "pack-sources-wrong actual=$sources" }
            }
            Reset-Fixture
            $script:packSelfTestChecks++
        }

        $script:packSelfTestChecks = 0
        Reset-Fixture
        # The untampered fixture must pass, or every rejection below proves nothing.
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, $fromSdk) $null

        [IO.File]::WriteAllBytes($nupkgPath, [byte[]]($bytes[0..4094] + [byte]($bytes[4095] -bxor 0xFF)))
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, $fromSdk) 'pack-nupkg-hash-mismatch'
        [IO.File]::Delete($nupkgPath)
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, $fromSdk) 'pack-nupkg-missing'
        [IO.File]::WriteAllText($recordPath, (Get-AlteredHash $sha512))
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, $fromSdk) 'pack-metadata-mismatch'
        [IO.File]::WriteAllText($metadataPath, (@{ version = 2; contentHash = (Get-AlteredHash $contentHash) } | ConvertTo-Json))
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, $fromSdk) 'pack-metadata-mismatch'
        # A resolved-only pack (not downloaded in this restore) is verified just the same.
        [IO.File]::WriteAllBytes($nupkgPath, [byte[]]($bytes[0..4094] + [byte]($bytes[4095] -bxor 0xFF)))
        Invoke-Case (New-Manifest) @() @($fromNuGet, $fromSdk) 'pack-nupkg-hash-mismatch'

        $manifest = New-Manifest
        $manifest[0].nupkgSha512 = Get-AlteredHash $sha512
        Invoke-Case $manifest @($download) @($fromNuGet, $fromSdk) 'pack-nupkg-hash-mismatch'
        $manifest = New-Manifest
        $manifest[0].contentHash = Get-AlteredHash $contentHash
        Invoke-Case $manifest @($download) @($fromNuGet, $fromSdk) 'pack-metadata-mismatch'

        Invoke-Case (New-Manifest) @(@{ Id = 'Fixture.Pack.Ref'; Range = '[1.2.4, 1.2.4]' }) @($fromNuGet, $fromSdk) 'pack-version-mismatch'
        Invoke-Case (New-Manifest) @(@{ Id = 'Fixture.Pack.Ref'; Range = '[1.2.3, )' }) @($fromNuGet, $fromSdk) 'pack-download-range-invalid'
        Invoke-Case (New-Manifest) @($download, @{ Id = 'Unlisted.Pack.Ref'; Range = '[1.0.0, 1.0.0]' }) @($fromNuGet, $fromSdk) 'pack-unexpected'
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, @{ Id = $hostId; Version = '1.2.4'; Directory = $sdkDirectory }) 'pack-version-mismatch'
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, @{ Id = 'Unlisted.Host'; Version = '1.2.3'; Directory = $sdkDirectory }) 'pack-unexpected'
        # A pack resolved from anywhere other than the NuGet folder or the running SDK's packs folder.
        $elsewhere = Join-Path $work "elsewhere\$hostId\1.2.3"
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, @{ Id = $hostId; Version = '1.2.3'; Directory = $elsewhere }) 'pack-source-unexpected'
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, @{ Id = $hostId; Version = '1.2.3'; Directory = (Join-Path $sdkPacks "..\..\elsewhere\$hostId\1.2.3") }) 'pack-source-unexpected'

        # An apphost item without NuGet metadata takes its id from the runtime identifier and its version
        # from the directory name, so it must still sit at exactly <root>\<that id>\<that version>.
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, (ConvertTo-ResolvedPack 'ResolvedAppHostPack' (New-AppHostItem (Join-Path $sdkPacks "$hostId\1.2.4")))) 'pack-version-mismatch'
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, $fromSdk, (ConvertTo-ResolvedPack 'ResolvedAppHostPack' (New-AppHostItem (Join-Path $sdkPacks 'Fixture.Pack.Ref\1.2.3')))) 'pack-source-unexpected'
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, (ConvertTo-ResolvedPack 'ResolvedAppHostPack' (New-AppHostItem $elsewhere))) 'pack-source-unexpected'
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, (ConvertTo-ResolvedPack 'ResolvedAppHostPack' (New-AppHostItem $sdkDirectory 'win-arm64'))) 'pack-unexpected'
        # The same item shape pointing into the NuGet folder is hash-checked like any NuGet pack.
        Invoke-Case (New-Manifest) @($download) @($fromNuGet, (ConvertTo-ResolvedPack 'ResolvedAppHostPack' (New-AppHostItem (Join-Path $nugetRoot "$($hostId.ToLowerInvariant())\1.2.3")))) 'pack-nupkg-missing'
        # Items the query cannot describe are refused rather than guessed.
        foreach ($case in @(
            @('ResolvedAppHostPack', @{ Identity = 'AppHost'; PackageDirectory = $sdkDirectory }),
            @('ResolvedAppHostPack', (New-AppHostItem $sdkDirectory '..\win-x64')),
            @('ResolvedAppHostPack', (New-AppHostItem $sdkDirectory '')),
            @('ResolvedAppHostPack', @{ Identity = 'AppHost'; RuntimeIdentifier = 'win-x64' }),
            @('ResolvedAppHostPack', @{ Identity = 'AppHost'; PackageDirectory = $sdkDirectory; RuntimeIdentifier = 'win-x64'; NuGetPackageId = $hostId }),
            @('ResolvedTargetingPack', @{ Identity = 'Fixture.Pack'; PackageDirectory = $nugetDirectory }),
            @('ResolvedTargetingPack', 'not-an-item')
        ))
        {
            Assert-Rejected { ConvertTo-ResolvedPack $case[0] $case[1] } 'pack-query-invalid'
            $script:packSelfTestChecks++
        }
        # A listed pack that nothing uses any more means the manifest no longer describes the build.
        Invoke-Case (New-Manifest) @($download) @($fromNuGet) 'pack-manifest-stale'

        $valid = '{"id":"A","version":"1.0.0","nupkgSha512":"' + $sha512 + '","contentHash":"' + $contentHash + '"}'
        foreach ($invalid in @(
            '{"schemaVersion":1,"packs":[]}',
            ('{"schemaVersion":2,"packs":[' + $valid + ']}'),
            ('{"schemaVersion":1,"packs":[' + $valid.Replace($sha512, 'AA==') + ']}'),
            ('{"schemaVersion":1,"packs":[' + $valid.Replace('1.0.0', '1.0') + ']}'),
            ('{"schemaVersion":1,"packs":[' + $valid.Replace('"contentHash"', '"extra":1,"contentHash"') + ']}'),
            ('{"schemaVersion":1,"packs":[' + $valid + ',' + $valid.Replace('"A"', '"a"') + ']}')
        ))
        {
            $path = Join-Path $work 'manifest.json'
            [IO.File]::WriteAllText($path, $invalid)
            Assert-Rejected { Read-PackManifest $path } 'pack-manifest-invalid'
            $script:packSelfTestChecks++
        }
        [IO.File]::WriteAllText($path, '{"schemaVersion":1,"packs":[' + $valid + ']}')
        if ((Read-PackManifest $path).Count -ne 1) { throw 'pack-manifest-valid-rejected' }
        $script:packSelfTestChecks++
        $checks = $script:packSelfTestChecks
    }
    finally
    {
        if ([IO.Directory]::Exists($work)) { [IO.Directory]::Delete($work, $true) }
    }
    return $checks
}

function Invoke-Child {
    param(
        [Parameter(Mandatory)][string] $Executable,
        [Parameter(Mandatory)][string[]] $Arguments,
        [Parameter(Mandatory)][int] $TimeoutMilliseconds
    )

    $start = [Diagnostics.ProcessStartInfo]::new($Executable)
    $start.WorkingDirectory = $repositoryRoot
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    try
    {
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutMilliseconds))
        {
            $process.Kill($true)
            throw 'pack-query-timeout'
        }
        $process.WaitForExit()
        return [pscustomobject]@{ ExitCode = $process.ExitCode; Stdout = $stdout.Result; Stderr = $stderr.Result }
    }
    finally { $process.Dispose() }
}

$selfTestChecks = Invoke-RejectionSelfTest
if (-not $DotNetPath)
{
    $DotNetPath = (Get-Command dotnet -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
}
$DotNetPath = [IO.Path]::GetFullPath($DotNetPath)
$expectedPacksRoot = Join-Path ([IO.Path]::GetDirectoryName($DotNetPath)) 'packs'
$manifest = Read-PackManifest $manifestPath
$downloads = [Collections.Generic.List[object]]::new()
$resolved = [Collections.Generic.List[object]]::new()
$nugetRoot = $null

foreach ($project in $projects)
{
    $projectPath = Join-Path $repositoryRoot $project
    $assets = Read-JsonFile (Join-Path ([IO.Path]::GetDirectoryName($projectPath)) 'obj\project.assets.json')
    $packagesPath = [IO.Path]::GetFullPath([string]$assets.project.restore.packagesPath)
    if ($null -ne $nugetRoot -and $packagesPath -ine $nugetRoot) { throw 'pack-query-invalid' }
    $nugetRoot = $packagesPath
    foreach ($framework in $assets.project.frameworks.Values)
    {
        if ($null -eq $framework.downloadDependencies) { continue }
        foreach ($dependency in $framework.downloadDependencies)
        {
            $downloads.Add(@{ Id = [string]$dependency.name; Range = [string]$dependency.version })
        }
    }

    # Ask the SDK itself which pack directories this project compiles and links against.
    $query = Invoke-Child $DotNetPath @('msbuild', $projectPath, '-nologo', '-nodeReuse:false', '-p:Configuration=Release',
        '-t:ResolveTargetingPackAssets', '-getProperty:NetCoreTargetingPackRoot',
        '-getItem:ResolvedTargetingPack', '-getItem:ResolvedAppHostPack') 300000
    if ($query.ExitCode -ne 0) { throw 'pack-query-failed' }
    try { $result = $query.Stdout | ConvertFrom-Json -AsHashtable -Depth 64 }
    catch { throw 'pack-query-invalid' }
    # An overridden packs root would let any folder pass as "supplied by the SDK".
    $packsRoot = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([string]$result.Properties.NetCoreTargetingPackRoot))
    if ($packsRoot -ine $expectedPacksRoot) { throw 'pack-root-unexpected' }
    foreach ($itemType in @('ResolvedTargetingPack', 'ResolvedAppHostPack'))
    {
        $items = $result.Items[$itemType]
        if ($null -eq $items -or $items.Count -eq 0) { throw 'pack-query-invalid' }
        foreach ($item in $items) { $resolved.Add((ConvertTo-ResolvedPack $itemType $item)) }
    }
}

$rows = Assert-PackSet $manifest $downloads.ToArray() $resolved.ToArray() $nugetRoot $expectedPacksRoot
foreach ($row in $rows) { "PC_BLACK_BOX_PACK id=$($row.id) version=$($row.version) source=$($row.source)" }
$nugetCount = @($rows | Where-Object { $_.source -ceq 'nuget' }).Count
$sdkCount = @($rows | Where-Object { $_.source -ceq 'sdk-packs' }).Count
"PC_BLACK_BOX_PACK_INTEGRITY passed=true packs=$($manifest.Count) nuget=$nugetCount sdkPacks=$sdkCount selfTestChecks=$selfTestChecks"
