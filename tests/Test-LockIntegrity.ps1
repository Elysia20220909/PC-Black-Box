#Requires -Version 7.0
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Locked restore compares requested ranges and content hashes with the lock file, but not its "resolved"
# versions: editing only a resolved version still restores with exit code 0, and only the later build
# notices. Run this after every locked restore. For each project it requires packages.lock.json,
# obj/project.assets.json and the extracted package's .nupkg.metadata to name the same packages,
# versions and SHA-512 content hashes, and every resolved version to satisfy its requested range.
# A rejection self-test against tampered copies runs first, so a checker that stopped rejecting fails
# before its verdict on the real files is believed.

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$projectDirectories = @('.', 'tests\RuntimeBoundaryProbe')

function Read-JsonFile {
    param([Parameter(Mandatory)][string] $Path)

    if (-not [IO.File]::Exists($Path)) { throw 'lock-input-missing' }
    try { return [IO.File]::ReadAllText($Path) | ConvertFrom-Json -AsHashtable -Depth 64 }
    catch { throw 'lock-input-invalid' }
}

function ConvertTo-NuGetVersion {
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text)

    $match = [regex]::Match($Text, '^(?<numbers>[0-9]{1,9}(?:\.[0-9]{1,9}){0,3})(?:-(?<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$')
    if (-not $match.Success) { throw 'lock-version-invalid' }
    $numbers = [long[]]::new(4)
    $parts = $match.Groups['numbers'].Value.Split('.')
    for ($i = 0; $i -lt $parts.Length; $i++) { $numbers[$i] = [long]::Parse($parts[$i], [Globalization.CultureInfo]::InvariantCulture) }
    [string[]]$prerelease = [string[]]::new(0)
    if ($match.Groups['pre'].Success) { $prerelease = $match.Groups['pre'].Value.Split('.') }
    return [pscustomobject]@{ Numbers = $numbers; Prerelease = $prerelease }
}

function Compare-NuGetVersion {
    param([Parameter(Mandatory)] $Left, [Parameter(Mandatory)] $Right)

    for ($i = 0; $i -lt 4; $i++)
    {
        if ($Left.Numbers[$i] -ne $Right.Numbers[$i]) { return [int]$Left.Numbers[$i].CompareTo($Right.Numbers[$i]) }
    }
    # A release sorts after every prerelease of the same numbers; labels compare as NuGet does.
    $leftLabels = $Left.Prerelease
    $rightLabels = $Right.Prerelease
    if ($leftLabels.Length -eq 0 -or $rightLabels.Length -eq 0) { return [int]$rightLabels.Length.CompareTo($leftLabels.Length) }
    for ($i = 0; $i -lt [Math]::Min($leftLabels.Length, $rightLabels.Length); $i++)
    {
        $leftNumber = [long]0
        $rightNumber = [long]0
        $leftNumeric = [long]::TryParse($leftLabels[$i], [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$leftNumber)
        $rightNumeric = [long]::TryParse($rightLabels[$i], [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$rightNumber)
        $order = if ($leftNumeric -and $rightNumeric) { $leftNumber.CompareTo($rightNumber) }
            elseif ($leftNumeric) { -1 }
            elseif ($rightNumeric) { 1 }
            else { [StringComparer]::OrdinalIgnoreCase.Compare($leftLabels[$i], $rightLabels[$i]) }
        if ($order -ne 0) { return [int][Math]::Sign($order) }
    }
    return [int]$leftLabels.Length.CompareTo($rightLabels.Length)
}

function Test-VersionInRange {
    param([Parameter(Mandatory)][string] $Range, [Parameter(Mandatory)] $Version)

    $text = $Range.Trim()
    # A bare version is NuGet's "at least" form.
    if ($text -notmatch '^[\[\(]') { return (Compare-NuGetVersion $Version (ConvertTo-NuGetVersion $text)) -ge 0 }
    $match = [regex]::Match($text, '^(?<open>[\[\(])\s*(?<min>[^,\s\[\]\(\)]*)\s*(?:(?<comma>,)\s*(?<max>[^,\s\[\]\(\)]*)\s*)?(?<close>[\]\)])$')
    if (-not $match.Success) { throw 'lock-range-invalid' }
    $minimum = $match.Groups['min'].Value
    $maximum = $match.Groups['max'].Value
    if (-not $match.Groups['comma'].Success)
    {
        if ($match.Groups['open'].Value -cne '[' -or $match.Groups['close'].Value -cne ']' -or $minimum.Length -eq 0) { throw 'lock-range-invalid' }
        return (Compare-NuGetVersion $Version (ConvertTo-NuGetVersion $minimum)) -eq 0
    }
    if ($minimum.Length -eq 0 -and $maximum.Length -eq 0) { throw 'lock-range-invalid' }
    if ($minimum.Length -ne 0)
    {
        $order = Compare-NuGetVersion $Version (ConvertTo-NuGetVersion $minimum)
        if ($order -lt 0 -or ($order -eq 0 -and $match.Groups['open'].Value -ceq '(')) { return $false }
    }
    if ($maximum.Length -ne 0)
    {
        $order = Compare-NuGetVersion $Version (ConvertTo-NuGetVersion $maximum)
        if ($order -gt 0 -or ($order -eq 0 -and $match.Groups['close'].Value -ceq ')')) { return $false }
    }
    return $true
}

function Get-InstalledContentHash {
    param([Parameter(Mandatory)][string] $PackagesRoot, [Parameter(Mandatory)][string] $LibraryPath)

    # For a signed package, NuGet's content hash covers the archive without its signature file, so it is
    # not the SHA-512 of the .nupkg bytes. Compare it with the .nupkg.metadata NuGet wrote when it
    # extracted the package; binding that record to the downloaded bytes remains NuGet's own check.
    # The assets file names the package folder as "<lowercase id>/<normalized version>".
    if ($LibraryPath -notmatch '^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*/[0-9a-z]+(?:[.+-][0-9a-z]+)*$') { throw 'lock-package-path-invalid' }
    $root = [IO.Path]::GetFullPath($PackagesRoot)
    $directory = [IO.Path]::GetFullPath((Join-Path $root $LibraryPath))
    if (-not $directory.StartsWith([IO.Path]::TrimEndingDirectorySeparator($root) + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase))
    {
        throw 'lock-package-path-invalid'
    }
    $path = Join-Path $directory '.nupkg.metadata'
    if (-not [IO.File]::Exists($path)) { throw 'lock-package-missing' }
    $metadata = Read-JsonFile $path
    if ($metadata.contentHash -isnot [string]) { throw 'lock-package-hash-mismatch' }
    return $metadata.contentHash
}

function Assert-LockMatchesAssets {
    param(
        [Parameter(Mandatory)][string] $LockPath,
        [Parameter(Mandatory)][string] $AssetsPath,
        [Parameter(Mandatory)][string] $PackagesRoot
    )

    $lock = Read-JsonFile $LockPath
    $assets = Read-JsonFile $AssetsPath
    if ($lock.version -ne 1 -or $lock.dependencies -isnot [Collections.IDictionary]) { throw 'lock-format-unsupported' }
    if ($assets.version -notin @(3, 4) -or $assets.targets -isnot [Collections.IDictionary] -or
        $assets.libraries -isnot [Collections.IDictionary]) { throw 'lock-format-unsupported' }

    $listed = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($assets.targets.Count -ne $lock.dependencies.Count) { throw 'lock-framework-mismatch' }
    foreach ($targetName in $assets.targets.Keys)
    {
        # A runtime-specific target ("tfm/rid") would need its own lock group; none is expected here.
        if ($targetName.Contains('/')) { throw 'lock-framework-mismatch' }
        $framework = $assets.project.frameworks[$targetName]
        if ($null -eq $framework -or -not $lock.dependencies.Contains([string]$framework.framework)) { throw 'lock-framework-mismatch' }
        $entries = $lock.dependencies[[string]$framework.framework]
        $installed = $assets.targets[$targetName]
        $installedKeys = @($installed.Keys)
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($name in $entries.Keys)
        {
            $entry = $entries[$name]
            if ($entry.type -cnotin @('Direct', 'Transitive')) { throw 'lock-entry-type-unsupported' }
            if ($entry.resolved -isnot [string] -or $entry.contentHash -isnot [string]) { throw 'lock-entry-invalid' }
            $resolved = ConvertTo-NuGetVersion $entry.resolved
            if ($entry.type -ceq 'Direct')
            {
                # The lock must still describe what the project declares, or "requested" proves nothing.
                $declared = if ($null -ne $framework.dependencies) { $framework.dependencies[$name] } else { $null }
                if ($entry.requested -isnot [string] -or $null -eq $declared -or $declared.version -isnot [string] -or
                    ($entry.requested -replace '\s', '') -cne ($declared.version -replace '\s', ''))
                {
                    throw 'lock-requested-mismatch'
                }
            }
            if ($null -ne $entry.requested -and -not (Test-VersionInRange ([string]$entry.requested) $resolved)) { throw 'lock-resolved-outside-requested' }

            $key = @($installedKeys | Where-Object { $_ -ieq "$name/$($entry.resolved)" })
            if ($key.Count -ne 1 -or $installed[$key[0]].type -cne 'package') { throw 'lock-resolved-mismatch' }
            $library = $assets.libraries[$key[0]]
            if ($null -eq $library -or $library.sha512 -cne $entry.contentHash) { throw 'lock-content-hash-mismatch' }
            if ((Get-InstalledContentHash $PackagesRoot ([string]$library.path)) -cne $entry.contentHash) { throw 'lock-package-hash-mismatch' }
            [void]$seen.Add($key[0])
            [void]$listed.Add($key[0])
        }
        foreach ($key in $installedKeys)
        {
            if (-not $seen.Contains($key)) { throw 'lock-unlisted-package' }
        }
    }
    foreach ($key in $assets.libraries.Keys)
    {
        if (-not $listed.Contains($key)) { throw 'lock-unlisted-package' }
    }
    return $listed.Count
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
    $lockSource = Join-Path $repositoryRoot 'packages.lock.json'
    $assetsSource = Join-Path $repositoryRoot 'obj\project.assets.json'
    $baseAssets = Read-JsonFile $assetsSource
    $sourcePackages = [string]$baseAssets.project.restore.packagesPath
    $work = Join-Path ([IO.Path]::GetTempPath()) ('pcb-lock-selftest-' + [Guid]::NewGuid().ToString('N'))
    $fixturePackages = Join-Path $work 'packages'
    $lockPath = Join-Path $work 'packages.lock.json'
    $assetsPath = Join-Path $work 'project.assets.json'
    $checks = 0
    [void][IO.Directory]::CreateDirectory($work)
    try
    {
        # The fixture packages folder holds copies of the extraction records, so tampering never touches
        # the real global packages folder.
        foreach ($library in $baseAssets.libraries.Values)
        {
            $relative = [string]$library.path
            [void][IO.Directory]::CreateDirectory((Join-Path $fixturePackages $relative))
            [IO.File]::Copy((Join-Path $sourcePackages $relative '.nupkg.metadata'), (Join-Path $fixturePackages $relative '.nupkg.metadata'))
        }

        $baseLock = Read-JsonFile $lockSource
        $group = @($baseLock.dependencies.Keys)[0]
        $direct = @($baseLock.dependencies[$group].Keys | Where-Object { $baseLock.dependencies[$group][$_].type -ceq 'Direct' })
        if ($direct.Count -eq 0) { throw 'self-test-fixture-empty' }
        $package = $direct[0]
        $resolved = [string]$baseLock.dependencies[$group][$package].resolved
        $target = @($baseAssets.targets.Keys)[0]
        $libraryKey = "$package/$resolved"

        function Invoke-Case {
            param([scriptblock] $Mutate, [string] $Reason)

            $lock = Read-JsonFile $lockSource
            $assets = Read-JsonFile $assetsSource
            & $Mutate $lock $assets
            [IO.File]::WriteAllText($lockPath, ($lock | ConvertTo-Json -Depth 64))
            [IO.File]::WriteAllText($assetsPath, ($assets | ConvertTo-Json -Depth 64))
            if ($Reason) { Assert-Rejected { Assert-LockMatchesAssets $lockPath $assetsPath $fixturePackages } $Reason }
            else { [void](Assert-LockMatchesAssets $lockPath $assetsPath $fixturePackages) }
            $script:selfTestChecks++
        }

        $script:selfTestChecks = 0
        foreach ($case in @(
            @('[3.4.0, 3.4.0]', '3.4.0', $true), @('[3.4.0, 3.4.0]', '3.3.0', $false), @('[3.4.0]', '3.4.0', $true),
            @('[3.4.0]', '3.4.1', $false), @('3.4.0', '3.5.0', $true), @('3.4.0', '3.3.9', $false),
            @('[1.0.0, )', '1.0.0', $true), @('(1.0.0, )', '1.0.0', $false), @('(, 2.0.0)', '2.0.0', $false),
            @('(, 2.0.0]', '2.0.0', $true), @('[1.0.0, 2.0.0)', '2.0.0-beta.1', $true), @('[1.0.0, )', '1.0.0-rc.1', $false),
            @('[1.0.0-rc.2, )', '1.0.0-rc.10', $true), @('[1.0.0-rc.2, )', '1.0.0-rc.1', $false), @('[1.0, 1.0]', '1.0.0.0', $true)
        ))
        {
            if ((Test-VersionInRange $case[0] (ConvertTo-NuGetVersion $case[1])) -ne $case[2]) { throw "range-check-failed range=$($case[0]) version=$($case[1])" }
            $script:selfTestChecks++
        }
        foreach ($invalid in @('[]', '[,]', '(3.4.0)', '[3.4.0', '[1.0.0, 2.0.0, 3.0.0]'))
        {
            Assert-Rejected { Test-VersionInRange $invalid (ConvertTo-NuGetVersion '1.0.0') } 'lock-range-invalid'
            $script:selfTestChecks++
        }
        # The untampered copies must pass, or every rejection below proves nothing.
        Invoke-Case { param($lock, $assets) } $null
        # The audited gap: only "resolved" edited, which locked restore accepts with exit code 0.
        Invoke-Case { param($lock, $assets) $lock.dependencies[$group][$package].resolved = '3.3.0' } 'lock-resolved-outside-requested'
        # Both requested and resolved edited: the lock no longer describes the project's declaration.
        Invoke-Case {
            param($lock, $assets)
            $lock.dependencies[$group][$package].requested = '[3.3.0, 3.3.0]'
            $lock.dependencies[$group][$package].resolved = '3.3.0'
        } 'lock-requested-mismatch'
        # The project and the lock both widened, but restore still installed a version outside the range.
        Invoke-Case {
            param($lock, $assets)
            $lock.dependencies[$group][$package].requested = '[99.0.0, )'
            $assets.project.frameworks[$target].dependencies[$package].version = '[99.0.0, )'
        } 'lock-resolved-outside-requested'
        Invoke-Case { param($lock, $assets) $lock.dependencies[$group][$package].contentHash = Get-AlteredHash $lock.dependencies[$group][$package].contentHash } 'lock-content-hash-mismatch'
        Invoke-Case { param($lock, $assets) $assets.libraries[$libraryKey].sha512 = Get-AlteredHash $assets.libraries[$libraryKey].sha512 } 'lock-content-hash-mismatch'
        # Restore installed a different version than the lock names.
        Invoke-Case {
            param($lock, $assets)
            $assets.targets[$target]["$package/3.3.0"] = $assets.targets[$target][$libraryKey]
            $assets.targets[$target].Remove($libraryKey)
            $assets.libraries["$package/3.3.0"] = $assets.libraries[$libraryKey]
            $assets.libraries.Remove($libraryKey)
        } 'lock-resolved-mismatch'
        # Restore installed a package the lock does not list.
        Invoke-Case {
            param($lock, $assets)
            $assets.targets[$target]['Unlisted.Package/1.0.0'] = @{ type = 'package' }
            $assets.libraries['Unlisted.Package/1.0.0'] = @{ sha512 = 'AA=='; type = 'package'; path = 'unlisted.package/1.0.0' }
        } 'lock-unlisted-package'
        Invoke-Case { param($lock, $assets) $lock.dependencies[$group].Remove($package) } 'lock-unlisted-package'
        Invoke-Case {
            param($lock, $assets)
            $lock.dependencies['net99.0'] = $lock.dependencies[$group]
            $lock.dependencies.Remove($group)
        } 'lock-framework-mismatch'

        # The extracted package must still be the one the lock and assets describe.
        $metadataPath = Join-Path $fixturePackages ([string]$baseAssets.libraries[$libraryKey].path) '.nupkg.metadata'
        $original = [IO.File]::ReadAllText($metadataPath)
        $metadata = $original | ConvertFrom-Json -AsHashtable
        $metadata.contentHash = Get-AlteredHash $metadata.contentHash
        [IO.File]::WriteAllText($metadataPath, ($metadata | ConvertTo-Json))
        Invoke-Case { param($lock, $assets) } 'lock-package-hash-mismatch'
        [IO.File]::Delete($metadataPath)
        Invoke-Case { param($lock, $assets) } 'lock-package-missing'
        [IO.File]::WriteAllText($metadataPath, $original)
        Invoke-Case { param($lock, $assets) } $null
        $checks = $script:selfTestChecks
    }
    finally
    {
        if ([IO.Directory]::Exists($work)) { [IO.Directory]::Delete($work, $true) }
    }
    return $checks
}

$selfTestChecks = Invoke-RejectionSelfTest
$packages = 0
foreach ($directory in $projectDirectories)
{
    $projectRoot = Join-Path $repositoryRoot $directory
    $assetsPath = Join-Path $projectRoot 'obj\project.assets.json'
    $assets = Read-JsonFile $assetsPath
    $packages += Assert-LockMatchesAssets (Join-Path $projectRoot 'packages.lock.json') $assetsPath ([string]$assets.project.restore.packagesPath)
}
"PC_BLACK_BOX_LOCK_INTEGRITY passed=true projects=$($projectDirectories.Count) packages=$packages selfTestChecks=$selfTestChecks"
