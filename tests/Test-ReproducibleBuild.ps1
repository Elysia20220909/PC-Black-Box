#Requires -Version 7.0
[CmdletBinding()]
param(
    [string] $DotNetPath,
    # Only for demonstrating the comparison: a different value for the second build must fail the gate.
    [string] $SecondSourceRevisionId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Builds the committed HEAD twice from git-archive copies at two different paths outside the checkout,
# with -p:DebugType=none, and fails unless 'PC Black Box.dll' is byte-identical. An archive copy has no
# .git, so both builds receive the commit as -p:SourceRevisionId, which gives them the InformationalVersion
# a checkout would embed. Uncommitted changes are not built, and the checkout itself is not written to.

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$assemblyRelative = 'bin\Release\net10.0-windows10.0.17763.0\PC Black Box.dll'

if (-not $DotNetPath)
{
    $DotNetPath = (Get-Command dotnet -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
}
$git = (Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$commit = (& $git -C $repositoryRoot rev-parse HEAD)
if ($LASTEXITCODE -ne 0 -or $commit -cnotmatch '^[0-9a-f]{40}$') { throw 'commit-query-failed' }
if (-not $SecondSourceRevisionId) { $SecondSourceRevisionId = $commit }

$work = Join-Path ([IO.Path]::GetTempPath()) ('pcb-repro-' + [Guid]::NewGuid().ToString('N'))
$builds = @(
    [ordered]@{ Root = Join-Path $work 'a'; Revision = $commit; Sha256 = $null },
    [ordered]@{ Root = Join-Path $work 'second-copy\at-a-deeper-path'; Revision = $SecondSourceRevisionId; Sha256 = $null }
)
try
{
    [void][IO.Directory]::CreateDirectory($work)
    $archive = Join-Path $work 'source.zip'
    & $git -C $repositoryRoot archive --format=zip -o $archive HEAD
    if ($LASTEXITCODE -ne 0) { throw 'archive-failed' }

    foreach ($build in $builds)
    {
        Expand-Archive -LiteralPath $archive -DestinationPath $build.Root
        $project = Join-Path $build.Root 'Destiny2BlackBox.csproj'
        & $DotNetPath restore $project --locked-mode --force --configfile (Join-Path $build.Root 'NuGet.Config') -v minimal
        if ($LASTEXITCODE -ne 0) { throw 'restore-failed' }
        & $DotNetPath build $project -c Release --no-restore --no-incremental --disable-build-servers -nologo -v minimal `
            -p:UseSharedCompilation=false -p:DebugType=none "-p:SourceRevisionId=$($build.Revision)"
        if ($LASTEXITCODE -ne 0) { throw 'build-failed' }
        $build.Sha256 = (Get-FileHash -LiteralPath (Join-Path $build.Root $assemblyRelative) -Algorithm SHA256).Hash
    }
}
finally
{
    if ([IO.Directory]::Exists($work)) { [IO.Directory]::Delete($work, $true) }
}

if ($builds[0].Sha256 -cne $builds[1].Sha256)
{
    [Console]::Error.WriteLine("PC_BLACK_BOX_REPRODUCIBLE_BUILD passed=false commit=$commit first=$($builds[0].Sha256) second=$($builds[1].Sha256)")
    exit 1
}
"PC_BLACK_BOX_REPRODUCIBLE_BUILD passed=true commit=$commit sha256=$($builds[0].Sha256)"
