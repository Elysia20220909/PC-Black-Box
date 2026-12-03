#Requires -Version 7.0
[CmdletBinding()]
param()

# The release workflow builds what gets shipped, so it must not run fewer gates than the source checks.
# This compares the gate scripts the two workflows invoke and fails when the release workflow lacks one.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$checks = 0

function Get-GateScript {
    param([Parameter(Mandatory)][AllowEmptyString()][string] $WorkflowText)

    $names = [Collections.Generic.List[string]]::new()
    foreach ($line in $WorkflowText -split "`n")
    {
        # A commented-out invocation is not a gate that runs.
        $code = ($line -split '#', 2)[0]
        foreach ($match in [regex]::Matches($code, '\./tests/([A-Za-z0-9.-]+\.ps1)'))
        {
            if (-not $names.Contains($match.Groups[1].Value)) { $names.Add($match.Groups[1].Value) }
        }
    }
    return , $names.ToArray()
}

function Get-MissingGate {
    param([AllowEmptyCollection()][string[]] $Required, [AllowEmptyCollection()][string[]] $Actual)

    return , @($Required | Where-Object { $Actual -cnotcontains $_ })
}

function Test-GatesPrecedePackaging {
    param([Parameter(Mandatory)][AllowEmptyString()][string] $WorkflowText)

    $publish = [regex]::Matches($WorkflowText, 'gh release create')
    if ($publish.Count -ne 1) { return $false }
    $lastGate = [regex]::Matches($WorkflowText, '\./tests/[A-Za-z0-9.-]+\.ps1') | Select-Object -Last 1
    return $null -ne $lastGate -and $lastGate.Index -lt $publish[0].Index
}

function Assert-True {
    param([bool] $Condition, [Parameter(Mandatory)][string] $Reason)

    if (-not $Condition) { throw $Reason }
    $script:checks++
}

# The comparison itself must fail on the drift it exists to catch.
$sourceSample = "run: ./tests/Test-A.ps1`n  run: |`n    ./tests/Test-B.ps1`n    ./tests/Test-A.ps1"
$sampleGates = Get-GateScript $sourceSample
Assert-True ($sampleGates.Count -eq 2 -and $sampleGates[0] -ceq 'Test-A.ps1' -and $sampleGates[1] -ceq 'Test-B.ps1') 'gate-parse-failed'
$missing = Get-MissingGate $sampleGates (Get-GateScript 'run: ./tests/Test-A.ps1')
Assert-True ($missing.Count -eq 1 -and $missing[0] -ceq 'Test-B.ps1') 'missing-gate-accepted'
$missing = Get-MissingGate $sampleGates (Get-GateScript "run: ./tests/Test-A.ps1`n# ./tests/Test-B.ps1")
Assert-True ($missing.Count -eq 1) 'commented-gate-accepted'
$missing = Get-MissingGate $sampleGates (Get-GateScript "run: ./tests/Test-A.ps1`nrun: ./tests/test-b.ps1")
Assert-True ($missing.Count -eq 1) 'renamed-gate-accepted'
Assert-True ((Get-MissingGate $sampleGates (Get-GateScript "./tests/Test-B.ps1`n./tests/Test-A.ps1`n./tests/Test-C.ps1")).Count -eq 0) 'complete-gates-rejected'
Assert-True (Test-GatesPrecedePackaging "./tests/Test-A.ps1`ngh release create v1") 'gate-order-rejected'
Assert-True (-not (Test-GatesPrecedePackaging "gh release create v1`n./tests/Test-A.ps1")) 'late-gate-accepted'
Assert-True (-not (Test-GatesPrecedePackaging './tests/Test-A.ps1')) 'missing-packaging-accepted'
Assert-True (-not (Test-GatesPrecedePackaging 'gh release create v1')) 'ungated-packaging-accepted'

$sourceChecks = Get-Content -LiteralPath (Join-Path $repositoryRoot '.github/workflows/windows-ci.yml') -Raw
$release = Get-Content -LiteralPath (Join-Path $repositoryRoot '.github/workflows/release.yml') -Raw
$required = Get-GateScript $sourceChecks
Assert-True ($required.Count -gt 0) 'source-gates-not-found'
foreach ($name in $required)
{
    Assert-True (Test-Path -LiteralPath (Join-Path $PSScriptRoot $name) -PathType Leaf) "gate-script-not-found name=$name"
}

$missing = Get-MissingGate $required (Get-GateScript $release)
Assert-True ($missing.Count -eq 0) "release-gates-missing names=$($missing -join ',')"
Assert-True (Test-GatesPrecedePackaging $release) 'release-packaging-before-gates'

"PC_BLACK_BOX_WORKFLOW_GATES passed=true gates=$($required.Count) checks=$checks"
