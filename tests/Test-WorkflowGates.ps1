#Requires -Version 7.0
[CmdletBinding()]
param()

# The release workflow builds what gets shipped, so it must not run fewer gates than the source checks.
# This compares the gate scripts the two workflows invoke and fails when the release workflow lacks one,
# or runs it only in a step that a condition can skip or whose failure does not stop the job.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$checks = 0

function Get-GateStep {
    param([Parameter(Mandatory)][AllowEmptyString()][string] $WorkflowText)

    # Reads the steps lists line by line, without a YAML module, and keeps only the gate scripts named in
    # a step's run: value. A step with its own if: or a continue-on-error: other than false may not stop
    # the workflow, so its gates are marked skippable. A job-level if: covers packaging too and is ignored.
    $steps = [Collections.Generic.List[object]]::new()
    $step = $null
    $stepsIndent = -1
    $itemIndent = -1
    $keyIndent = -1
    $runIndent = -1
    foreach ($rawLine in $WorkflowText -split "`n")
    {
        # A commented-out invocation is not a gate that runs.
        $code = ($rawLine.TrimEnd("`r") -split '#', 2)[0]
        $text = $code.Trim()
        if ($text.Length -eq 0) { continue }
        $indent = $code.Length - $code.TrimStart(' ').Length

        if ($runIndent -ge 0)
        {
            if ($indent -gt $runIndent)
            {
                foreach ($match in [regex]::Matches($text, '\./tests/([A-Za-z0-9.-]+\.ps1)')) { $step.Names.Add($match.Groups[1].Value) }
                continue
            }
            $runIndent = -1
        }
        if ($stepsIndent -ge 0 -and $indent -le $stepsIndent)
        {
            $stepsIndent = -1
            $step = $null
        }
        if ($text -cmatch '^steps\s*:$')
        {
            $stepsIndent = $indent
            $itemIndent = -1
            $step = $null
            continue
        }
        if ($stepsIndent -lt 0) { continue }

        if ($text.StartsWith('- ') -and ($itemIndent -lt 0 -or $indent -eq $itemIndent))
        {
            $itemIndent = $indent
            $keyIndent = $indent + 2
            $step = [pscustomobject]@{ Names = [Collections.Generic.List[string]]::new(); Skippable = $false }
            $steps.Add($step)
            $text = $text.Substring(2).TrimStart()
        }
        elseif ($null -eq $step -or $indent -ne $keyIndent) { continue }

        if ($text -cmatch '^if\s*:') { $step.Skippable = $true }
        elseif ($text -cmatch '^continue-on-error\s*:(.*)$' -and $Matches[1].Trim() -cne 'false') { $step.Skippable = $true }
        elseif ($text -cmatch '^run\s*:(.*)$')
        {
            $value = $Matches[1].Trim()
            if ($value -cmatch '^[|>]') { $runIndent = $keyIndent }
            else
            {
                foreach ($match in [regex]::Matches($value, '\./tests/([A-Za-z0-9.-]+\.ps1)')) { $step.Names.Add($match.Groups[1].Value) }
            }
        }
    }
    return , $steps.ToArray()
}

function Get-GateScript {
    param([Parameter(Mandatory)][AllowEmptyString()][string] $WorkflowText, [switch] $UnconditionalOnly)

    $names = [Collections.Generic.List[string]]::new()
    # Assign first: a foreach over the call itself would take the returned array as a single item.
    $steps = Get-GateStep $WorkflowText
    foreach ($step in $steps)
    {
        if ($UnconditionalOnly -and $step.Skippable) { continue }
        foreach ($name in $step.Names) { if (-not $names.Contains($name)) { $names.Add($name) } }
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
function New-SampleWorkflow {
    param([Parameter(Mandatory)][string[]] $Step)

    # A job-level if: like release.yml's, which must not mark the job's steps as skippable.
    $lines = @('jobs:', '  package:', "    if: github.ref == 'refs/heads/main'", '    steps:')
    foreach ($item in $Step) { $lines += @($item -split "`n" | ForEach-Object { "      $_" }) }
    return $lines -join "`n"
}

$sourceSample = New-SampleWorkflow @('- run: ./tests/Test-A.ps1', "- name: Two gates`n  run: |`n    ./tests/Test-B.ps1`n    ./tests/Test-A.ps1")
$sampleGates = Get-GateScript $sourceSample
Assert-True ($sampleGates.Count -eq 2 -and $sampleGates[0] -ceq 'Test-A.ps1' -and $sampleGates[1] -ceq 'Test-B.ps1') 'gate-parse-failed'
$missing = Get-MissingGate $sampleGates (Get-GateScript (New-SampleWorkflow @('- run: ./tests/Test-A.ps1')) -UnconditionalOnly)
Assert-True ($missing.Count -eq 1 -and $missing[0] -ceq 'Test-B.ps1') 'missing-gate-accepted'
$missing = Get-MissingGate $sampleGates (Get-GateScript (New-SampleWorkflow @("- run: |`n    ./tests/Test-A.ps1`n    # ./tests/Test-B.ps1")) -UnconditionalOnly)
Assert-True ($missing.Count -eq 1) 'commented-gate-accepted'
$missing = Get-MissingGate $sampleGates (Get-GateScript (New-SampleWorkflow @('- run: ./tests/Test-A.ps1', '- run: ./tests/test-b.ps1')) -UnconditionalOnly)
Assert-True ($missing.Count -eq 1) 'renamed-gate-accepted'
$complete = New-SampleWorkflow @('- run: ./tests/Test-B.ps1', "- run: |`n    ./tests/Test-A.ps1`n    ./tests/Test-C.ps1")
Assert-True ((Get-MissingGate $sampleGates (Get-GateScript $complete -UnconditionalOnly)).Count -eq 0) 'complete-gates-rejected'

# A gate counts only when its step runs and its failure stops the workflow.
$missing = Get-MissingGate $sampleGates (Get-GateScript (New-SampleWorkflow @('- run: ./tests/Test-A.ps1', "- name: Skipped`n  if: false`n  run: ./tests/Test-B.ps1")) -UnconditionalOnly)
Assert-True ($missing.Count -eq 1 -and $missing[0] -ceq 'Test-B.ps1') 'conditional-gate-accepted'
$missing = Get-MissingGate $sampleGates (Get-GateScript (New-SampleWorkflow @('- run: ./tests/Test-A.ps1', "- if: github.event_name == 'push'`n  run: |`n    ./tests/Test-B.ps1")) -UnconditionalOnly)
Assert-True ($missing.Count -eq 1) 'conditional-block-gate-accepted'
$missing = Get-MissingGate $sampleGates (Get-GateScript (New-SampleWorkflow @('- run: ./tests/Test-A.ps1', "- run: ./tests/Test-B.ps1`n  continue-on-error: true")) -UnconditionalOnly)
Assert-True ($missing.Count -eq 1) 'non-blocking-gate-accepted'
$missing = Get-MissingGate $sampleGates (Get-GateScript (New-SampleWorkflow @('- run: ./tests/Test-A.ps1', "- run: ./tests/Test-B.ps1`n  continue-on-error: false")) -UnconditionalOnly)
Assert-True ($missing.Count -eq 0) 'blocking-gate-rejected'
$missing = Get-MissingGate $sampleGates (Get-GateScript (New-SampleWorkflow @('- run: ./tests/Test-A.ps1', "- name: ./tests/Test-B.ps1`n  run: echo skipped")) -UnconditionalOnly)
Assert-True ($missing.Count -eq 1) 'name-only-gate-accepted'
$missing = Get-MissingGate $sampleGates (Get-GateScript ((New-SampleWorkflow @('- run: ./tests/Test-A.ps1')) + "`n    env:`n      NOTE: ./tests/Test-B.ps1") -UnconditionalOnly)
Assert-True ($missing.Count -eq 1) 'gate-outside-steps-accepted'
# The source checks still require a gate that they run only conditionally.
Assert-True ((Get-GateScript (New-SampleWorkflow @("- if: false`n  run: ./tests/Test-A.ps1"))).Count -eq 1) 'conditional-source-gate-dropped'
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

$missing = Get-MissingGate $required (Get-GateScript $release -UnconditionalOnly)
Assert-True ($missing.Count -eq 0) "release-gates-missing names=$($missing -join ',')"
Assert-True (Test-GatesPrecedePackaging $release) 'release-packaging-before-gates'

"PC_BLACK_BOX_WORKFLOW_GATES passed=true gates=$($required.Count) checks=$checks"
