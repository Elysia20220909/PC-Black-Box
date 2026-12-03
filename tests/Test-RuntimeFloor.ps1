#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $BelowFloorDotNet,
    [Parameter(Mandatory)][string] $AtFloorDotNet,
    [string] $AssemblyPath = (Join-Path $PSScriptRoot '..\bin\Release\net10.0-windows10.0.17763.0\PC Black Box.dll')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$assembly = (Get-Item -LiteralPath $AssemblyPath).FullName

function Invoke-FloorCheck([string] $DotNet, [string] $Version, [int] $ExpectedExit) {
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = (Get-Item -LiteralPath $DotNet).FullName
    $start.Arguments = '"' + $assembly + '" --security-status'
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.EnvironmentVariables.Remove('DOTNET_ROLL_FORWARD')
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(60000)) {
            $process.Kill()
            throw "Runtime $Version startup timed out."
        }
        if ($process.ExitCode -ne $ExpectedExit) {
            throw "Runtime $Version returned $($process.ExitCode), expected $ExpectedExit."
        }
        if ($ExpectedExit -eq 1) {
            $refusal = "PC_BLACK_BOX_RUNTIME_FLOOR version=$Version minimum=10.0.15 refusing=true"
            if ($stderr.Result.TrimEnd() -cne $refusal -or $stdout.Result.Length -ne 0) {
                throw "Runtime $Version did not report the expected startup refusal."
            }
        } else {
            $lines = $stdout.Result -split '\r?\n'
            if ($stderr.Result -cmatch '(?m)^PC_BLACK_BOX_RUNTIME_FLOOR ' -or
                $lines -cmatch '^PC_BLACK_BOX_RUNTIME_FLOOR ' -or
                $lines -cnotcontains "PC_BLACK_BOX_RUNTIME version=$Version processArchitecture=x64" -or
                -not ($lines -cmatch '^PC_BLACK_BOX_SECURITY .* enforced=true controls=16/16 ')) {
                throw "Runtime $Version did not reach the expected security status."
            }
        }
        "PC_BLACK_BOX_RUNTIME_FLOOR_TEST version=$Version exit=$ExpectedExit passed=true"
    } finally {
        $process.Dispose()
    }
}

Invoke-FloorCheck $BelowFloorDotNet '10.0.14' 1
Invoke-FloorCheck $AtFloorDotNet '10.0.15' 0
