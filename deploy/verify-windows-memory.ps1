<#
.SYNOPSIS
    Veklom ActiveCore — Windows Memory Parity v1 Verification Probe
.DESCRIPTION
    Measures and verifies real host memory posture for BOTH:
      1. Native Windows processes (Physical RAM, Free RAM, OS Commit Limit, Commit Usage, 50% logical cap)
      2. WSL 2 boundary (presence, .wslconfig memory cap, autoMemoryReclaim)
    Performs a safe, bounded in-process allocation probe to verify budget-enforcement math
    without modifying any system-wide settings. Outputs clean machine-readable JSON.
.PARAMETER BudgetPct
    Logical working-set cap as percentage of physical RAM (default: 50).
.PARAMETER Json
    Output machine-readable JSON only.
#>
param(
    [int]$BudgetPct = 50,
    [switch]$Json
)

$ErrorActionPreference = "Stop"

$cs = Get-CimInstance -ClassName Win32_ComputerSystem
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$perf = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Memory -ErrorAction SilentlyContinue

$physicalBytes = [int64]$cs.TotalPhysicalMemory
$freePhysicalBytes = [int64]$os.FreePhysicalMemory * 1KB
$commitLimitBytes = if ($perf) { [int64]$perf.CommitLimit } else { [int64]$os.TotalVirtualMemorySize * 1KB }
$committedBytes = if ($perf) { [int64]$perf.CommittedBytes } else { ([int64]$os.TotalVirtualMemorySize - [int64]$os.FreeVirtualMemory) * 1KB }

$capBytes = [int64][math]::Floor($physicalBytes * ($BudgetPct / 100.0))
$usedPhysicalBytes = $physicalBytes - $freePhysicalBytes
$usedPhysicalPct = [math]::Round(($usedPhysicalBytes / [math]::Max([int64]1, $physicalBytes)) * 100, 2)
$commitUsedPct = [math]::Round(($committedBytes / [math]::Max([int64]1, $commitLimitBytes)) * 100, 2)

# Probe WSL2 config state (read-only)
$wslConfigPath = Join-Path $env:USERPROFILE ".wslconfig"
$wslConfigExists = Test-Path $wslConfigPath
$wslConfigRaw = if ($wslConfigExists) { Get-Content $wslConfigPath -Raw } else { "" }
$wslMemoryConfigured = if ($wslConfigRaw -match '(?m)^\s*memory\s*=\s*(.+)$') { $Matches[1].Trim() } else { $null }
$wslReclaimConfigured = if ($wslConfigRaw -match '(?m)^\s*autoMemoryReclaim\s*=\s*(.+)$') { $Matches[1].Trim() } else { $null }

# Safe 4 MB bounded allocation check to verify real process working-set tracking
$procBefore = (Get-Process -Id $PID).WorkingSet64
$probeBuf = New-Object byte[] (4 * 1024 * 1024)
for ($i = 0; $i -lt $probeBuf.Length; $i += 4096) { $probeBuf[$i] = 1 }
$procAfter = (Get-Process -Id $PID).WorkingSet64
$deltaBytes = $procAfter - $procBefore
$probeBuf = $null
[System.GC]::Collect()

$withinCap = $procAfter -lt $capBytes

$report = [ordered]@{
    schema = "veklom.windows-memory-parity.v1"
    measuredAt = (Get-Date).ToUniversalTime().ToString("o")
    host = [ordered]@{
        osCaption = $os.Caption
        osBuild = $os.BuildNumber
        architecture = $env:PROCESSOR_ARCHITECTURE
    }
    nativeWindows = [ordered]@{
        physicalRamBytes = $physicalBytes
        physicalRamGB = [math]::Round($physicalBytes / 1GB, 2)
        freePhysicalBytes = $freePhysicalBytes
        usedPhysicalPct = $usedPhysicalPct
        commitLimitBytes = $commitLimitBytes
        committedBytes = $committedBytes
        commitUsedPct = $commitUsedPct
        budgetPct = $BudgetPct
        logicalWorkingSetCapBytes = $capBytes
        logicalWorkingSetCapGB = [math]::Round($capBytes / 1GB, 2)
        processWorkingSetBytes = $procAfter
        allocationProbeDeltaBytes = $deltaBytes
        withinBudgetCap = $withinCap
    }
    wsl2Boundary = [ordered]@{
        wslConfigPath = $wslConfigPath
        wslConfigExists = $wslConfigExists
        configuredMemory = $wslMemoryConfigured
        configuredAutoMemoryReclaim = $wslReclaimConfigured
        note = "WSL2 settings govern Linux workloads inside the VM slice only; native Windows processes use commit charge & working-set caps."
    }
    verdict = if ($withinCap) { "PASS_WITHIN_BUDGET" } else { "CAP_EXCEEDED" }
}

if ($Json) {
    $report | ConvertTo-Json -Depth 5
} else {
    Write-Host "=== Veklom ActiveCore Windows Memory Parity v1 ===" -ForegroundColor Cyan
    Write-Host "  Physical RAM     : $($report.nativeWindows.physicalRamGB) GB ($usedPhysicalPct% used)"
    Write-Host "  Commit Limit     : $([math]::Round($commitLimitBytes/1GB,2)) GB ($commitUsedPct% committed)"
    Write-Host "  50% Logical Cap  : $($report.nativeWindows.logicalWorkingSetCapGB) GB"
    Write-Host "  Probe Delta (4MB): $deltaBytes bytes"
    Write-Host "  WSL2 .wslconfig  : exists=$wslConfigExists memory=$wslMemoryConfigured reclaim=$wslReclaimConfigured"
    Write-Host "  Verdict          : $($report.verdict)" -ForegroundColor Green
}
