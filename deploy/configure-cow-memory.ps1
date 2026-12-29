<#
.SYNOPSIS
    Veklom ActiveCore — Windows-Native Copy-on-Write (CoW) Memory Hardening Script
.DESCRIPTION
    Windows parity companion to deploy/configure-cow-memory.sh:
      1. Probes real physical RAM and OS commit charge via CIM/WMI.
      2. Calculates the 50% logical working-set cap (reserving 50% headroom for CoW page splits).
      3. Emits ACTIVECORE_COW_MAX_WORKING_SET_BYTES to .activecore-cow.env.
      4. Optionally writes/updates %UserProfile%\.wslconfig with memory= (50% cap) and autoMemoryReclaim=gradual.
.PARAMETER DryRun
    Preview all calculations and actions without writing any files.
.PARAMETER ApplyWslConfig
    Write/update %UserProfile%\.wslconfig (creates backup .wslconfig.bak first).
#>
param(
    [switch]$DryRun,
    [switch]$ApplyWslConfig
)

$ErrorActionPreference = "Stop"

# 1. Probe real host physical RAM & commit charge
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$totalRamBytes = [int64]$cs.TotalPhysicalMemory
$totalRamMB = [math]::Floor($totalRamBytes / 1MB)
$capBytes = [int64][math]::Floor($totalRamBytes * 0.5)
$capMB = [math]::Floor($capBytes / 1MB)
$freeRamMB = [math]::Floor(([int64]$os.FreePhysicalMemory * 1KB) / 1MB)

Write-Host "=== Veklom ActiveCore Windows CoW Memory Configuration ===" -ForegroundColor Cyan
Write-Host "  Physical RAM detected        : $totalRamMB MB ($freeRamMB MB free)"
Write-Host "  Logical Working Set Cap (50%): $capMB MB ($capBytes bytes)"

# 2. Write ActiveCore runtime cap env file
$envOut = Join-Path (Get-Location) ".activecore-cow.env"
$envContent = @(
    "# Managed by Veklom ActiveCore Windows CoW Memory Hardening"
    "ACTIVECORE_COW_MAX_WORKING_SET_BYTES=$capBytes"
    "ACTIVECORE_COW_MAX_WORKING_SET_PCT=50"
    "ACTIVECORE_COW_SCOPE=host-physical-ram"
) -join "`n"

if ($DryRun) {
    Write-Host "  [DRY-RUN] Would write $envOut" -ForegroundColor Yellow
} else {
    Set-Content -Path $envOut -Value $envContent -Encoding ascii
    Write-Host "  [OK] Wrote working-set cap environment to $envOut" -ForegroundColor Green
}

# 3. Optional WSL 2 .wslconfig boundary alignment
$wslConfigPath = Join-Path $env:USERPROFILE ".wslconfig"
$wslBlock = @(
    "[wsl2]"
    "memory=${capMB}MB"
    "autoMemoryReclaim=gradual"
    "sparseVhd=true"
) -join "`n"

if ($ApplyWslConfig) {
    if ($DryRun) {
        Write-Host "  [DRY-RUN] Would write ${wslConfigPath}:" -ForegroundColor Yellow
        Write-Host $wslBlock
    } else {
        if (Test-Path $wslConfigPath) {
            Copy-Item -Path $wslConfigPath -Destination "${wslConfigPath}.bak" -Force
            Write-Host "  [OK] Backed up existing .wslconfig to ${wslConfigPath}.bak" -ForegroundColor Green
        }
        Set-Content -Path $wslConfigPath -Value $wslBlock -Encoding ascii
        Write-Host "  [OK] Wrote WSL 2 boundary config to $wslConfigPath (run 'wsl --shutdown' to apply)" -ForegroundColor Green
    }
} else {
    Write-Host "  [INFO] Pass -ApplyWslConfig to align $wslConfigPath with memory=${capMB}MB and autoMemoryReclaim=gradual" -ForegroundColor DarkGray
}

Write-Host "=== Windows CoW Memory Hardening Complete ===" -ForegroundColor Cyan
