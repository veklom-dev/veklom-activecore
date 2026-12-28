<#
.SYNOPSIS
  Reproducible Windows .exe Installer Builder for Veklom ActiveCore.
  Builds the Vite frontend, bundles server.ts into dist-server/server.mjs,
  packages a native Windows NSIS .exe + portable .exe via electron-builder,
  computes SHA-256 verification checksums, and optionally signs with Authenticode.

.NOTES
  Aligned with Canada CCCS ITSG-33, ASD ISM December 2026 (ISM-1730, ISM-1796, ISM-2056, ISM-2083, ISM-2230),
  EU Cyber Resilience Act (CRA), and US NIST SP 800-218 SSDF.
#>

$ErrorActionPreference = "Stop"

Write-Host "[1/5] Checking dependencies..." -ForegroundColor Cyan
if (!(Test-Path "node_modules")) {
  npm install --legacy-peer-deps --no-audit
}

Write-Host "[2/5] Building Vite production SPA + PWA service worker..." -ForegroundColor Cyan
npm run build

Write-Host "[3/5] Bundling local ActiveCore Node/Express control plane..." -ForegroundColor Cyan
npm run desktop:build-server

Write-Host "[4/5] Packaging native Windows .exe installer (NSIS + Portable)..." -ForegroundColor Cyan
npx electron-builder --config desktop/electron-builder.yml --win nsis portable --x64

Write-Host "[5/5] Generating SHA-256 verification manifest (SHA256SUMS.txt)..." -ForegroundColor Cyan
$outDir = Join-Path (Get-Location) "release-desktop"
$exeFiles = Get-ChildItem -Path $outDir -Filter "*.exe" -ErrorAction SilentlyContinue
$sumLines = @()
foreach ($file in $exeFiles) {
  $hash = (Get-FileHash -Path $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  $sumLines += "$hash  $($file.Name)"
}
$sumLines | Set-Content -Path (Join-Path $outDir "SHA256SUMS.txt") -Encoding UTF8

# Optional Authenticode signing when VEKLOM_CODESIGN_THUMBPRINT is set in CI
if ($env:VEKLOM_CODESIGN_THUMBPRINT) {
  Write-Host "Signing Windows .exe installers with Authenticode (SHA-256 + RFC3161 timestamp)..." -ForegroundColor Green
  foreach ($file in $exeFiles) {
    signtool sign /sha1 $env:VEKLOM_CODESIGN_THUMBPRINT /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $file.FullName
  }
}

Write-Host "Build complete. Installers and SHA256SUMS.txt are in: $outDir" -ForegroundColor Green
