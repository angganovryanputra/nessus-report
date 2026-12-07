<#
.SYNOPSIS
Zero-downtime online SQLite + assets backup for Mini PC Docker deployments on Windows.
#>
param(
    [Alias("OutDir")]
    [string]$BackupDir = ".\backups",
    [int]$RetainDays = 14
)

$ErrorActionPreference = "Stop"
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$resolvedBackupDir = if ([System.IO.Path]::IsPathRooted($BackupDir)) {
    $BackupDir
} else {
    Join-Path $repoRoot $BackupDir
}
New-Item -ItemType Directory -Force -Path $resolvedBackupDir | Out-Null
$stamp = Get-Date -Format "yyyy-MM-dd-HHmm"
$stage = Join-Path $env:TEMP "nr-backup-$stamp"
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Push-Location $repoRoot
try {
    docker compose exec -T -u pwuser nessus-report `
        python -c "import sqlite3; s=sqlite3.connect('/data/app.db', timeout=30.0); d=sqlite3.connect('/data/tmp/backup.db', timeout=30.0); s.backup(d, pages=500); d.close(); s.close()"
    if ($LASTEXITCODE -ne 0) { throw "SQLite online backup failed" }

    Copy-Item "data\tmp\backup.db" (Join-Path $stage "app.db")
    if (Test-Path ".env") {
        Copy-Item ".env" (Join-Path $stage ".env")
    } else {
        Write-Warning ".env not found at $repoRoot; backup will not contain SECRET_KEY."
    }
    if (Test-Path "data\assets") { Copy-Item "data\assets" (Join-Path $stage "assets") -Recurse }

    $zipPath = Join-Path $resolvedBackupDir "nessus-report-$stamp.zip"
    Compress-Archive -Path "$stage\*" -DestinationPath $zipPath -Force
    Get-ChildItem $resolvedBackupDir -Filter "nessus-report-*.zip" |
        Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$RetainDays) } |
        Remove-Item -Force
    Write-Output "Backup created: $zipPath"
}
finally {
    Remove-Item "data\tmp\backup.db" -Force -ErrorAction SilentlyContinue
    Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
    Pop-Location
}
