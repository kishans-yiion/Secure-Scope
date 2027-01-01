$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$backupDir = Join-Path $repoRoot "storage\database\backups"
$dest = Join-Path $backupDir "securescope-$ts.db"
$dbPath = Join-Path $repoRoot "apps\api\data\securescope.db"
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
if (Test-Path $dbPath) {
  Copy-Item $dbPath $dest -Force
  Write-Host "Backed up database to $dest"
}
