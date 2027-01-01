$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$dest = "c:\Project\storage\database\backups\securescope-$ts.db"
New-Item -ItemType Directory -Path "c:\Project\storage\database\backups" -Force | Out-Null
if (Test-Path "c:\Project\apps\api\data\securescope.db") {
  Copy-Item "c:\Project\apps\api\data\securescope.db" $dest -Force
  Write-Host "Backed up database to $dest"
}
