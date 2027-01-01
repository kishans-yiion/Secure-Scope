$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Write-Host "Starting Secure Scope API (4000) and Web (5173) from $repoRoot..."
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$repoRoot'; npm run dev:api"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$repoRoot'; npm run dev:web"
