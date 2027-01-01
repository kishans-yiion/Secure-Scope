Write-Host "Starting Secure Scope API (4000) and Web (5173)..."
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd c:\Project; npm run dev:api"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd c:\Project; npm run dev:web"
