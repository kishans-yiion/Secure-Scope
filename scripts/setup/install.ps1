Write-Host "Installing Secure Scope dependencies..."
npm --prefix apps/api install
npm --prefix apps/web install
python -m pip install -r apps/scanner/requirements.txt
