param(
  [string]$ApiToken = $env:CLOUDFLARE_API_TOKEN,
  [string]$AccountId = $env:CLOUDFLARE_ACCOUNT_ID,
  [string]$RoomPassword = ""
)

$ErrorActionPreference = "Stop"

if (-not $AccountId) {
  $AccountId = Read-Host "Enter your Cloudflare Account ID"
}
if (-not $ApiToken) {
  $ApiToken = Read-Host "Enter your Cloudflare API Token (Edit Cloudflare Workers)"
}

$env:CLOUDFLARE_API_TOKEN = $ApiToken
$env:CLOUDFLARE_ACCOUNT_ID = $AccountId

$workerDir = Join-Path $PSScriptRoot "..\worker"
Push-Location $workerDir
try {
  Write-Host "[*] Installing Worker dependencies..." -ForegroundColor Cyan
  npm install

  Write-Host "[*] Deploying Cloudflare Worker + Durable Object..." -ForegroundColor Cyan
  npx wrangler deploy

  if ($RoomPassword) {
    Write-Host "[*] Setting ROOM_PASSWORD secret..." -ForegroundColor Cyan
    $RoomPassword | npx wrangler secret put ROOM_PASSWORD
  } else {
    Write-Host "[!] No global ROOM_PASSWORD set. Peers with the same password will still share an isolated room." -ForegroundColor Yellow
  }

  Write-Host "[+] Deployment complete! Use the workers.dev URL printed above in cflan." -ForegroundColor Green
}
finally {
  Pop-Location
}
