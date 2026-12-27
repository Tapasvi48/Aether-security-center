# Build everything the central console needs into one folder, on a Windows laptop WITH internet (Docker Desktop and
# git), for a VM WITHOUT internet. Run it from the repository folder, on the branch you want on the VM:
#   powershell -ExecutionPolicy Bypass -File easm\scripts\make-offline-bundle.ps1
#   powershell -ExecutionPolicy Bypass -File easm\scripts\make-offline-bundle.ps1 -Out D:\easm-offline
#   ... -Platform linux/arm64        only for an ARM VM (default linux/amd64)
#   ... -Hub <user>                  take the prebuilt <user>/aether-scan from Docker Hub instead of building
# The folder holds easm-images.tar (console image + caddy:2 HTTPS proxy) and edr-automate-src.tar.gz (the committed
# repository). Copy the whole folder to the VM, then on the VM:
#   mkdir edr-automate && tar -xzf easm-offline/edr-automate-src.tar.gz -C edr-automate
#   cd edr-automate && easm/scripts/vm.sh --offline ../easm-offline/easm-images.tar
#
# Read-only MIRROR of the laptop console on the VM (easm\docs\vm-mirror.md) - no build, no git, the published image:
#   powershell -ExecutionPolicy Bypass -File easm\scripts\make-offline-bundle.ps1 -Mirror
#       writes .\aether-mirror-bundle\ for the version in easm\IMAGE_VERSION (tapasvi11qwe/aether-scan:<version>)
#   ... -Mirror -Version v19 -Out D:\aether-mirror-bundle      another version / folder
#   ... -Mirror -NoHttps                                         leave out the caddy:2 HTTPS proxy (plain HTTP on 8770)
param([string]$Out = "", [string]$Platform = "linux/amd64", [string]$Hub = "", [switch]$Mirror, [string]$Version = "",
      [switch]$NoHttps)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..\..")
function Invoke-Step([string]$exe, [string[]]$argv) {
  & $exe @argv
  if ($LASTEXITCODE -ne 0) { throw "$exe $($argv -join ' ') failed" }
}
# docker save to a .tar, then gzip it with .NET (a PowerShell pipe would corrupt the binary stream); docker load
# on the VM reads the .tar.gz as it is
function Save-ImageGz([string]$image, [string]$dest) {
  $tar = "$dest.tar-tmp"
  Invoke-Step docker @("save", "-o", $tar, $image)
  $in = [System.IO.File]::OpenRead((Resolve-Path $tar))
  $outFs = [System.IO.File]::Create((Join-Path (Resolve-Path (Split-Path $dest -Parent)) (Split-Path $dest -Leaf)))
  $gz = New-Object System.IO.Compression.GZipStream($outFs, [System.IO.Compression.CompressionLevel]::Optimal)
  try { $in.CopyTo($gz) } finally { $gz.Dispose(); $outFs.Dispose(); $in.Dispose() }
  Remove-Item $tar
}

if ($Mirror) {
  if (-not $Version) { $Version = (Get-Content "easm\IMAGE_VERSION" -Raw).Trim() }
  if (-not $Out) { $Out = "aether-mirror-bundle" }
  $repo = if ($env:EASM_IMAGE_REPO) { $env:EASM_IMAGE_REPO } else { "tapasvi11qwe/aether-scan" }
  $image = "${repo}:$Version"
  New-Item -ItemType Directory -Force -Path (Join-Path $Out "proxy") | Out-Null
  Write-Host "pulling $image for $Platform..."
  Invoke-Step docker @("pull", "--platform", $Platform, $image)
  Write-Host "saving $image (a few GB, compressed)..."
  Save-ImageGz $image (Join-Path $Out "aether-scan-$Version.tar.gz")
  if (-not $NoHttps) {
    Invoke-Step docker @("pull", "--platform", $Platform, "caddy:2")
    Save-ImageGz "caddy:2" (Join-Path $Out "caddy-2.tar.gz")
  }
  Copy-Item "docker-compose.vm.yml" $Out
  (Get-Content "easm\deploy\mirror\vm.env.example") -replace '^EASM_IMAGE=.*', "EASM_IMAGE=$image" |
    Set-Content -Encoding ascii (Join-Path $Out "vm.env.example")
  Copy-Item "easm\deploy\proxy\Caddyfile", "easm\deploy\proxy\docker-compose.yml", "easm\deploy\proxy\proxy.env.example" (Join-Path $Out "proxy")
  @(
    "Aether EASM read-only mirror, $image (easm/docs/vm-mirror.md has the whole guide).",
    "On the VM, in this folder:",
    "  docker load -i aether-scan-$Version.tar.gz",
    "  cp vm.env.example .env && chmod 600 .env      # set EASM_MIRROR_TOKEN (same value as on the laptop) and EASM_ADMIN_PASSWORD",
    "  docker compose -f docker-compose.vm.yml up -d",
    "  curl -s http://127.0.0.1:8770/api/easm/health",
    "HTTPS on 443 instead (optional): docker load -i caddy-2.tar.gz; in .env set EASM_BIND=127.0.0.1 EASM_TRUST_PROXY=1",
    "EASM_COOKIE_SECURE=1 EASM_PUBLIC_URL=https://<vm ip>; docker compose -f docker-compose.vm.yml up -d;",
    "  cd proxy && printf 'EASM_DOMAIN=<vm ip>\nEASM_UPSTREAM=127.0.0.1:8770\nEASM_TLS=internal\n' > proxy.env && docker compose up -d --pull never",
    "  docker exec aether-proxy cat /data/caddy/pki/authorities/local/root.crt > vm-console-ca.crt   (copy it to the laptop)",
    "Firewall: allow TCP 8770 (or 443) from the VPN only."
  ) | Set-Content -Encoding ascii (Join-Path $Out "README-VM.txt")
  Get-ChildItem $Out | Format-Table Name, Length
  Write-Host "Mirror bundle ready in $Out. Copy the folder to the VM (scp -r $Out <user>@<vm>:~/ or a USB disk) and follow"
  Write-Host "$Out\README-VM.txt there."
  exit 0
}
if (-not $Out) { $Out = "easm-offline" }
$dirty = git status --porcelain --untracked-files=no
if ($dirty) { Write-Host "note: uncommitted changes are NOT in the bundle (it packs the last commit)." }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$env:DOCKER_DEFAULT_PLATFORM = $Platform
if ($Hub) {
  Write-Host "pulling $Hub/aether-scan:latest for $Platform..."
  Invoke-Step docker @("pull", "--platform", $Platform, "$Hub/aether-scan:latest")
  Invoke-Step docker @("tag", "$Hub/aether-scan:latest", "aether-easm:latest")   # the name the VM's compose file runs
} else {
  Write-Host "building the console image for $Platform (the first build takes a while)..."
  Invoke-Step docker @("compose", "-f", "easm/docker-compose.yml", "build")
}
Invoke-Step docker @("pull", "--platform", $Platform, "caddy:2")
Write-Host "saving the images (several GB)..."
Invoke-Step docker @("save", "-o", (Join-Path $Out "easm-images.tar"), "aether-easm:latest", "caddy:2")
Invoke-Step git @("archive", "--format=tar.gz", "-o", (Join-Path $Out "edr-automate-src.tar.gz"), "HEAD")
Get-ChildItem $Out | Format-Table Name, Length
$name = Split-Path $Out -Leaf
Write-Host "Bundle ready in $Out. Copy that folder to the VM (scp -r $Out user@<vm>:~/ or a USB disk), then on the VM:"
Write-Host "  mkdir edr-automate && tar -xzf $name/edr-automate-src.tar.gz -C edr-automate"
Write-Host "  cd edr-automate && easm/scripts/vm.sh --offline ../$name/easm-images.tar"
