# Builds the hybrid release assets (WinRust.exe + payload components), uploads them to a GitHub Release,
# generates _site\v1\stable.json with SHA-256/size and rollout_percent, and signs it with winrust-sign.
#   hybrid-release.ps1 -Tag v0.9.0-test1 -RolloutPercent 100 -Repo Gh0st2222/WinRust-Hybrid
# Needs GH_TOKEN (or GITHUB_TOKEN) and WINRUST_SIGNING_KEY pointing at the private key file.
param(
    [Parameter(Mandatory)][string]$Tag,
    [int]$RolloutPercent = 100,
    [Parameter(Mandatory)][string]$Repo
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
Set-Location $root
if ($Tag -notmatch '^v\d+\.\d+\.\d+') { throw 'tag must look like v0.9.0 or v0.9.0-test1' }
if ($RolloutPercent -lt 0 -or $RolloutPercent -gt 100) { throw 'rollout_percent must be 0..100' }

$dist = Join-Path $root 'hybrid-dist'
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
New-Item -ItemType Directory $dist | Out-Null
Copy-Item (Join-Path $root 'target\release\plugin-launcher.exe') (Join-Path $dist 'WinRust.exe') -Force

$items = [System.Collections.Generic.List[object]]::new()
$items.Add([pscustomobject]@{ Name = 'WinRust.exe'; Asset = 'WinRust.exe'; Path = (Join-Path $dist 'WinRust.exe') })
foreach ($l in Get-Content (Join-Path $root 'payload.txt')) {
    if ($l -match '^\s*(#|$)') { continue }
    $name = ($l -split '=', 2)[0].Trim()
    $src = Join-Path $root "payload\$name"
    if (-not (Test-Path $src)) { throw "missing payload file: $src (run scripts\build-all.ps1 first)" }
    $asset = ($name -replace ' ', '.')
    $dst = Join-Path $dist $asset
    Copy-Item $src $dst -Force
    $items.Add([pscustomobject]@{ Name = $name; Asset = $asset; Path = $dst })
}

$strict = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$view = & gh release view $Tag --repo $Repo 2>$null
if ($LASTEXITCODE -ne 0) {
    & gh release create $Tag --repo $Repo --title "WinRust Hybrid $Tag" --notes "Hybrid auto-update release $Tag"
    if ($LASTEXITCODE) { $ErrorActionPreference = $strict; throw 'gh release create failed' }
}
$files = @($items | ForEach-Object { $_.Path })
& gh release upload $Tag @files --repo $Repo --clobber
$uploadExit = $LASTEXITCODE
$ErrorActionPreference = $strict
if ($uploadExit) { throw 'gh release upload failed' }

$comps = [ordered]@{}
foreach ($i in $items) {
    $sha = (Get-FileHash $i.Path -Algorithm SHA256).Hash.ToLower()
    $size = (Get-Item $i.Path).Length
    $comps[$i.Name] = [ordered]@{
        url    = "https://github.com/$Repo/releases/download/$Tag/$($i.Asset)"
        sha256 = $sha
        size   = $size
    }
}
$manifest = [ordered]@{
    version              = $Tag
    min_updater_version  = '0.8.0'
    rollout_percent      = $RolloutPercent
    components           = $comps
}
$site = Join-Path $root '_site\v1'
New-Item -ItemType Directory -Force $site | Out-Null
$json = $manifest | ConvertTo-Json -Depth 6
$stable = Join-Path $site 'stable.json'
[IO.File]::WriteAllText($stable, $json + "`n", (New-Object Text.UTF8Encoding $false))

$sign = Join-Path $root 'target\release\winrust-sign.exe'
if (-not (Test-Path $sign)) { throw 'winrust-sign.exe is missing: run cargo build --release -p winrust-sign' }
& $sign sign $stable (Join-Path $site 'stable.json.sig')
if ($LASTEXITCODE) { throw 'signing failed: is WINRUST_SIGNING_KEY set to the private key file?' }
Write-Host "stable.json signed for $Tag (rollout $RolloutPercent%, $($items.Count) components)"
