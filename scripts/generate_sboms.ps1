<#
.SYNOPSIS
    Generate CycloneDX SBOMs with Syft for real installs of three sampled packages.

.DESCRIPTION
    For each package this creates a clean virtual environment, installs the exact
    version pinned in data/sample.json, and lets Syft catalog the environment's
    site-packages. The SBOMs are written to data/sboms/ together with `pip freeze`
    output as an independent cross-check. Compare them with deps.dev afterwards:

        python -m inherited_risk compare-sboms

    Requires Syft on PATH (winget install Anchore.Syft) and the Python launcher.

.PARAMETER PythonVersion
    Interpreter used for the environments, passed to the `py` launcher.
#>
param(
    [string]$PythonVersion = "3.13",
    [string[]]$Packages = @("pytest==9.2.0", "fastapi==0.168.0", "huggingface-hub==2.7.0")
)

$ErrorActionPreference = "Stop"
# Package-level SBOMs only: without this Syft also lists every installed file.
$env:SYFT_FILE_METADATA_SELECTION = "none"
$repo = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $repo "data\sboms"
$work = Join-Path ([System.IO.Path]::GetTempPath()) "inherited-risk-sboms"
New-Item -ItemType Directory -Force $outDir, $work | Out-Null

foreach ($spec in $Packages) {
    $name = $spec.Split("==")[0]
    $venv = Join-Path $work $name
    if (Test-Path $venv) { Remove-Item -Recurse -Force $venv }

    Write-Host "== $spec"
    py "-$PythonVersion" -m venv $venv
    $python = Join-Path $venv "Scripts\python.exe"
    & $python -m pip install --quiet --disable-pip-version-check $spec
    if ($LASTEXITCODE -ne 0) { throw "pip install $spec failed" }

    & $python -m pip freeze --all | Out-File -Encoding utf8 (Join-Path $outDir "$name.pip-freeze.txt")
    $sitePackages = Join-Path $venv "Lib\site-packages"
    syft "dir:$sitePackages" --quiet --source-name $name --source-version $spec.Split("==")[-1] `
        -o "cyclonedx-json=$(Join-Path $outDir "$name.cdx.json")"
    if ($LASTEXITCODE -ne 0) { throw "syft failed for $spec" }
}

$meta = [ordered]@{
    generated_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    syft_version = ((syft version) | Select-String "^Version:").ToString().Split(":")[1].Trim()
    python = (& py "-$PythonVersion" --version)
    platform = "windows"
    packages = $Packages
}
$meta | ConvertTo-Json | Out-File -Encoding utf8 (Join-Path $outDir "generation.json")
Write-Host "SBOMs written to $outDir"
