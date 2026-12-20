$ErrorActionPreference = "Stop"

# Ensure TLS 1.2 on Windows 10 PowerShell 5.1.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = "mefiance/Rust-Log-Analyser"
$BinName = "rla.exe"
$Version = if ($env:RLA_VERSION) { $env:RLA_VERSION } else { "latest" }
$InstallDir = if ($env:RLA_INSTALL_DIR) {
    $env:RLA_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA "Programs\rla\bin"
}

function Get-TargetTriple {
    $arch = $null
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        $arch = $env:PROCESSOR_ARCHITECTURE
    }

    switch ($arch.ToUpperInvariant()) {
        "ARM64" { return "aarch64-pc-windows-msvc" }
        "X64"   { return "x86_64-pc-windows-msvc" }
        "AMD64" { return "x86_64-pc-windows-msvc" }
        default {
            throw "Unsupported Windows architecture '$arch'. Install via: cargo install --git https://github.com/$Repo rla-cli"
        }
    }
}

function Verify-Sha256Checksum {
    param(
        [Parameter(Mandatory = $true)][string]$ArchivePath,
        [Parameter(Mandatory = $true)][string]$ChecksumsPath,
        [Parameter(Mandatory = $true)][string]$ArchiveName
    )

    $expected = $null
    foreach ($line in Get-Content -Path $ChecksumsPath) {
        $parts = ($line.Trim() -split "\s+")
        if ($parts.Length -ge 2 -and $parts[1] -eq $ArchiveName) {
            $expected = $parts[0].ToLowerInvariant()
            break
        }
    }

    if (-not $expected) {
        throw "Checksum entry for '$ArchiveName' not found in checksums.txt."
    }

    $actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA256 checksum mismatch for $ArchiveName!`n  expected: $expected`n  actual:   $actual"
    }
}

function Add-ToUserPath {
    param([Parameter(Mandatory = $true)][string]$Directory)

    $normalizedTarget = $Directory.TrimEnd('\')
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if ($userPath) {
        $entries = $userPath -split ';' | Where-Object { $_ -and $_.Trim() -ne "" }
    }

    $alreadyPresent = $false
    foreach ($entry in $entries) {
        if ($entry.Trim().TrimEnd('\').Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
            $alreadyPresent = $true
            break
        }
    }

    if (-not $alreadyPresent) {
        $updated = if ($entries.Count -gt 0) {
            ($entries + $Directory) -join ';'
        } else {
            $Directory
        }
        [Environment]::SetEnvironmentVariable("Path", $updated, "User")
        Write-Host "Added $Directory to your User PATH. Restart your terminal if needed."
    }

    $sessionEntries = $env:Path -split ';' | Where-Object { $_ -and $_.Trim() -ne "" }
    $inSession = $false
    foreach ($entry in $sessionEntries) {
        if ($entry.Trim().TrimEnd('\').Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
            $inSession = $true
            break
        }
    }
    if (-not $inSession) {
        $env:Path = "$Directory;$env:Path"
    }
}

$target = Get-TargetTriple
$archiveName = "rla-$target.zip"
$baseUrl = if ($Version -eq "latest") {
    "https://github.com/$Repo/releases/latest/download"
} else {
    "https://github.com/$Repo/releases/download/$Version"
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("rla-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

try {
    $archivePath = Join-Path $tmpDir $archiveName
    $checksumsPath = Join-Path $tmpDir "checksums.txt"
    $extractDir = Join-Path $tmpDir "extracted"

    Write-Host "Downloading rla ($target)..."
    Invoke-WebRequest -Uri "$baseUrl/$archiveName" -OutFile $archivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$baseUrl/checksums.txt" -OutFile $checksumsPath -UseBasicParsing

    Verify-Sha256Checksum -ArchivePath $archivePath -ChecksumsPath $checksumsPath -ArchiveName $archiveName

    Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $destExe = Join-Path $InstallDir $BinName
    $srcExe = Join-Path $extractDir $BinName
    Move-Item -Path $srcExe -Destination $destExe -Force

    Add-ToUserPath -Directory $InstallDir

    Write-Host "Installed rla to $destExe"
    & $destExe --version
} finally {
    if (Test-Path -Path $tmpDir) {
        Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
