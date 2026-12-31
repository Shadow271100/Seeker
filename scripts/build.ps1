param(
    [switch]$Installer,
    [string]$Iscc = "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$artifacts = Join-Path $root 'artifacts'
$payload = Join-Path $artifacts 'payload'
$downloads = Join-Path $artifacts 'downloads'
foreach ($dir in @($payload, $downloads)) { [IO.Directory]::CreateDirectory($dir) | Out-Null }

function Invoke-Checked([string]$Command, [string[]]$Arguments) {
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Command failed with exit code $LASTEXITCODE" }
}
function Copy-ZipEntry($Zip, $Entry, [string]$Destination) {
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Destination)) | Out-Null
    $inputStream = $Entry.Open()
    $outputStream = [IO.File]::Create($Destination)
    try { $inputStream.CopyTo($outputStream) }
    finally { $outputStream.Dispose(); $inputStream.Dispose() }
}
function Get-EntryHash($Entry) {
    $stream = $Entry.Open()
    $sha = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose(); $stream.Dispose() }
}

$engines = Get-Content (Join-Path $root 'engines.lock.json') -Raw | ConvertFrom-Json
foreach ($engine in $engines) {
    $versions = @($engine)
    switch ($engine.name) {
        'mihomo' { $versions += [pscustomobject]@{version='v1.19.35'; asset='mihomo-windows-amd64-v1-v1.19.35.zip'; executableSha256='91252a65f22b21fe9185872f38b58e793c994bd2a3749df2327612c827eef292'; name='mihomo'}; $repo='MetaCubeX/mihomo' }
        'sing-box' { $versions += [pscustomobject]@{version='v1.14.10'; asset='sing-box-1.14.10-windows-amd64.zip'; executableSha256='60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663'; name='sing-box'}; $repo='SagerNet/sing-box' }
        'xray' { $versions += [pscustomobject]@{version='v26.11.9'; asset='Xray-windows-64.zip'; executableSha256='1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185'; name='xray'}; $repo='XTLS/Xray-core' }
        default { throw "Unknown engine $($engine.name)" }
    }
    foreach ($version in $versions) {
        $downloadDir = Join-Path $downloads ($version.name + '-' + $version.version)
        [IO.Directory]::CreateDirectory($downloadDir) | Out-Null
        $asset = $version.asset
        if ($version.name -eq 'mihomo' -and $version.version -eq 'v1.19.36') {
            $asset = 'mihomo-windows-amd64-v1-v1.19.36.zip'
        }
        $archive = Join-Path $downloadDir $asset
        if (!(Test-Path -LiteralPath $archive)) {
            $partial=$archive+'.partial'
            try {
                Invoke-WebRequest -Uri "https://github.com/$repo/releases/download/$($version.version)/$asset" -OutFile $partial -TimeoutSec 120
                [IO.File]::Move($partial,$archive)
            } finally { if([IO.File]::Exists($partial)){[IO.File]::Delete($partial)} }
        }
        if ($version.sha256 -and (Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant() -ne $version.sha256) {
            throw "Archive hash mismatch: $asset"
        }
        $zip = [IO.Compression.ZipFile]::OpenRead($archive)
        try {
            $entry = $zip.Entries | Where-Object { $_.FullName.EndsWith('.exe', [StringComparison]::OrdinalIgnoreCase) } |
                Where-Object { (Get-EntryHash $_) -eq $version.executableSha256 } | Select-Object -First 1
            if (!$entry) { throw "Executable hash not found: $asset" }
            $file = if ($version.version -eq $engine.version) { $engine.name + '.exe' } else { $engine.name + '-' + $version.version.TrimStart('v') + '.exe' }
            $dest = Join-Path $payload ('vendor\' + $engine.name)
            Copy-ZipEntry $zip $entry (Join-Path $dest $file)
            if ($engine.name -eq 'xray' -and $version.version -eq $engine.version) {
                foreach ($name in @('geoip.dat','geosite.dat','wintun.dll','LICENSE-Wintun')) {
                    $part = $zip.GetEntry($name)
                    if (!$part) { throw "Missing $name in Xray archive" }
                    $outName = if ($name -eq 'LICENSE-Wintun') { 'WINTUN-LICENSE.txt' } else { $name }
                    Copy-ZipEntry $zip $part (Join-Path $dest $outName)
                }
            }
        } finally { $zip.Dispose() }
    }
}
$app = Join-Path $payload 'app'
foreach ($project in @('Seeker.Desktop','Seeker.Recovery')) {
    $out = if ($project -eq 'Seeker.Desktop') { $app } else { Join-Path $app 'recovery' }
    Invoke-Checked 'dotnet' @('publish',(Join-Path $root "src\$project"),'-c','Release','-r','win-x64','--self-contained','true',
        '--artifacts-path',(Join-Path $artifacts 'dotnet'),'-o',$out,'-p:DebugType=None','-p:DebugSymbols=false','-p:RuntimeFrameworkVersion=10.0.16')
}
Copy-Item -LiteralPath (Join-Path $root 'engines.lock.json') -Destination (Join-Path $app 'cores.lock.json')
$hashes = [ordered]@{}
foreach ($name in @('Seeker.Recovery.exe','Seeker.Recovery.dll','Seeker.Core.dll','Seeker.Recovery.deps.json','Seeker.Recovery.runtimeconfig.json')) {
    $hashes[$name] = (Get-FileHash -LiteralPath (Join-Path $app "recovery\$name")).Hash.ToLowerInvariant()
}
[IO.File]::WriteAllText((Join-Path $app 'recovery-hashes.json'), ($hashes | ConvertTo-Json))
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
Invoke-Checked $csc @('/nologo','/target:winexe','/reference:System.Windows.Forms.dll',
    ('/win32icon:' + (Join-Path $root 'docs\branding\seeker.ico')),
    ('/out:' + (Join-Path $payload 'Seeker.exe')), (Join-Path $root 'installer\Launcher.cs'))
[IO.File]::WriteAllBytes((Join-Path $payload 'admin.flag'), [byte[]]@())
$licenseDest = Join-Path $payload 'licenses'
[IO.Directory]::CreateDirectory($licenseDest) | Out-Null
Get-ChildItem -LiteralPath (Join-Path $root 'licenses') -File | Copy-Item -Destination $licenseDest
Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination (Join-Path $licenseDest 'Seeker-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $root 'THIRD_PARTY_NOTICES.md') -Destination $licenseDest
if ($Installer) {
    Invoke-Checked $Iscc @((Join-Path $root 'installer\Seeker.iss'))
}
