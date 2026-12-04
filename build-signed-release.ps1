[CmdletBinding()]
param(
    [ValidateSet('arm64-v8a', 'universal', 'armeabi-v7a', 'x86', 'x86_64')]
    [string]$Abi = 'arm64-v8a',
    [string]$KeyStore = 'D:\Tools\DevTools\signing\v2rayng-release.p12',
    [string]$KeyAlias = 'v2rayng-release'
)

$ErrorActionPreference = 'Stop'
function Assert-File([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Required file not found: $Path" }
}
function Assert-Exit([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed (exit $LASTEXITCODE)." }
}

$project = Join-Path $PSScriptRoot 'V2rayNG'
$KeyStore = [IO.Path]::GetFullPath($KeyStore)
$env:JAVA_HOME = 'D:\Tools\DevTools\jdk-17'
$env:ANDROID_HOME = 'D:\Tools\DevTools\android-sdk'
$keytool = Join-Path $env:JAVA_HOME 'bin\keytool.exe'
$signer = Join-Path $env:ANDROID_HOME 'build-tools\37.0.0\apksigner.bat'
$wrapper = Join-Path $project 'gradlew.bat'
$outDir = Join-Path $project 'app\build\outputs\apk\playstore\release'
foreach ($file in @($wrapper, $keytool, $signer, (Join-Path $project 'app\libs\libv2ray.aar'))) { Assert-File $file }
$requiredAbis = if ($Abi -eq 'universal') { 'arm64-v8a', 'armeabi-v7a', 'x86', 'x86_64' } else { $Abi }
foreach ($arch in $requiredAbis) {
    foreach ($lib in 'libhev-socks5-tunnel.so', 'libhevsockstun.so') { Assert-File (Join-Path $project "app\libs\$arch\$lib") }
}

if (Test-Path -LiteralPath $KeyStore) {
    Assert-File $KeyStore
    Write-Host "Reusing keystore: $KeyStore (alias: $KeyAlias)"
} else {
    Write-Host "No keystore found: $KeyStore"
    if ((Read-Host 'First release? Type CREATE to generate a key. For updates, restore your original key instead') -cne 'CREATE') { throw 'Key creation cancelled.' }
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($KeyStore)) | Out-Null
    & $keytool -genkeypair -storetype PKCS12 -keystore $KeyStore -alias $KeyAlias -keyalg RSA -keysize 3072 -validity 10000 -dname 'CN=v2rayNG Personal Release'
    Assert-Exit 'Key generation'
    Write-Host 'Back up this keystore and keep its password in a password manager.'
}

Push-Location -LiteralPath $project
try {
    Write-Host 'Building Playstore Release...'
    & $wrapper ':app:assemblePlaystoreRelease' '--console=plain'
    Assert-Exit 'Release build'
    $metadata = Get-Content -LiteralPath (Join-Path $outDir 'output-metadata.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $target = @($metadata.elements | Where-Object {
        $abiFilters = @($_.filters | Where-Object { $_.filterType -eq 'ABI' })
        ($Abi -eq 'universal' -and $abiFilters.Count -eq 0) -or ($Abi -in $abiFilters.value)
    })
    if ($target.Count -ne 1) { throw "Expected one $Abi APK in current build metadata. Found $($target.Count)." }
    $inputApk = Join-Path $outDir $target[0].outputFile
    Assert-File $inputApk
    # Keep signed copies separate from Gradle's APK outputs; never overwrite an earlier build.
    $dest = Join-Path $PSScriptRoot ('V2rayNG\app\build\distributions\signed\' + [guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($dest) | Out-Null
    $base = [IO.Path]::GetFileNameWithoutExtension($inputApk)
    $pending = Join-Path $dest 'pending.apk'
    $final = Join-Path $dest "$base-signed.apk"
    try {
        & $signer sign --ks $KeyStore --ks-key-alias $KeyAlias --v4-signing-enabled false --out $pending $inputApk
        Assert-Exit 'APK signing'
        & $signer verify --verbose --print-certs $pending
        Assert-Exit 'Signature verification'
        [IO.File]::Move($pending, $final)
    } finally {
        if ([IO.File]::Exists($pending)) { [IO.File]::Delete($pending) }
    }
    Write-Host "Verified APK: $final"
    Write-Host "File SHA-256: $((Get-FileHash -Algorithm SHA256 -LiteralPath $final).Hash)"
} finally { Pop-Location }
