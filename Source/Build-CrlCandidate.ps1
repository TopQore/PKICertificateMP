#requires -Version 5.1
<#
.SYNOPSIS
Build the core SCOM CRL candidate with Visual Studio and VSAE on Windows.
.EXAMPLE
.\Build-CrlCandidate.ps1 -PrepareLabKey
.EXAMPLE
.\Build-CrlCandidate.ps1 -Lab
.EXAMPLE
.\Build-CrlCandidate.ps1 -KeyFile C:\ApprovedSigning\Pki.snk
.PARAMETER SdkDirectory
Optional local directory containing SCOM SDK binaries, for offline bundle validation.
#>
[CmdletBinding(DefaultParameterSetName = 'Lab')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Lab')] [switch] $Lab,
    [Parameter(Mandatory, ParameterSetName = 'Prepare')] [switch] $PrepareLabKey,
    [Parameter(Mandatory, ParameterSetName = 'Signed')] [string] $KeyFile,
    [string] $SdkDirectory
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Use Windows PowerShell 5.1 (powershell.exe).'
}

function Find-VsaeMSBuild {
    $command = Get-Command msbuild.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($command) { return $command.Source }

    $locator = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $locator -PathType Leaf) {
        $instances = & $locator -sort -products '*' -requires Microsoft.Component.MSBuild -property installationPath
        $firstMSBuild = $null
        foreach ($instance in $instances) {
            foreach ($bin in 'MSBuild\Current\Bin\MSBuild.exe', 'MSBuild\15.0\Bin\MSBuild.exe') {
                $path = Join-Path $instance $bin
                if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
                # Prefer installations with instance-local VSAE targets. Older VSAE can use shared targets.
                $targets = Join-Path $instance 'MSBuild\Microsoft\VSAC\Microsoft.SystemCenter.OperationsManager.targets'
                if (Test-Path -LiteralPath $targets -PathType Leaf) { return $path }
                if (-not $firstMSBuild) { $firstMSBuild = $path }
            }
        }
        if ($firstMSBuild) { return $firstMSBuild }
    }
    throw 'MSBuild.exe was not found. Run in the Developer Command Prompt of the Visual Studio installation with VSAE, or use -PrepareLabKey and rebuild Cert_V3 in that IDE.'
}

function Find-StrongNameTool {
    $command = Get-Command sn.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($command) { return $command.Source }

    $sdkTools = Join-Path ${env:ProgramFiles(x86)} 'Microsoft SDKs\Windows\v*\bin\NETFX*Tools\sn.exe'
    $tool = Get-Item -Path $sdkTools -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
    if ($tool) { return $tool.FullName }
    throw 'sn.exe was not found. Use the Visual Studio Developer Command Prompt with the .NET Framework SDK, then run this script with Windows PowerShell 5.1.'
}

if ($PSCmdlet.ParameterSetName -ne 'Prepare') { $msbuild = Find-VsaeMSBuild }
$projectDir = Join-Path $PSScriptRoot 'Cert_V3'
$projectPath = Join-Path $projectDir 'Cert_V3.mpproj'
[xml]$project = Get-Content -LiteralPath $projectPath -Raw
$mpName = [string]$project.SelectSingleNode("//*[local-name()='ManagementPackName']").InnerText
$version = [version]$project.SelectSingleNode("//*[local-name()='Version']").InnerText

if ($PSCmdlet.ParameterSetName -ne 'Signed') {
    if (-not ($Lab -or $PrepareLabKey)) { throw 'Specify -Lab, -PrepareLabKey, or -KeyFile <authorized signing key>.' }
    $keyDir = Join-Path $PSScriptRoot '_signing'
    $keyPath = Join-Path $keyDir 'PKI.LocalBuild.snk'
    if (-not (Test-Path -LiteralPath $keyPath -PathType Leaf)) {
        $sn = Find-StrongNameTool
        [void][IO.Directory]::CreateDirectory($keyDir)
        $newKey = Join-Path $keyDir (([guid]::NewGuid()).ToString('N') + '.snk')
        try {
            & $sn -q -k 2048 $newKey
            if ($LASTEXITCODE -ne 0) { throw "sn.exe failed with exit code $LASTEXITCODE." }
            # Move on the same volume never overwrites an existing key.
            try { [IO.File]::Move($newKey, $keyPath) }
            catch [IO.IOException] { if (-not [IO.File]::Exists($keyPath)) { throw } }
        } finally {
            if ([IO.File]::Exists($newKey)) { [IO.File]::Delete($newKey) }
        }
    }
} else {
    $keyPath = (Get-Item -LiteralPath $KeyFile).FullName
}
$key = [Reflection.StrongNameKeyPair]::new([IO.File]::ReadAllBytes($keyPath))
$identity = [Reflection.AssemblyName]::new()
$identity.SetPublicKey($key.PublicKey)
$expectedToken = [BitConverter]::ToString($identity.GetPublicKeyToken()).Replace('-', '').ToLowerInvariant()
if (($Lab -or $PrepareLabKey) -and $expectedToken -eq 'e5c80663d573f08c') {
    throw 'The lab key matches the publisher token. Select a dedicated lab key for this isolated test.'
}
if ($PrepareLabKey) {
    [pscustomobject]@{ KeyFile = $keyPath; KeyToken = $expectedToken }
    return
}

# A clean directory makes stale bundles from other runs ineligible for validation.
$runId = [guid]::NewGuid().ToString('N')
$relativeOutput = "bin\CrlCandidate\$runId"
$relativeIntermediate = "obj\CrlCandidate\$runId"
$runDir = Join-Path $projectDir $relativeOutput
[void][IO.Directory]::CreateDirectory($runDir)
$buildLog = Join-Path $runDir 'msbuild.log'
$bundlePath = Join-Path $runDir "$mpName.mpb"
# Pass the authorized key path through the child environment, avoiding Windows
# PowerShell 5.1 native-command quoting of absolute paths, including paths with spaces.
$startInfo = [Diagnostics.ProcessStartInfo]::new()
$startInfo.FileName = $msbuild
$startInfo.WorkingDirectory = $PSScriptRoot
$startInfo.UseShellExecute = $false
$startInfo.EnvironmentVariables['PkiCrlBuildSigningKey'] = $keyPath
$startInfo.Arguments = @('Cert_V3\Cert_V3.mpproj', '/t:Rebuild', '/p:Configuration=Debug', '/p:Platform=x86',
    "/p:OutputPath=$relativeOutput\", "/p:IntermediateOutputPath=$relativeIntermediate\", '/nologo',
    '/fl', "/flp:LogFile=Cert_V3\$relativeOutput\msbuild.log;Verbosity=normal") -join ' '
$process = [Diagnostics.Process]::Start($startInfo)
try {
    $process.WaitForExit()
    if ($process.ExitCode -ne 0) { throw "MSBuild exited $($process.ExitCode). Review $buildLog" }
} finally { $process.Dispose() }
if (-not [IO.File]::Exists($bundlePath) -or (Get-Item -LiteralPath $bundlePath).Length -eq 0) {
    throw "MSBuild exited 0 without the expected bundle $bundlePath. Review $buildLog"
}

# Read the bundle with a local file store. No management group connection or import.
$sdk = $null
if ($SdkDirectory) {
    $sdk = (Get-Item -LiteralPath $SdkDirectory).FullName
} else {
    $folderNames = 'System Center Visual Studio Authoring Extensions', 'System Center Visual Studio 2022 Authoring Extensions'
    foreach ($folderName in $folderNames) {
        $vsaeRoot = Join-Path ${env:ProgramFiles(x86)} $folderName
        if (Test-Path -LiteralPath $vsaeRoot) {
            $core = Get-ChildItem -LiteralPath $vsaeRoot -Filter 'Microsoft.EnterpriseManagement.Core.dll' -File -Recurse |
                Select-Object -First 1
            if ($core) { $sdk = $core.DirectoryName; break }
        }
    }
}
foreach ($assembly in 'Microsoft.EnterpriseManagement.Core', 'Microsoft.EnterpriseManagement.Packaging') {
    if ($sdk -and [IO.File]::Exists((Join-Path $sdk "$assembly.dll"))) {
        [void][Reflection.Assembly]::LoadFrom((Join-Path $sdk "$assembly.dll"))
    } else {
        [void][Reflection.Assembly]::LoadWithPartialName($assembly)
    }
}
if (-not ('Microsoft.EnterpriseManagement.Packaging.ManagementPackBundleFactory' -as [type])) {
    Write-Warning 'The build produced an MPB. The SCOM SDK is unavailable for offline identity validation. Supply -SdkDirectory for a rerun, or check the existing file with Get-SCOMManagementPack -BundleFile in Operations Manager Shell.'
    [pscustomobject]@{
        BundleVerified = $false
        ExpectedName = $mpName
        ExpectedVersion = $version
        ExpectedKeyToken = $expectedToken
        BundlePath = $bundlePath
        BuildLog = $buildLog
        SHA256 = (Get-FileHash -LiteralPath $bundlePath -Algorithm SHA256).Hash
    }
    return
}
$reader = [Microsoft.EnterpriseManagement.Packaging.ManagementPackBundleFactory]::CreateBundleReader()
$store = [Microsoft.EnterpriseManagement.Configuration.IO.ManagementPackFileStore]::new()
$bundle = $reader.Read($bundlePath, $store)
$corePacks = @($bundle.ManagementPacks | Where-Object Name -eq $mpName)
if ($corePacks.Count -ne 1) { throw "Expected one copy of $mpName in $bundlePath." }
$mp = $corePacks[0]
if (-not $mp.Sealed -or [version]$mp.Version -ne $version -or $mp.KeyToken -ne $expectedToken) {
    throw "Unexpected embedded MP identity in $bundlePath. Read $($mp.Name), version $($mp.Version), sealed $($mp.Sealed), token $($mp.KeyToken). Expected $mpName, $version, sealed, $expectedToken."
}
$resources = $bundle.GetStreams($mp)
$resourceCount = $resources.Count
foreach ($stream in $resources.Values) { $stream.Dispose() }
if ($bundle -is [IDisposable]) { $bundle.Dispose() }
if ($reader -is [IDisposable]) { $reader.Dispose() }
if ($resourceCount -lt 1) { throw "The core MP has no bundled resources in $bundlePath." }
[pscustomobject]@{
    BundleVerified = $true
    Name = $mp.Name
    Version = $mp.Version
    KeyToken = $mp.KeyToken
    Sealed = $mp.Sealed
    BundledResources = $resourceCount
    BundlePath = $bundlePath
    BuildLog = $buildLog
    SHA256 = (Get-FileHash -LiteralPath $bundlePath -Algorithm SHA256).Hash
}
