# Build PKI Certificate Validation

The [solution](../Source/Cert_V3.sln) uses Visual Studio Authoring Extensions (VSAE) for Operations Manager. Use **Debug | x86** to reproduce the project configuration of the 1.4.4.0 candidate. The Visual Studio **Release** configuration has different signing settings.

| Project under Source | Purpose | Debug output |
| --- | --- | --- |
| `Cert_V3` | Core management pack with resources | Sealed |
| `Cert_V3_QuickStart_OR` | Optional store discovery overrides | Unsealed |
| `Cert_V3_DiscoveryExample` | Additional certificate store discovery example | Unsealed |
| `Cert_V3_Tasks` | ReDiscovery Tasks | Sealed |

## Prerequisites

- Windows, Visual Studio with VSAE and MSBuild, and Windows PowerShell 5.1. Use a Developer Command Prompt or a PowerShell session with the Visual Studio build tools on the path.
- The VSAE Operations Manager references. The three explicit core reference paths default to the VSAE `References\OM2012` folder under 32-bit Program Files. For a different install location, set `PkiVsaeReferencePath` to the directory containing `Microsoft.SystemCenter.DataWarehouse.Report.Library.mp`, `Microsoft.SystemCenter.InstanceGroup.Library.mp` and `Microsoft.Windows.Cluster.Library.mp` before starting the build.
- For **QuickStart** only, supply `Microsoft.Windows.Server.Library.mp` (reference minimum 6.0.6989.0) in `Source\_includes\` from your own reference collection. This external file is excluded from version control. You can build the core independently.
- For local lab key generation, the .NET Framework SDK supplies `sn.exe`. The optional SCOM SDK enables offline bundle inspection. No running SCOM management group is needed for an offline build.

## Build the core for an isolated lab

From the repository root in Windows PowerShell 5.1, run the helper.

```powershell
Set-Location -LiteralPath '.\Source'
.\Build-CrlCandidate.ps1 -Lab
```

The helper creates or reuses a local development key in the ignored `_signing` directory. It rebuilds **only Cert_V3** into a unique `bin\CrlCandidate` subdirectory and reports the bundle path and SHA-256 digest. A lab build uses its own publisher identity and cannot serve as an in-place upgrade of the published pack. Keep it in an isolated lab.

With the SCOM SDK available, the helper checks the sealed core name, version, expected key token and presence of resources. If automatic SDK discovery fails, supply `-SdkDirectory` with the local SDK assemblies. A result with `BundleVerified = False` leaves those checks outstanding.

## Build all four projects

1. From `Source`, use `.\Build-CrlCandidate.ps1 -PrepareLabKey` to prepare a local lab key for the IDE. Both sealed projects use that key by default when `PkiCrlBuildSigningKey` is unset.
2. Supply the QuickStart reference described above. Open `Cert_V3.sln`, select **Debug | x86** and rebuild the solution. Inspect each project’s `bin\Debug` folder. Verify the companion references against the core built in the same run.
3. For an authorised signed build, a maintainer can instead supply an external absolute key path through `PkiCrlBuildSigningKey` before launching Visual Studio or MSBuild. The core helper accepts `-KeyFile` for the same purpose. Keep production signing material outside the repository and out of build logs shared for review.

## Check the result

Check the manifest, version and public key token, and verify that the bundle includes its resources. The signed 1.4.4.0 bundle uses the core ID `SystemCenterCentral.Utilities.Certificates` and token `e5c80663d573f08c`. Compare a distributed bundle with its published hash. Independent lab builds will differ.

The [operations guide](Operations.md) covers importing the signed MPB. Retain the [original license and notices](../Source/LICENSE) with the source.
