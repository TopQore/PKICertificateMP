# PKI Certificate Validation for SCOM

This community management pack monitors certificates and certificate revocation lists (CRLs) in Windows certificate stores with Microsoft System Center Operations Manager (SCOM). It discovers local CRLs, distinguishes base and delta lists, and warns when an update is due.

## Install or upgrade

1. Open [Releases](https://github.com/TopQore/PKICertificateMP/releases) and select the desired version. For 1.4.4.0, download **PKICertMP1440.zip**. GitHub’s automatic source archives contain the files for developers.
2. Extract the ZIP and import `SystemCenterCentral.Utilities.Certificates.mpb` with the Operations Manager console. The bundle supplies the reports, scripts and images. Importing a standalone `.mp` omits these resources.
3. For CRL monitoring, enable discovery of the relevant registry-backed certificate store. When that store appears, enable **Discover Certificate Revocation Lists (locally)** on the intended **Certificate Store (Registry)** instances. CRL discovery is disabled by default.
4. Check the **CRL Update** monitor and the **CRLs - Not Updated** view. The default threshold is zero days. An enabled monitor warns at the first evaluation at or after the UTC deadline, or if `NextUpdate` is missing.

The CRL workflow reads local stores. It does not download CRLs or test distribution point availability. Optional QuickStart overrides enable selected certificate stores and leave CA store discovery and CRL discovery unchanged.

[Installation, overrides and troubleshooting](Documentation/Operations.md) · [Version history](CHANGELOG.md) · [Technical changes and SCOM validation](Documentation/Technical-Changes-1.4.4.0.md)

## Build and contribute

The [Visual Studio solution](Source/Cert_V3.sln) contains the core pack, QuickStart Overrides, a discovery example and ReDiscovery Tasks. See [Build instructions](Documentation/Build.md) for VSAE prerequisites, external references and local signing.

Use [Issues](https://github.com/TopQore/PKICertificateMP/issues) for questions, bug reports and feature requests. Include the SCOM and pack versions, the affected store type, relevant overrides and redacted event IDs. Remove private hostnames, certificate details and credentials before posting.

## Project history

Raphael Burri created [PKI Certificate Validation](https://github.com/rafabu/SCOM-PKICertificateMP). Bob Cornelissen and Ali Burak Genç continued its development at TopQore with version 1.4.3.7 in May 2026. Stoyan Chalakov contributed the local CRL discovery and monitoring changes for 1.4.4.0 in December 2026. The [source license text](Source/LICENSE) and original notices accompany the solution.
