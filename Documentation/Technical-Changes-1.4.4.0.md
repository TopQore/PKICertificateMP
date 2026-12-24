# What changed in PKI Certificate Validation 1.4.4.0

**TopQore 1.4.3.7 was the starting point for 1.4.4.0.** Bob Cornelissen and Ali Burak Genç supplied the Visual Studio solution. Stoyan Chalakov used it to restore local CRL discovery and monitoring.

The [file-by-file comparison and complete listings (Word)](PKI_Certificate_Validation_1.4.4.0_Technical_Changes.docx) use Raphael Burri’s [public 1.4.3.0 source](https://github.com/rafabu/SCOM-PKICertificateMP/tree/85615352867c3a9722de03ae9cffc9b0a7dd75e9) as a reproducible reference. The count of 20 modified files and four additions includes TopQore’s earlier changes. It describes the 1.4.4.0 solution before the repository layout, build settings and documentation were prepared.

## What was already in 1.4.3.7

The [TopQore release](https://github.com/TopQore/PKICertificateMP/releases/tag/Release1.4.3.7) supplied the enhanced key usage include parameter in the legacy CRL workflow. The previously observed HealthService event 4509 stopped appearing in the reported tests, yet the stores still yielded no CRL objects. Those observations distinguish the configuration issue from the discovery issue. They do not prove a single root cause for every 4509 event.

The 600-second timeouts, template fallback and certificate event source alignment also predate 1.4.4.0. The [change history](../CHANGELOG.md) lists these fixes separately.

## What 1.4.4.0 adds

| Stage | Behaviour | Source |
| --- | --- | --- |
| Find the store | A registry store with either a `Certificates` or `CRLs` subkey can host monitored objects. | [Registry discovery](../Source/Cert_V3/ModuleTypes/DS_Store_Registry_Discovery.mpx) |
| Schedule work | A discovery scheduler creates snapshots. A uniqueness scheduler uses store type, provider and ID for monitor scans. | [V2 data sources](../Source/Cert_V3/ModuleTypes/DS_CRL_V2.mpx) |
| Read local lists | Two probes embed a single PowerShell script. The script uses Crypt32 read-only and filters by issuer. | [V2 probes](../Source/Cert_V3/ModuleTypes/PA_CRL_V2.mpx) and [CRL script](../Source/Cert_V3/Scripts/CRL_Verify_Script_V2.ps1) |
| Report inventory | Successful discovery returns a hosted snapshot, including an empty snapshot for zero matches. A read or parsing failure suppresses the snapshot. | [Local CRL discovery](../Source/Cert_V3/Discoveries/Local_CRL_Discovery.mpx) |
| Evaluate health | The monitor matches the CRL type and series key, then compares fractional UTC days left with the configured threshold. | [Monitor type](../Source/Cert_V3/MonitorTypes/CRLUpdate_MT.mpx) and [monitor](../Source/Cert_V3/Monitors/CRLUpdate_Monitor.mpx) |

The fourth added file, [Build-CrlCandidate.ps1](../Source/Build-CrlCandidate.ps1), runs on a build host. The three runtime additions are the data sources, probes and CRL script linked above.

### How the workflow chooses a CRL

A series key combines the DER-encoded issuer, authority identity, base or delta type, and issuing distribution point. For an incomplete authority key identifier, the script falls back to the encoded identifier, the CA key index or an unknown index. The script records fallback use in event 133.

Within a series the latest `ThisUpdate` wins. Equal dates are resolved by the higher numeric CRL number and then by content hash. A replacement with unchanged identity components can retain its series key. Changing the authority key or issuing distribution point can create a different series.

### When a warning appears

At the default zero-day threshold the monitor reports Healthy while `NextUpdate` is in the future. At the first evaluation at or after that deadline it reports Warning. A missing date also produces Warning. See [Operations](Operations.md) for overrides, schedules and diagnostic events 130–134.

## SCOM 2022 validation

| Scenario | Recorded outcome |
| --- | --- |
| Upgrade from public 1.4.3.0 | In-place bundle import succeeded. |
| Local Intermediate Certification Authorities store | Three CRLs appeared, including distinct base and delta lists from the same internal CA. |
| Overdue VeriSign base CRL | The monitor entered Warning and the object appeared in **CRLs - Not Updated**. |
| Existing dashboard | **Certificate and CRL Issues** populated. The dashboard fragment is unchanged from 1.4.3.0. |
| Direct upgrade from TopQore 1.4.3.7 | No separate test was recorded. |
| Live renewal and object continuity | A real CA renewal preserving the SCOM object ID remains unverified. |

An on-demand scan returned the three CRLs following an initial delay. Its cause was never established. The lab record does not include a hash of the imported binary.

## Build and distribution

All four projects declare 1.4.4.0. The companion packs reference core version 1.4.4.0 and publisher token `e5c80663d573f08c`. The release ZIP contains the signed core bundle only.

The source copy removes fixed workstation signing paths from two projects, makes three reference paths configurable and extends the ignore rules. All runtime fragments, scripts and project resources retain their supplied bytes. These build edits did not change the packaged MPB. See [Build instructions](Build.md).
