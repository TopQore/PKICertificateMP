# Install and operate version 1.4.4.0

## Select the bundle

In [Releases](https://github.com/TopQore/PKICertificateMP/releases), select **PKICertMP1440.zip** for this version. It contains one file, `SystemCenterCentral.Utilities.Certificates.mpb`. GitHub’s generated source downloads serve a different purpose. The core bundle includes its own resources.

| Item | Expected value |
| --- | --- |
| Core identifier | `SystemCenterCentral.Utilities.Certificates` |
| Version | `1.4.4.0` |
| Publisher token | `e5c80663d573f08c` |
| Extracted MPB size | 241,664 bytes |
| SHA-256 of the extracted MPB | `6f6d1cbdc59cbf36cfbeefae9093c8669760f87739fa4013181a2cec1e23f73c` |

In PowerShell, run this from the folder containing the extracted MPB. Compare the result with the **MPB** digest above. The ZIP has its own digest.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\SystemCenterCentral.Utilities.Certificates.mpb'
```

## Import the pack

1. On an upgrade, record the current core version, publisher token, dependent packs and effective overrides. Export the relevant unsealed overrides and record the existing inventory and health states. Trial the change in a representative management group.
2. In the Operations Manager console, go to **Administration → Management Packs → Import Management Packs**. Select the extracted `.mpb` from disk. Check the identity, required references and import summary before completing the import.
3. Confirm the installed core version is 1.4.4.0. Check the existing override targets, especially any scoped to individual CRL objects. The new series key differs from the legacy thumbprint.
4. If SCOM reports a different publisher or missing references, stop and investigate the dependency or identity mismatch. Removing the installed pack can affect dependent overrides.

The [SCOM 2022 lab record](Technical-Changes-1.4.4.0.md#scom-2022-validation) covers an in-place upgrade from 1.4.3.0. A direct 1.4.3.7 upgrade remains a separate test.

## Enable CRL discovery

The following example targets the Intermediate Certification Authorities store on selected computers. Keep overrides in a dedicated unsealed management pack.

1. Under **Authoring → Management Pack Objects → Object Discoveries**, locate **Discovery of local computer's Intermediate CA certificate store (registry)**. Enable it for the intended Health Service instances or a suitable group. If the required stores already appear, use those instances.
2. Wait for **Intermediate Certification Authorities Computer Certificate Store** to appear. Its store ID is `CA`, its provider is `SystemRegistry`, and its location is `LocalMachine`.
3. Locate **Discover Certificate Revocation Lists (locally)**, targeted at **Certificate Store (Registry)**. Override **Enabled** to **True** for the intended store instances. The discovery is disabled by default.
4. Keep the store provider and issuer include/exclude filters consistent between discovery and the **CRL Update** monitor. The V2 probe selects CRLs by issuer.
5. Review the discovered objects. If the store contains both a base and a delta CRL from the same authority, expect separate objects. Multiple publications of the same series yield one object.

### QuickStart scope

The optional `SystemCenterCentral.Utilities.Certificates.QuickStartOverrides.xml` references the 1.4.4.0 core and `Microsoft.Windows.Server.Library`. Import it only if those overrides suit your environment. It enables Personal (`My`) store discovery for Windows Server computers and Web Hosting store discovery for the Windows Server 6.2 target. **It does not enable CA store discovery or local CRL discovery.**

## Understand timing and health

For the CA and Personal stores, the supplied child discovery interval is **42,330 seconds** (11 h 45 min 30 s) and the child monitor interval is **14,110 seconds** (3 h 55 min 10 s). Effective overrides can change these schedules. The CRL workflows also specify a 900-second initialization spread.

The enabled **CRL Update** monitor compares the remaining fractional UTC days with **Next Update Threshold (days)**. At the default of zero, future dates are Healthy. Due, overdue and missing dates produce Warning at the first applicable evaluation. A positive override moves the warning earlier. Existing overrides disable this monitor for members of the required Windows certificates group and the monitoring disabled group.

Use **CRLs - Not Updated** to inspect unhealthy objects outside maintenance mode. Check the **Certificate and CRL Issues** dashboard after the next discovery and group refresh. The group for CRLs requiring an update uses the discovery property `CRLNeedsUpdate`, which follows the zero-day deadline. Group membership may lag a health transition or differ from an early warning configured on the monitor.

## Troubleshoot an empty view

Start with the target store and effective overrides, then check the **Operations Manager** event log on the agent for `CRL_Verify_Script_V2.ps1`.

| Event | What to check |
| --- | --- |
| 130 | Mode, account, store location, provider and ID at scan start |
| 131 | Enumerated and selected counts, then the issuer filters |
| 132 | Read or processing failure. The workflow withholds the discovery snapshot. |
| 133 | One or more selected lists lack an authority key identifier. A fallback identity is in use. |
| 134 | With debug enabled, the selected issuer, series key and CRL type |

A successful scan with no matches can return an empty snapshot. A failed scan preserves the previous inventory. The workflow reads existing local stores and relies on other mechanisms to retrieve new CRLs. Cache clearing, service restarts and on-demand scans are unnecessary for a normal installation.

[Back to the project](../README.md)
