# PKI Certificate Validation change history

## 1.4.4.0 — CRL discovery and monitoring

Stoyan Chalakov developed these changes from TopQore’s 1.4.3.7 solution. The dates in this record describe the development history. [Releases](https://github.com/TopQore/PKICertificateMP/releases) lists published downloads.

- **Store discovery** now recognises a registry-backed store containing a `CRLs` subkey even if the `Certificates` subkey is absent.
- **Local CRL discovery** uses its own read-only Crypt32 probe. A successful empty scan can clear stale inventory. A failed scan withholds the discovery snapshot.
- **Series selection** separates base and delta lists and chooses the newest publication within each series. The series key includes the encoded issuer, authority identity, list type and issuing distribution point.
- **CRL Update** evaluates fractional days until `NextUpdate` in UTC. At the default threshold, a due, overdue or undated list produces Warning at the next evaluation.
- **Diagnostics** use event IDs 130–134 for scan start, scan results, failures, identity fallback and debug detail.
- **Projects** use version 1.4.4.0 across the core and three companion packs. The repository build configuration permits external signing and reference paths. The core runtime and dashboard are unchanged by this configuration cleanup.

CRL discovery is opt-in. The existing **Certificate and CRL Issues** dashboard displays affected lists. See the [configuration guide](Documentation/Operations.md) and [technical record](Documentation/Technical-Changes-1.4.4.0.md).

## [1.4.3.7](https://github.com/TopQore/PKICertificateMP/releases/tag/Release1.4.3.7) — May 2026

Bob Cornelissen and Ali Burak Genç continued maintenance at TopQore. Their supplied solution already included the following differences from 1.4.3.0.

- The five registry store discoveries used a 600-second child script timeout. The PowerShell prerequisite monitor also used 600 seconds.
- CA and self-signed certificate discovery supplied `n/a` when the template name was missing.
- The certificate script event source and store override monitor filter matched.
- The legacy CRL interface passed through the enhanced key usage include expression.

## [1.4.3.0](https://github.com/rafabu/SCOM-PKICertificateMP/releases/tag/v1.4.3.0) — Public comparison baseline

The [original source at 8561535](https://github.com/rafabu/SCOM-PKICertificateMP/tree/85615352867c3a9722de03ae9cffc9b0a7dd75e9) is the reference for the cumulative [file comparison](Documentation/PKI_Certificate_Validation_1.4.4.0_Technical_Changes.docx). Its totals include changes inherited from 1.4.3.7.
