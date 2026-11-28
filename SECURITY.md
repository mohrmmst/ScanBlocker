# Security Policy

## Supported Versions

Security fixes are provided for the latest released version on the default branch.

| Version | Supported |
|---|---|
| Latest release | Yes |
| Older releases | Best effort only |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, use GitHub's private vulnerability reporting for this repository (Security tab → "Report a vulnerability"). If private reporting is unavailable, open a minimal issue asking for a private contact channel without disclosing exploit details.

Include when possible:

- Affected version/commit
- Windows version and environment details
- Reproduction steps or proof of concept
- Impact assessment (firewall bypass, privilege escalation, denial of service, data exposure, etc.)
- Any suggested mitigation

## Response Expectations

- Initial acknowledgement target: within 7 days
- Triage and severity assessment: as soon as reproducible
- Fix and release timing: depends on severity and complexity

## Scope Notes

ScanBlocker interacts with Windows Firewall, Security Event Log, and a LocalSystem service. Reports involving privilege escalation, unsafe firewall rule cleanup, named-pipe access control, installer/service persistence, or bypass of scan detection are especially relevant.
