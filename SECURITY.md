# Security Policy (`SECURITY.md`)

**Maintainer:** `Christian Tosta` (`GH: @christiantosta` — <https://github.com/christiantosta>)

---

## 1. Supported Versions

Security updates and patches are provided only for the latest release and the active development branch (`devel`). Older versions are not maintained.

| Version / Branch | Supported |
| :--- | :--- |
| Latest Release (`v2.x`) | :white_check_mark: Yes |
| `devel` (pre-release) | :white_check_mark: Yes |
| Older Releases (`v1.x`) | :x: No |

---

## 2. Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

To report a vulnerability privately:
1. Navigate to the **Security** tab of this repository (`https://github.com/christiantosta/sshcop/security`).
2. Click **"Report a vulnerability"** to open a private GitHub Security Advisory.
3. Include the following details to help reproduce and fix the issue quickly:
   - Affected component (`inbound`, `outbound`, `config`, `resolvers`, `cli`) or CLI flag (`-i`, `-o`, `-a`, `-c`, `-d`, `-e`);
   - `sshcop` version/commit hash and target OS/distribution (e.g., Fedora, RHEL 9, Debian);
   - Step-by-step reproduction instructions or proof-of-concept (PoC);
   - Potential security impact (e.g., PAM policy bypass, `ProxyCommand` recursion/injection, privilege escalation, arbitrary file read/write).

> **Fallback Contact:** If GitHub Private Vulnerability Reporting is unavailable, open a minimal public issue asking for a private contact channel **without disclosing any technical details of the flaw**.

---

## 3. Disclosure & Response Timeline
- **Initial Acknowledgment:** Within **5 business days** of receiving the report.
- **Triage & Fix:** Validated vulnerabilities are patched on a private branch, tested against regression suites, and released alongside a coordinated advisory.
- **Coordinated Disclosure:** We follow responsible disclosure practices and ask reporters to allow reasonable time for a patch and downstream distribution updates (e.g., Fedora COPR / RPM, PyPI) before public disclosure.

---

## 4. Security Architecture & Data Protection
- `sshcop` follows a **fail-closed** security posture, strict privilege separation (`UID 0` `/etc/sshcop/` vs. unprivileged `~/.config/sshcop/`), deny-before-allow evaluation, and bounded resource consumption.
- If a security incident or vulnerability involves personal data exposure, handling and notification procedures adhere to applicable data protection laws (including **LGPD** and **GDPR**) and our [`PRIVACY.md`](PRIVACY.md).
