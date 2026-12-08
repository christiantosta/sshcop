# `.agents/project.md` — Project-Specific Governance & Architecture (`sshcop`)

This document defines repository-specific architecture, threat models, path permissions, and verification gates for **`sshcop`**, expanding on [`AGENTS.md`](../AGENTS.md) and [`.agents/index.md`](index.md).

---

## 1. Project Identity
- **Project Name:** `sshcop`
- **Primary Language(s) & Toolchain:** Python 3.9+ (`pyproject.toml`, `setup.py`, `uv.lock`)
- **Copyright Holder:** `2026 Christian Tosta`
- **SPDX License Identifier:** `GPL-3.0-only` (source/scripts/configs) and `CC-BY-4.0` (docs/man/policies)
- **Target Platforms:** Linux (`systemd`, PAM, OpenSSH — Fedora, RHEL 9+, Debian/Ubuntu)

---

## 2. Domain Architecture & Directory Layout
- **Core Purpose:** Fail-closed SSH access control policy engine, PAM inbound gatekeeper (`-i`), and `ProxyCommand` outbound stdio bridge (`-o`) with DNS/GeoIP/RFC-block filtering and host-key pinning.
- **Key Modules (`sshcop/`):**
  - `main.py` & `ui/cli/cli.py` — CLI entry point, argument parsing, and subcommand dispatch
  - `commands/` — Subcommands: `check.py` (config validation), `dump.py` (effective config export), `explain.py` (DNS/interface/prefer diagnostics), `audit.py` (`-a` security/system audit)
  - `config/` — Multi-layer YAML loader (`loader.py`), schema/fail-closed normalizer (`parser.py`), and serializer (`writer.py`)
  - `entities/` — Domain matchers (`base.py`, `endpoint.py`, `geoip.py`, `host.py`, `interface.py`, `network.py`, `range.py`, `user.py`)
  - `builtins/` — Built-in IANA/RFC IP blocks (`blocks.py`) and default interface preference profiles (`prefer/`)
  - `resolvers/` — Native `/proc` interface introspection (`interface.py`), DNS/FCrDNS sorting (`dns.py`), endpoint lookup (`endpoint.py`), GeoIP lookup (`geoip.py`), and profile selection (`prefer.py`)
  - `policies/` — Deny-before-allow `InboundPolicy` (`inbound.py`) and `OutboundProxy` (`outbound.py`)
- **Supporting Directories:**
  - `config/config.yaml` & `schemas/config.schema.json` — Default configuration and JSON Schema v2
  - `integrations/` — Drop-in configs and units for `crowdsec/`, `fail2ban/`, `openssh/`, `pam/`, and `sshguard/`
  - `man/` — Unix manual pages (`sshcop.1`, `sshcop.yaml.5`)
  - `po/` — Localization catalog (`pt_BR.po`, `sshcop.pot`) and extraction script (`update.sh`)
  - `tests/` — Headless `pytest` suite including schema, policy, SBOM, SAST, and SCA checks
- **State & Configuration Paths:**
  - **System-wide (privileged):** `/etc/sshcop/config.yaml` (and `/etc/sshcop/conf.d/*.yaml`)
  - **User-level (unprivileged):** `~/.config/sshcop/config.yaml` (XDG Base Directory)

---

## 3. Threat Model & Directory Permissions
- **Privilege Boundary:**
  - **Inbound (`-i` / PAM):** Runs in privileged authentication context (`UID 0`); evaluates system-wide policies only and logs audit events to `syslog` (`LOG_AUTHPRIV`) in unlocalized English.
  - **Outbound (`-o` / `ProxyCommand`):** Runs as the invoking user; merges system-wide `/etc/sshcop/` with user `~/.config/sshcop/` while preserving system-level `deny` precedence.
- **Critical Security Invariants:**
  - **Fail-Closed Posture:** Reject malformed configs, missing `geoip_db` files, unresolved hosts, or unverified host keys by default.
  - **Anti-Recursion & Option Injection (`ProxyCommand`):** Always pass `-o ProxyCommand=none` and `--` before target/jump hostnames when invoking `ssh`.
  - **Deny-Before-Allow Precedence:** Always evaluate `deny` rules (including `outbound.deny.fingerprints` and negated `!rfc*` tokens) before `allow` rules.
  - **Zero Subprocesses for Kernel State:** Read `/proc/net/*` and `/sys/class/net` directly instead of spawning `ip`, `ps`, or `awk` (CWE-78).
  - **No Telemetry (`PRIVACY.md`):** Zero outbound analytics or crash reporting; redact sensitive data in logs.
- **Path Modification Rules:**
  - **Safe to edit on request:** `sshcop/`, `tests/`, `man/`, `doc/`, `docs/`, `integrations/`, `schemas/`
  - **Restricted (requires explicit maintainer approval):** `.copr/`, `setup.py`, `pyproject.toml`, `REUSE.toml`, `LICENSE`, `PRIVACY.md`, `SECURITY.md`

---

## 4. Active Roadmap & Known Constraints
- **Current Focus:** Stabilizing v2 modular architecture, CLI subcommands (`check`, `dump`, `explain`, `audit`), and RPM/COPR packaging.
- **Architectural Constraints / Non-Goals:**
  - Maintain compatibility with **Python 3.9+** (RHEL 9 / Rocky / AlmaLinux baseline).
  - Never manually edit `po/*.po`, `po/*.pot`, `uv.lock`, or dynamically generated `doc/sast-report.json` and `doc/sca-report.json`.

---

## 5. Project-Specific Verification Commands
Run these commands to validate changes before opening a PR to `devel`:
- **Format Check:** `uv run ruff format --check .`
- **Linter Check:** `uv run ruff check .`
- **Test Suite (including SBOM/SAST/SCA):** `PYTHONDONTWRITEBYTECODE=1 uv run pytest`
- **License Audit:** `uv run reuse lint`
- **Packaging / Build Check:** `uv build`
