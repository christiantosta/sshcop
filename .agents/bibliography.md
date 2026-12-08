# `.agents/bibliography.md` — Normative Standards & Bibliographic References

This file catalogs the primary standards, security advisories, and software engineering literature that ground the rules in [`AGENTS.md`](../AGENTS.md) and [`.agents/index.md`](index.md).

---

## 1. Software Architecture & Clean Code for AI Agents
- **Martin, Robert C.** *Clean Code: A Handbook of Agile Software Craftsmanship*. Prentice Hall, 2008. ISBN 978-0132350884.
  - *Core reference for SRP, small functions, meaningful naming, low nesting, and clean error handling.*
- **Akita, Fabio.** *"Clean Code para Agentes de IA"* (Clean Code for AI Agents). AkitaOnRails, April 20, 2026. <https://akitaonrails.com>
  - *Adaptation of Clean Code principles for LLM coding agents (Claude Code, Cursor, Codex), focusing on grep-ability, token efficiency, headless tests, and explicit agent instructions.*
- **AGENTS.md Open Specification.** *AGENTS.md — A Simple, Open Format for Guiding Coding Agents*. <https://agents.md>
  - *Standard format for repository-level agent instructions and progressive context disclosure.*

---

## 2. Security, Hardening & Vulnerability Classes
- **MITRE Common Weakness Enumeration (CWE):** <https://mitre.org>
  - **CWE-78:** Improper Neutralization of Special Elements used in an OS Command (OS Command Injection).
  - **CWE-400:** Uncontrolled Resource Consumption (Memory/CPU/Disk exhaustion).
  - **CWE-732:** Incorrect Permission Assignment for Critical Resource.
- **CISA / NSA.** *Software Memory Safety* & *Zero Trust Maturity Model* guidelines. <https://cisa.gov>
- **systemd Project.** *systemd.exec(5) — Execution Environment Configuration (Sandboxing Directives)*. <https://freedesktop.org>

---

## 3. Operating Systems, Filesystem & Packaging Standards
- **IEEE Std 1003.1 (POSIX.1).** *The Open Group Base Specifications (System Interfaces, Shell & Utilities, syslog)*. <https://opengroup.org>
- **Linux Foundation.** *Filesystem Hierarchy Standard (FHS) 3.0*. <https://linuxfoundation.org>
- **XDG Base Directory Specification.** *Freedesktop.org User Directory Standards*. <https://freedesktop.org>
- **Fedora Packaging Guidelines & RPM Reference.** <https://fedoraproject.org>

---

## 4. Licensing, Documentation & Data Privacy
- **Free Software Foundation Europe (FSFE).** *REUSE Specification (Version 3.2+)* & *SPDX License List*. <https://reuse.software> | <https://spdx.org>
- **van Heesch, Dimitri.** *Doxygen Manual: Documenting the Code*. <https://doxygen.nl>
- **IETF RFCs.** Relevant protocol specifications (e.g., RFC 5424 Syslog Protocol, RFC 2119 Requirement Levels). <https://rfc-editor.org>
- **Data Protection Regulations.** Brazilian General Data Protection Law (*Lei Geral de Proteção de Dados* — LGPD, Law No. 13.709/2018) and EU General Data Protection Regulation (GDPR, Regulation (EU) 2016/679) for log redaction and PII minimization.

---

## 5. Language-Specific Style & Reference Guides
- **Python:** PEP 8 (Style Guide), PEP 257 (Docstring Conventions), PEP 484 (Type Hints), PEP 517/518/621 (`pyproject.toml` packaging). <https://python.org>
- **Rust:** *The Rust API Guidelines* (<https://github.io>), *The Rustonomicon* (unsafe/FFI invariants), and standard `clippy` lint categories.
- **C / C++:** ISO/IEC 9899 (C11/C17/C23), ISO/IEC 14882 (C++17/C++20/C++23), and *C++ Core Guidelines* (<https://github.io>).
