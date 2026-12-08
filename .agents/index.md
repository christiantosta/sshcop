# `.agents/index.md` — Engineering Standards, Architecture & Quality Gates

This knowledge base consolidates the repository's reusable architectural patterns, security invariants, efficiency rules, and quality gates. It expands on [`AGENTS.md`](../AGENTS.md) and applies across Python, Rust, and C/C++ projects.

---

## 1. Knowledge Base & Repository Catalog
- **[`AGENTS.md`](../AGENTS.md):** Root operational boundaries, toolchain discovery, Git/PR workflow, the 13 Clean Code principles, and Doxygen/SPDX header mandates.
- **[`README.md`](../README.md):** Project overview, purpose, high-level architecture summary, and setup instructions.
- **[`LICENSE`](../LICENSE) / `LICENSE.md` / `LICENSES/`:** Authoritative project license text(s) governing `SPDX-License-Identifier` headers.
- **[`project.md`](project.md):** Repository-specific architecture, threat model, directory permissions, roadmap, and verification commands.
- **[`bibliography.md`](bibliography.md):** Normative standards (IETF, MITRE CWE, CISA, POSIX, IEEE, LGPD/GDPR) and technical literature.

---

## 2. Detailed Rationale: The 13 Agent-Friendly Clean Code Principles

Modern coding agents navigate repositories via text search (`grep`), AST/LSP symbols, and bounded context windows. Following these principles reduces token overhead, prevents context pollution, and enables reliable autonomous verification:

1. **Small Functions and Files:** Keep functions focused on a single transformation (ideally under 40–50 lines) and split large files by domain responsibility so agents can read entire modules without truncating context.
2. **Single Responsibility Principle (SRP):** Each Python module/class, Rust `struct`/`mod`, or C/C++ translation unit (`.c`/`.h`) must own one cohesive concern. Separate I/O, parsing, and core domain logic.
3. **Unique, Grep-Friendly Names:** Use unambiguous, domain-specific identifiers for functions, types, and error variants. Avoid generic names like `process()`, `data`, or `handle()` that produce noisy `grep` matches.
4. **Comments with Context and Provenance:** Reserve inline comments for *why* a non-obvious decision exists—such as hardware quirks, RFC constraints, upstream bug workarounds (with issue URLs), or safety/concurrency invariants.
5. **Explicit Types:**
   - **Python:** Annotate all function signatures, class attributes, and complex variables with standard type hints (`typing` / PEP 484+).
   - **Rust:** Prefer strong domain newtypes over primitive obsession.
   - **C / C++:** Use fixed-width integer types (`<stdint.h>` / `<cstdint>`), `const` correctness, and explicit `enum class` / typed structs.
6. **DRY (Don't Repeat Yourself):** Consolidate shared logic into well-tested internal utilities, while preferring minor duplication over premature, tightly coupled abstractions.
7. **Autonomous Headless Tests:** Every feature or bug fix must include deterministic, non-interactive tests runnable via CLI (`pytest`, `cargo test`, `ctest`, or `make check`) without GUI or manual prompts.
8. **Predictable Directory Structure:** Follow standard ecosystem conventions (`src/` + `tests/` for Rust/Python; `include/`, `src/`, `cmake/`, `tests/` for C/C++). Never hide source files in unexpected directories.
9. **Dependency Injection:** Pass external resources (file handles, network clients, clocks, configuration, allocators) explicitly as parameters or trait/interface bounds rather than relying on mutable global singletons.
10. **No Deep Nesting:** Avoid nesting loops and conditionals more than 2–3 levels deep. Use guard clauses, early returns, and idiomatic combinators (`Option`/`Result` in Rust, comprehensions/helpers in Python).
11. **Errors with Rich Context:**
    - **Python:** Raise specific exceptions chained with `raise CustomError("...") from err`.
    - **Rust:** Use structured error enums (`thiserror`) in libraries and attach context (`.context(...)` via `anyhow` or custom wrappers) in binaries.
    - **C / C++:** Return explicit status codes/error enums or `std::expected`, logging failing paths/values at the boundary without leaking sensitive data.
12. **Automated Formatting:** Rely strictly on repository-configured formatters (`ruff format`, `cargo fmt`, `clang-format`).
13. **No Obvious Comments:** Never write comments that restate what the syntax already says (e.g., `# increment counter`).

---

## 3. Architecture & Runtime Efficiency
- **Modular Boundaries:** Decouple CLI/API argument parsing from core business logic, OS/system introspection, and persistence layers.
- **No Unnecessary Subprocesses (CWE-78):** Never spawn external binaries (`ps`, `awk`, `grep`, `systemctl`, `sh -c`) when native libraries, standard library APIs, or direct kernel interfaces (`/proc` on Linux) provide the data.
- **Bounded Resources & Complexity (CWE-400):** Enforce strict upper bounds on input sizes, line lengths, recursion depth, and memory/disk allocations. Use streaming or `O(1)` lookup sets (`set`, `HashSet`) instead of repeated `O(N)` scans on hot paths.
- **Dynamic FHS Path Resolution:** Never hardcode `/usr` or `/usr/local` in source code. Resolve installation prefixes dynamically at runtime (e.g., via `sysconfig` in Python, `env!`/`option_env!` or runtime prefix detection in Rust, or CMake-configured paths in C/C++) to support `/usr`, `/usr/local`, and virtual environments seamlessly.

---

## 4. Security & System Hardening
- **Fail-Closed Posture:** Deny access, abort operations, or reject malformed input by default whenever an ambiguity, parse error, or permission anomaly occurs.
- **Privilege & Configuration Isolation (CWE-732):** Strictly separate privileged (`UID 0`) system paths (`/etc/<project>/`, `/var/lib/<project>/`) from unprivileged user configuration (`~/.config/<project>/`, XDG Base Directories). Never trust unprivileged inputs in privileged execution paths.
- **Filesystem & Permissions Hygiene:** Create sensitive directories with `0700` (or `0750` for system daemons) and sensitive files with `0600` (or `0640`). Validate ownership and permissions before reading security-critical configs, and perform atomic writes (`write temp -> fsync -> rename`).
- **Systemd Service Sandboxing:** When shipping `systemd` unit files for daemons or background workers, apply defense-in-depth directives (`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=`, `SystemCallFilter=`).
- **Privacy by Default & Redaction ([`PRIVACY.md`](../PRIVACY.md)):** Maintain zero-telemetry local execution. Never add outbound telemetry, analytics, or unredacted PII/credentials (session tokens, private keys) in logs without explicit maintainer approval and a corresponding update to `PRIVACY.md` (purposes, legal basis, and retention schedule under LGPD/GDPR).

---

## 5. Localization (i18n) & Documentation
- **User-Facing Strings vs. System Logs:** Wrap interactive CLI output and user-facing messages in `gettext` (`_("...")`) when i18n is enabled, while keeping privileged system/audit logs (`syslog`, `LOG_AUTHPRIV`, `journald`) in plain, unlocalized English for reliable SIEM/log parsing.
- **Code Style & Docstrings:**
  - **Python:** Follow PEP 8, PEP 257, and PEP 484 type hints.
  - **Rust:** Follow standard `rustfmt` conventions and `clippy` lints; document public items with `///` and modules with `//!`.
  - **C / C++:** Follow repository `.clang-format` rules; document headers and public APIs with Doxygen (`/** ... */`).
- **Man Pages & Packaging:** Keep manual pages (`man/*.1`, `man/*.5`, `man/*.8`), RPM `.spec` files, and `.copr/Makefile` scripts synchronized with CLI flags and build options. Ensure COPR build hooks support standard Git clones as well as SHA-256 Git repositories.

---

## 6. Release & Quality Gates
Before considering any non-trivial change ready for a Pull Request:
1. **Static Analysis & Linting:** Zero errors or unapproved warnings from language linters (`ruff`, `mypy`, `cargo clippy`, `clang-tidy`, `shellcheck`).
2. **Test Suite:** All unit and integration tests pass headlessly with coverage on new edge cases and failure modes.
3. **REUSE & SPDX Compliance:** `reuse lint` passes with zero missing copyright or license annotations.
4. **Build & Packaging Integrity:** Clean build succeeds (`cargo build`, `cmake --build`, `make`, or Python wheel/sdist build), and RPM/COPR or container manifests remain valid if touched.
