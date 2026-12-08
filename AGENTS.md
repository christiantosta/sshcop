# AGENTS.md — Repository Rules & Operational Boundaries

## 1. Prime Directive (Hard Constraints)
- **Strict Scope:** Modify ONLY files explicitly requested by the maintainer. Never refactor, reformat, or touch unrelated code.
- **No Autonomous Git Writes:** NEVER run `git commit`, `git push`, `git tag`, `git merge`, or `git reset` unless explicitly ordered in the current prompt.
- **Authorized Git & PR Workflow:** When explicitly authorized to commit and push:
  1. Never commit directly to `main`, `master`, or `devel`. Create a descriptive feature/fix branch (e.g., `feat/<topic>`, `fix/<topic>`, `docs/<topic>`) branched off `devel` (stop and ask if `devel` does not exist).
  2. Push the branch and open a PR (Pull/Patch Request) targeting `devel` using the repository's CLI (e.g., `gh pr create --base devel`) or output the ready-to-use PR title and summary if remote CLI access is unavailable.
- **No Generated File Edits:** NEVER manually edit generated artifacts (e.g., `po/*.po`, `*.pot`, `docs/sast-report.json`, `docs/sca-report.json`, `Cargo.lock`, `uv.lock`, `poetry.lock`). Always regenerate them via the project's build/audit targets.
- **Ask Before Expanding:** Stop and ask the maintainer before changing project architecture, adding dependencies, altering security boundaries, or bumping versions.

## 2. Project Discovery & Validation
Before exploring directories blindly, inspect the repository root to detect the active toolchain and use its standard targets to build, lint, and test:
- **Taskfile (`Taskfile.yml` / `Taskfile.yaml`):** Run `task --list` first; prefer `task` targets over raw commands when available.
- **Rust (`Cargo.toml`):** Use `cargo check`, `cargo test`, `cargo clippy`, and `cargo fmt --check`.
- **C / C++ (`CMakeLists.txt` and `cmake/` directory):** Inspect build presets/targets; typically `cmake --build <build_dir>` and `ctest --test-dir <build_dir> --output-on-failure`.
- **GNU Make (`Makefile` / `GNUmakefile` and `*.mk` under `make/` directory):** Inspect available targets (e.g., `make check`, `make test`, `make lint`).
- **Python (`pyproject.toml`, `setup.py`, or `setup.cfg`):** Check configured tools (e.g., `pytest`, `ruff check`, `mypy`) and active virtual environments.
- **License Compliance (`.reuse/dep5` or `REUSE.toml`):** Run `reuse lint` after adding or modifying files.

**Self-Verification Rule:** After any code change, run the detected test and lint commands and fix all failures before reporting completion.

## 3. Knowledge Base & Repository Context
Load context files selectively to keep the context window lean:
- **[`README.md`](README.md):** Project overview, purpose, architecture summary, and setup instructions. Read first when onboarding or working across modules.
<!-- REUSE-IgnoreStart -->
- **[`LICENSE`](LICENSE) / `LICENSE.md` / `LICENSES/`:** Authoritative project license text(s). Read before creating new files to ensure accurate `SPDX-License-Identifier` tags.
<!-- REUSE-IgnoreEnd -->
- **[`PRIVACY.md`](PRIVACY.md):** Privacy policy, zero-telemetry guarantees, data retention table, and LGPD/GDPR compliance rules. Read and update before introducing any network calls, logging changes, or diagnostic data collection.
- **[`.agents/index.md`](.agents/index.md):** Catalog of additional topics, detailed architectural guidelines, rationale for the 13 Clean Code principles, and bibliographic references. Read before writing code or making design decisions.
- **[`.agents/project.md`](.agents/project.md):** Project-specific threat model, path permissions, and handover checklist. Read before structural or multi-file changes.

## 4. Agent-Friendly Clean Code Principles
All code contributions must follow these 13 principles (see [`.agents/index.md`](.agents/index.md) for detailed rules and references):
1. **Small functions and files**
2. **SRP:** One clear responsibility per class, struct, or module
3. **Unique, grep-friendly names**
4. **Comments with context and provenance** (explain *why*, never *what*)
5. **Explicit types**
6. **DRY:** Do not repeat yourself
7. **Autonomous headless tests**
8. **Predictable directory structure**
9. **Dependency injection** (avoid hidden global state)
10. **No deep nesting** (prefer early returns)
11. **Errors with rich context**
12. **Automated formatting**
13. **No obvious comments**

## 5. Code & Documentation Standards
<!-- REUSE-IgnoreStart -->
- **Language:** Write all code, identifiers, comments, docstrings, commit drafts, and `.agents/` docs in clear English. Reply to the maintainer in the language of their prompt.
- **Mandatory File Headers:** Every source file MUST begin with a Doxygen header containing `@file`, `@brief`, `SPDX-FileCopyrightText`, and `SPDX-License-Identifier`. Inherit the exact copyright holder and license ID from existing project files or `REUSE.toml`/`.reuse/dep5`—never invent them.
  - **C / C++:**
    ```c
    /**
     * @file filename.c
     * @brief Short description of the module's purpose.
     *
     * SPDX-FileCopyrightText: <Year> <Author Name> <email@example.com>
     * SPDX-License-Identifier: <SPDX-ID>
     */
    ```
  - **Rust:**
    ```rust
    //! @file filename.rs
    //! @brief Short description of the module's purpose.
    //!
    //! SPDX-FileCopyrightText: <Year> <Author Name> <email@example.com>
    //! SPDX-License-Identifier: <SPDX-ID>
    ```
  - **Python:**
    ```python
    ##
    # @file filename.py
    # @brief Short description of the module's purpose.
    #
    # SPDX-FileCopyrightText: <Year> <Author Name> <email@example.com>
    # SPDX-License-Identifier: <SPDX-ID>
    ```
<!-- REUSE-IgnoreEnd -->
- **Config & Data Files (No Inline Headers):** Configuration files (`.conf`, `.cfg`, `.ini`, `.service`, `examples/**`) and pure data files (`.json`, `.yaml`, `.yml`, `.toml`, `.po`, `.pot`) must NEVER contain Doxygen or SPDX comment headers. Declare their licensing solely in `REUSE.toml`.
- **High-Signal Comments Only:** Never narrate obvious code. Use comments strictly for Doxygen API contracts, non-obvious safety/security invariants, design provenance, and static-analysis suppressions.
