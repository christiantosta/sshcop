# Project Licensing Overview (`LICENSE`)

This repository follows the **REUSE Specification (v3.3)** for machine-readable
copyright and licensing metadata. Full license texts are stored in the
`LICENSES/` directory.

## Applicable Licenses

- **Source Code, Scripts, Build Definitions & Configuration Templates:**
  Licensed under the **GNU General Public License v3.0 only** (`GPL-3.0-only`).
  Full text: `LICENSES/GPL-3.0-only.txt`

- **Documentation, Manual Pages, Privacy & Security Policies, and Agent Guides:**
  Licensed under the **Creative Commons Attribution 4.0 International** (`CC-BY-4.0`).
  Full text: `LICENSES/CC-BY-4.0.txt`

## Verification

Every file in this repository carries explicit `SPDX-FileCopyrightText` and
`SPDX-License-Identifier` tags (either inline or declared in `REUSE.toml`).
Compliance can be verified at any time by running:

    reuse lint
