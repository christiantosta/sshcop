<!--
SPDX-FileCopyrightText: 2026 Christian Tosta
SPDX-License-Identifier: GPL-3.0-only
-->

# SSHCop — Bidirectional Access Control & Smart Routing for OpenSSH

**sshcop** is a bidirectional Zero-Trust policy engine and intelligent network routing filter for OpenSSH.

It replaces legacy TCP Wrappers (`hosts.allow`/`hosts.deny`), static DNS workarounds, and ad-hoc `Match exec` shell scripts with a unified, YAML-driven policy engine supporting both **inbound** (PAM) and **outbound** (SSH `ProxyCommand`) traffic.

## Key Features

- **Unified Bidirectional Policy Engine (`inbound` & `outbound`)**: Evaluates all rules using a deterministic **deny-before-allow** model across network interfaces, named network groups (`networks`), CIDR ranges, hostnames (standard OpenSSH `*.domain.tld` wildcards, optionally verified via FCrDNS), GeoIP2 country codes, local users/`@groups`, and host key fingerprints.
- **Smart Multi-Homed & VPN Routing (`prefer` & `endpoints`)**: Merges private/VPN endpoint addresses (e.g., WireGuard ULA/RFC1918) with public DNS records, sorts candidates per egress interface (`default` or interface-specific rules, where `!token` excludes matching classes), unconditionally blocks non-routable ranges (`multicast`, `link_local`, `documentation`, `reserved`, `anycast`), supports bastion chaining (`jump_host`), and probes TCP reachability with a 1-second timeout.
- **Strict Outbound Host Key Verification**: Validates remote server key algorithms and SHA256 fingerprints in `<algo>:SHA256:<digest>` format (e.g., `ed25519:SHA256:...`) before bridging the SSH socket.
- **Inbound Zero-Trust & Identity Filtering**: Integrates with PAM (`pam_exec.so`) to validate source interfaces, CIDRs, GeoIP2 country codes, Forward-Confirmed reverse DNS (`FCrDNS`), and allowed/denied users or `@groups` (automatically protecting `wheel`/`adm` administrators and blocking system accounts by default).
- **Modular & Protected Configuration**: Loads system configuration from `/etc/sshcop/config.yaml` (or `SSHCOP_SYSCONFDIR`/`SSHCOP_CONFIG`) and user-level `~/.config/sshcop/config.yaml` (or `$XDG_CONFIG_HOME/sshcop/config.yaml`) overrides without ever allowing system policies to be weakened. Supports explicit config composition (`-c a.yaml -c b.yaml`) and effective configuration inspection (`--dump` / `--audit`).

---

## Installation

### From Source Tarball

1. **Ensure the following dependencies are installed** on your system:

   - Python >= 3.11 (`pip`, `setuptools`, `PyYAML`, `geoip2`, `jsonschema`)
   - OpenSSH client utilities (`ssh-keyscan` and `ssh-keygen`)
   - GNU `gettext` (`msgfmt` binary, required to compile `.mo` translation catalogs)
   - MaxMind `GeoLite2-Country.mmdb` database at `/usr/share/GeoIP/GeoLite2-Country.mmdb` (optional, required only for GeoIP filtering)

2. **Install the Python package and compiled translation catalogs (`.mo`)**:

   ```bash
   export PREFIX=/usr/local # /usr or /opt depending on your distro settings
   sudo pip install --no-build-isolation --no-deps --prefix=${PREFIX} sshcop-*.tar.gz
   ```

3. **Install the default configuration, JSON Schema, integration snippets, and manual pages**:

   ```bash
   export PREFIX=/usr/local # /usr or /opt depending on your distro settings
   
   sudo install -d -m 0755 /etc/sshcop
   sudo install -D -m 0644 config/config.yaml /etc/sshcop/config.yaml
   sudo install -D -m 0644 schemas/config.schema.json ${PREFIX}/share/sshcop/schemas/config.schema.json
   sudo install -D -m 0644 man/sshcop.1 ${PREFIX}/share/man/man1/sshcop.1
   sudo install -D -m 0644 man/sshcop.yaml.5 ${PREFIX}/share/man/man5/sshcop.yaml.5
   sudo install -D -m 0644 integrations/openssh/sshd_use_pam.conf /etc/ssh/sshd_config.d/sshd_use_pam.conf
   sudo mandb -q

   # Optional: install namespace security profile for SSH (Ephemeral/Isolated Session Storage)
   #sudo install -D -m 0644 integrations/pam/namespace.conf /etc/security/namespace.conf
   #sudo install -D -m 0644 integrations/openssh/sshd_match_jail.conf /etc/ssh/sshd_config.d/sshd_match_jail.conf
   ```

---

## System Integration

### 1. Inbound SSH Server (`pam_exec`)

To enforce Zero-Trust filtering on incoming SSH sessions, `sshcop` integrates with PAM via `pam_exec.so`.

#### Step 1: Verify `sshd` PAM support
Ensure `UsePAM` is enabled in `/etc/ssh/sshd_config` (or drop in `/etc/ssh/sshd_config.d/sshd_use_pam.conf`):

```ssh-config
UsePAM yes
```

#### Step 2: Configure `/etc/pam.d/sshd`
Edit `/etc/pam.d/sshd` and add the `pam_exec.so` rule at the **very top** of the `auth` stack (before `substack password-auth` or `include system-auth`):

```text
#%PAM-1.0
# Adjust to your sshcop binary path
auth       requisite    pam_exec.so quiet /usr/local/bin/sshcop -q -i
auth       substack     password-auth
auth       include      postlogin
```

#### How `pam_exec` integration works
- **Client IP & User passing:** During the SSH authentication phase, `pam_exec.so` exports `PAM_RHOST` (client IP) and `PAM_USER` (target account) and executes `sshcop -q -i`.
- **Fail-closed control flag (`requisite`):** If `sshcop` denies the connection (exit status `1`), `requisite` immediately aborts the PAM authentication stack and rejects the session without prompting for passwords or evaluating subsequent modules. If allowed (exit status `0`), authentication proceeds normally.
- **Output suppression (`quiet`):** Prevents `pam_exec.so` from forwarding non-zero exit messages back to the SSH client banner.
- **Policy evaluation semantics:** `inbound.deny` is always evaluated first. In `inbound.allow`, `interfaces` and `geoip` act as mandatory perimeter preconditions (`AND`) that must be paired with at least one matching source selector (`networks`, `ranges`, or `hosts`). After network validation succeeds, members of `wheel` and `adm` are allowed unless explicitly denied; if `inbound.allow.users` is configured, only matching users or `@groups` are permitted; otherwise, system accounts (`UID < 1000` or `nologin` shell) are blocked automatically.
- **Security isolation:** User-level `~/.config/sshcop/config.yaml` files cannot relax system `inbound` or `outbound.deny` rules.
- **Auditing:** Every decision is logged via `syslog` (`LOG_AUTHPRIV`, tag `sshcop`) directly into `systemd-journald` (`journalctl -t sshcop`).

#### Step 3: Validate before disconnecting
Validate your configuration syntax, JSON Schema, and inbound policy manually before closing your active SSH session:

```bash
# Validate YAML syntax, JSON Schema (Draft 2020-12), CIDR blocks, and GeoIP database
sudo sshcop --check

# Inspect the merged effective configuration
sudo sshcop --dump

# Audit configuration files, permissions, policies, and environment
sudo sshcop --audit

# Test a specific client IP and username against system policies
sudo sshcop -i 203.0.113.10 sysadmin
```

> **Warning:** By default, `/etc/sshcop/config.yaml` leaves `inbound.allow` empty (denying all incoming SSH connections unless matched). On remote or cloud servers, add your administrative IP ranges, named `networks`, or GeoIP country codes (paired with `ranges` or `networks`) to `inbound.allow` before adding the PAM rule to prevent lockout.

---

### 2. Outbound SSH Client (`ProxyCommand`)

To route and validate outgoing SSH connections, create or verify `~/.ssh/config.d/sshcop.conf`:

```ssh-config
Host *
    ProxyCommand sshcop -o %h %p
```

---

### 3. Session Isolation & Restricted Shells (Optional)

While `sshcop` enforces network, GeoIP, FCrDNS, and user/group policies during the PAM `auth` phase, filesystem isolation (ephemeral `tmpfs` home directories, `chroot` jails, or restricted shells) should be handled at the PAM `session` or OpenSSH daemon level:

- **Ephemeral / Polyinstantiated Homes (`pam_namespace.so`):** See `integrations/pam/namespace.conf` for mounting volatile `tmpfs` `/tmp` and `/home` instances per session.
- **Chroot Jails & Restricted Shells (`sshd_config`):** See `integrations/openssh/sshd_match_jail.conf` for `Match Group` rules enforcing `ChrootDirectory` or `rbash`.

---

## Configuration & Documentation

System-wide policies are defined in `/etc/sshcop/config.yaml` (and overridden via `~/.config/sshcop/config.yaml`, `SSHCOP_CONFIG`, `SSHCOP_SYSCONFDIR`, or `XDG_CONFIG_HOME`). System `inbound` and `outbound.deny` policies cannot be weakened by user overrides.

For full CLI options, PAM/OpenSSH integration details, and configuration syntax, consult:

- **Default configuration reference:** `/etc/sshcop/config.yaml`
- **JSON Schema (Draft 2020-12):** `${PREFIX}/share/sshcop/schemas/config.schema.json`
- **CLI & `pam_exec` manual:** `man 1 sshcop`
- **Configuration file schema:** `man 5 sshcop.yaml`

### Example Configuration

```yaml
sshd:
  networks:
    corp-lan:
      - 2001:db8:10::/48
      - 198.51.100.0/24
    corp-vpn:
      - 10.10.0.0/23

  endpoints:
    bastion.example.com:
      addresses:
        - 2001:db8:10::1
        - 203.0.113.10
      fingerprints:
        - ed25519:SHA256:abcdef0123456789abcdef0123456789abcdef01234
    app01.example.com:
      addresses:
        - 172.16.1.14
      jump_host: bastion.example.com

  prefer:
    default:
      interfaces:
      - '*'
      rules:
      - rfc4193
      - rfc1918
      - ipv6
      - ipv4
      - '!rfc6598'
    tailscale:
      interfaces:
      - tailscale0
      rules:
      - rfc6598  
      - ipv6
      - ipv4

  inbound:
    deny:
      geoip: [CN, RU]
      users: [root]
    allow:
      geoip: [BR]
      networks: [corp-lan, corp-vpn]
      users: ["@wheel", "@sudo"]

  outbound:
    deny:
      hosts:
        - "*.untrusted.net"
    allow:
      geoip: [BR, US]
      networks:
        - corp-lan
        - corp-vpn
      ranges:
        - 172.16.1.0/24
```

### Diagnostics & Auditing

Use `--explain` (`-e`), `--audit` (`-a`), or `--dump` (`-d`) to inspect resolution, environment/policy checks, and merged YAML configuration:

```bash
sshcop -e example.com
sshcop -a
sshcop -c base.yaml -c override.yaml --dump
```

---

## Development

This project uses `pyproject.toml` (PEP 621) with a `setup.py` hook to compile `gettext` translation catalogs (`.po` -> `.mo`) and is managed with [`uv`](https://astral.sh).

### Prerequisites

- Python >= 3.11 (`PyYAML`, `geoip2`, `jsonschema`)
- OpenSSH client utilities (`ssh-keyscan` and `ssh-keygen` binaries for host key verification)
- GNU `gettext` (`msgfmt` binary)
- MaxMind `GeoLite2-Country.mmdb` database at `/usr/share/GeoIP/GeoLite2-Country.mmdb` (for GeoIP filtering)

### Local Setup & Quality Gates with `uv`

```bash
# Create virtual environment, install dependencies, and compile .mo catalogs
uv sync

# Validate local configuration and schema
uv run sshcop -c config/config.yaml --check

# Dump effective YAML configuration
uv run sshcop -c config/config.yaml --dump

# Audit configuration and environment
uv run sshcop -c config/config.yaml --audit

# Run diagnostics using the local config
uv run sshcop -c config/config.yaml -e example.com

# Run fast offline unit and security tests (SAST + SBOM)
uv run pytest -m offline

# Run full test suite (including online SCA vulnerability audit)
uv run pytest

# Test localized CLI output
LANGUAGE=pt_BR uv run sshcop --help
```

---

## License

`sshcop` is free software licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)**. See [LICENSE.md](LICENSE.md) for details.
