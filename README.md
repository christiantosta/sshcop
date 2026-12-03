# SSHCop — Bidirectional Access Control & Smart Routing for OpenSSH

**sshcop** is a bidirectional Zero-Trust policy engine and intelligent network routing filter for OpenSSH, built for the Ekaaty Linux distribution (Fedora base).

It replaces legacy TCP Wrappers (`hosts.allow`/`hosts.deny`), static DNS workarounds, and ad-hoc `Match exec` shell scripts with a unified, YAML-driven policy engine supporting both **inbound** (PAM) and **outbound** (SSH `ProxyCommand`) traffic.

## Key Features

- **Smart Multi-Homed & VPN Routing (`prefer` & `endpoints`)**: Merges private/VPN endpoint addresses (e.g., WireGuard ULA/RFC1918) with public DNS records, sorts candidates by RFC priority, unconditionally blocks non-routable ranges (`multicast`, `link_local`, `documentation`, `reserved`, `anycast`), supports jump bastion chaining (`jump:`), and probes TCP reachability with a 1-second timeout.
- **Strict Outbound Host Key Verification**: Validates remote server key algorithms (`ed25519`, etc.) and SHA256 fingerprints before bridging the SSH socket.
- **Inbound Zero-Trust & Identity Filtering**: Integrates with PAM (`pam_exec.so`) to validate source CIDRs, GeoIP2 country codes, Forward-Confirmed reverse DNS (`FCrDNS`), and allowed/denied users or `@groups` (automatically protecting `wheel`/`adm` administrators and blocking system accounts by default).
- **Modular & Protected Configuration**: Loads `/etc/sshcop/config.yaml` and `/etc/sshcop/conf.d/*.yaml`, merging user-level `~/.config/sshcop/config.yaml` overrides without ever allowing system policies to be weakened.
- **IPS / Firewall Remediation Connectors**: Ships optional subpackages for **Fail2Ban**, **CrowdSec**, and **SSHGuard** to automatically ban repeat inbound offenders at the firewall level.

---

## Installation

### From RPM Repositories (Fedora / Ekaaty)

Install the core package:

```bash
sudo dnf install sshcop
```

Optionally install one of the intrusion prevention connectors:

```bash
sudo dnf install sshcop-fail2ban   # Fail2Ban filter & jail
sudo dnf install sshcop-crowdsec   # CrowdSec acquis, parser & scenario
sudo dnf install sshcop-sshguard   # Systemd journald bridge for sshguard
```

### From Source Tarball

1. **Ensure the following dependencies are installed** on your system:

   - Python >= 3.9 (`pip`, `setuptools`, `PyYAML`, `geoip2`)
   - OpenSSH client utilities (`ssh-keyscan` and `ssh-keygen`)
   - GNU `gettext` (`msgfmt` binary, required to compile `.mo` translation catalogs)
   - MaxMind `GeoLite2-Country.mmdb` database at `/usr/share/GeoIP/GeoLite2-Country.mmdb` (optional, required only for GeoIP filtering)

2. **Extract the release tarball**:

   ```bash
   tar -xzvf sshcop-1.0.0.tar.gz
   cd sshcop-1.0.0/
   ```

3. **Install the Python package and compiled translation catalogs (`.mo`)**:

   ```bash
   sudo pip install --no-build-isolation --no-deps --prefix=/usr .
   ```

4. **Install the default configuration, drop-in directory, examples, and manual pages**:

   ```bash
   sudo install -d -m 0755 /etc/sshcop/conf.d
   sudo install -D -m 0644 config/config.yaml /etc/sshcop/config.yaml
   sudo install -D -m 0644 examples/namespace.conf /usr/share/doc/sshcop/examples/namespace.conf
   sudo install -D -m 0644 examples/sshd_match_jail.conf /usr/share/doc/sshcop/examples/sshd_match_jail.conf
   sudo install -D -m 0644 man/sshcop.1 /usr/share/man/man1/sshcop.1
   sudo install -D -m 0644 man/sshcop.yaml.5 /usr/share/man/man5/sshcop.yaml.5
   sudo mandb -q
   ```

---

## System Integration

### 1. Inbound SSH Server (`pam_exec`)

To enforce Zero-Trust filtering on incoming SSH sessions, `sshcop` integrates with PAM via `pam_exec.so`.

#### Step 1: Verify `sshd` PAM support
Ensure `UsePAM` is enabled in `/etc/ssh/sshd_config` (enabled by default on Fedora/Ekaaty):

```ssh-config
UsePAM yes
```

#### Step 2: Configure `/etc/pam.d/sshd`
Edit `/etc/pam.d/sshd` and add the `pam_exec.so` rule at the **very top** of the `auth` stack (before `substack password-auth` or `include system-auth`):

```text
#%PAM-1.0
auth       requisite    pam_exec.so quiet /usr/bin/sshcop -i
auth       substack     password-auth
auth       include      postlogin
```

#### How `pam_exec` integration works
- **Client IP & User passing:** During the SSH authentication phase, `pam_exec.so` exports `PAM_RHOST` (client IP) and `PAM_USER` (target account) and executes `/usr/bin/sshcop -i`.
- **Fail-closed control flag (`requisite`):** If `sshcop` denies the connection (exit status `1`), `requisite` immediately aborts the PAM authentication stack and rejects the session without prompting for passwords or evaluating subsequent modules. If allowed (exit status `0`), authentication proceeds normally.
- **Output suppression (`quiet`):** Prevents `pam_exec.so` from forwarding non-zero exit messages back to the SSH client banner.
- **User & Group evaluation:** After network validation succeeds, members of `wheel` and `adm` are always allowed. If `allow-in.users` is configured, only matching users or `@groups` are permitted; otherwise, system accounts (`UID < 1000` or `nologin` shell) are blocked automatically.
- **Security isolation:** User-level `~/.config/sshcop/config.yaml` files are strictly ignored in inbound mode (`-i`); only `/etc/sshcop/config.yaml` and `/etc/sshcop/conf.d/*.yaml` are evaluated.
- **Auditing:** Every decision is logged via `syslog` (`LOG_AUTH`, tag `sshcop`) directly into `systemd-journald` (`journalctl -t sshcop`).

#### Step 3: Validate before disconnecting
Validate your configuration syntax and test your inbound policy manually before closing your active SSH session:

```bash
# Validate YAML syntax, CIDR blocks, and GeoIP database
sudo sshcop --check

# Test a specific client IP and username against system policies
sudo sshcop -i 203.0.113.10 deploy
echo $?  # 0 = allowed, 1 = denied
```

> **Warning:** By default, `/etc/sshcop/config.yaml` only allows private LAN/ULA ranges (`rfc4193`, `rfc1918`) under `allow-in`. On remote or cloud servers, add your administrative IP ranges, VPN subnets, or GeoIP country codes to `allow-in` before adding the PAM rule to prevent lockout.

---

### 2. Outbound SSH Client (`ProxyCommand`)

To route and validate outgoing SSH connections, create or verify `/etc/ssh/ssh_config.d/60-ekaaty-sshcop.conf`:

```ssh-config
Host *
    ProxyCommand /usr/bin/sshcop -o %h %p
```

---

### 3. Session Isolation & Restricted Shells (Optional)

While `sshcop` enforces network, GeoIP, FCrDNS, and user/group policies during the PAM `auth` phase, filesystem isolation (ephemeral `tmpfs` home directories, `chroot` jails, or restricted shells) should be handled at the PAM `session` or OpenSSH daemon level:

- **Ephemeral / Polyinstantiated Homes (`pam_namespace.so`):** See `examples/namespace.conf` (installed at `/usr/share/doc/sshcop/examples/namespace.conf`) for mounting volatile `tmpfs` home directories on login.
- **Chroot Jails & Restricted Shells (`sshd_config`):** See `examples/sshd_match_jail.conf` (installed at `/usr/share/doc/sshcop/examples/sshd_match_jail.conf`) for `Match Group` rules enforcing `ChrootDirectory` or `rbash`.

---

## Configuration & Documentation

System-wide policies are defined in `/etc/sshcop/config.yaml` and modular drop-in snippets under `/etc/sshcop/conf.d/*.yaml`. Users may add personal endpoints, custom network lists, and outbound preferences in `~/.config/sshcop/config.yaml` (system policies cannot be overridden).

For full CLI options, PAM/OpenSSH integration details, and configuration syntax, consult:

- **Default configuration reference:** `/etc/sshcop/config.yaml`
- **CLI & `pam_exec` manual:** `man 1 sshcop`
- **Configuration file schema:** `man 5 sshcop.yaml`

### Example Configuration

```yaml
sshd:
  lists:
    example-lan:
      - 2001:db8:10::/48
      - 198.51.100.0/24

  endpoints:
    example.com:
      addresses:
        - 2001:db8::10
        - 203.0.113.10
      # Optional jump bastion (disabled by default; exact hostname or IP only):
      # jump: example.com
      cyphers:
        - ed25519
      fingerprints:
        - SHA256:abcdef0123456789abcdef0123456789abcdef01234

  prefer:
    - rfc4193
    - rfc1918
    - ipv6
    - ipv4
    - "!rfc6598"

  allow-in:
    ranges:
      - rfc4193
      - rfc1918
    hosts:
      - .example.com
      - example.com
    users:
      - "@developers"
      - deploy
      - "!guest"
    geoip: [ br, us ]

  allow-out:
    cyphers:
      - ed25519
    ranges:
      - rfc4193
      - rfc1918
      - 0.0.0.0/0
      - ::/0
    hosts:
      - .example.com
      - example.com
    geoip: [ br, us ]

  deny: ALL
```

### Diagnostics & Auditing

Use `--explain` (`-e`) to inspect how `sshcop` resolves, prioritizes, and filters a hostname across both inbound and outbound rules:

```bash
sshcop -e example.com
```

---

## Development

This project uses `pyproject.toml` (PEP 621) with a `setup.py` hook to compile `gettext` translation catalogs (`.po` -> `.mo`) and is managed with [`uv`](https://astral.sh).

### Prerequisites

- Python >= 3.9 (`PyYAML`, `geoip2`)
- `openssh-clients` (`ssh-keyscan` and `ssh-keygen` binaries for host key verification)
- `gettext` (`msgfmt` binary)
- MaxMind `GeoLite2-Country.mmdb` database at `/usr/share/GeoIP/GeoLite2-Country.mmdb` (for GeoIP filtering)

### Local Setup with `uv`

```bash
# Create virtual environment, install dependencies, and compile .mo catalogs
uv sync

# Validate local configuration
uv run sshcop -c config/config.yaml --check

# Run diagnostics using the local config
uv run sshcop -c config/config.yaml -e example.com

# Test localized CLI output
LANGUAGE=pt_BR uv run sshcop --help
```

### Building the RPM Package

```bash
# Prepare source tarball
mkdir -p ~/rpmbuild/{SOURCES,SPECS}
tar --exclude='.venv' --exclude='build' --exclude='*.egg-info' \
    -czvf ~/rpmbuild/SOURCES/sshcop-1.0.0.tar.gz sshcop-1.0.0/

