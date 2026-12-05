# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

%{!?pkg_version: %global pkg_version 2.0.0}

%global packager "Ekaaty Build System <packaging@ekaaty.com>"

Name:           sshcop
Version:        %{pkg_version}
Release:        %autorelease
Summary:        Policy engine and intelligent network filter for SSH connections

License:        GPL-3.0-only
URL:            https://ekaaty.com
Source0:        %{name}-%{version}.tar.gz

BuildArch:      noarch
BuildRequires:  python3-devel
BuildRequires:  python3-jsonschema
BuildRequires:  python3-pytest
BuildRequires:  python3-pip
# Missing RPMs
#BuildRequires:  python3-bandit
#BuildRequires:  python3-cyclonedx-bom
#BuildRequires:  python3-pip_audit
BuildRequires:  gettext
BuildRequires:  systemd-rpm-macros

Requires:       python3-pyyaml
Requires:       python3-geoip2
Requires:       python3-jsonschema
Requires:       openssh-clients
Recommends:     geolite2-country

%description
Bidirectional Zero-Trust policy engine and smart routing proxy for OpenSSH
(Inbound via PAM and Outbound via ProxyCommand/Match exec) with RFC priority
sorting, custom network lists, static VPN endpoints, FCrDNS, GeoIP2, and
remote host key verification.

%package fail2ban
Summary:        Fail2Ban integration for sshcop
Requires:       %{name} = %{version}-%{release}
Requires:       fail2ban-server

%description fail2ban
Fail2Ban filter and jail configuration to automatically ban IP addresses
repeatedly rejected by sshcop inbound policies.

%package crowdsec
Summary:        CrowdSec integration for sshcop
Requires:       %{name} = %{version}-%{release}
Requires:       crowdsec

%description crowdsec
CrowdSec acquisition, parser, and scenario to remediate IP addresses
repeatedly rejected by sshcop inbound policies.

%package sshguard
Summary:        SSHGuard integration for sshcop
Requires:       %{name} = %{version}-%{release}
Requires:       sshguard

%description sshguard
Systemd journald bridge service forwarding sshcop inbound policy denials
to the sshguard daemon for firewall remediation.


%prep
%autosetup
%{__mv} LICENSE GPL-3.0-only.txt
%generate_buildrequires
%{__sed} -i -E '/"(pytest|pip-audit|bandit|cyclonedx-bom)[^"]*"/d' pyproject.toml
%pyproject_buildrequires


%build
# Workaround missing RPM BR packages
#pip3 install --user --quiet bandit cyclonedx-bom pip_audit
#export PATH="$HOME/.local/bin:$PATH"
%pyproject_wheel


%check
%pytest -v -m "fast"


%install
%pyproject_install
%pyproject_save_files sshcop

# Move configuration files installed under /usr/etc by wheel data-files to /etc
%{__mkdir_p} %{buildroot}%{_sysconfdir}/sshcop/conf.d
%{__cp} -a %{buildroot}%{_prefix}/etc/* %{buildroot}%{_sysconfdir}/
%{__rm} -rf %{buildroot}%{_prefix}/etc

# Ensure systemd unit resides in %%{_unitdir}
if [ -d "%{buildroot}%{_prefix}/lib/systemd/system" ] \
  && [ "%{buildroot}%{_prefix}/lib/systemd/system" != "%{buildroot}%{_unitdir}" ]; then
    mkdir -p %{buildroot}%{_unitdir}
    cp -a %{buildroot}%{_prefix}/lib/systemd/system/* %{buildroot}%{_unitdir}/
    rm -rf %{buildroot}%{_prefix}/lib/systemd/system
fi

# Remove unwanted files
%{__rm} -f %{buildroot}%{_bindir}/tests
%{__rm} -rf %{buildroot}%{python3_sitelib}/tests

%find_lang %{name}


%files -f %{pyproject_files} -f %{name}.lang
%license GPL-3.0-only.txt
%doc README.md
%dir %{_datadir}/%{name}
%dir %{_datadir}/%{name}/schemas
%{_datadir}/%{name}/schemas/config.schema.json
%{_docdir}/%{name}/examples/namespace.conf
%{_docdir}/%{name}/examples/sshd_match_jail.conf
%{_docdir}/%{name}/sast-report.json
%{_docdir}/%{name}/sca-report.json
%{_bindir}/sshcop
%{_mandir}/man1/sshcop.1*
%{_mandir}/man5/sshcop.yaml.5*
%dir %{_sysconfdir}/sshcop
%dir %{_sysconfdir}/sshcop/conf.d
%config(noreplace) %{_sysconfdir}/sshcop/config.yaml


%files fail2ban
%config(noreplace) %{_sysconfdir}/fail2ban/filter.d/sshcop.conf
%config(noreplace) %{_sysconfdir}/fail2ban/jail.d/sshcop.conf


%files crowdsec
%config(noreplace) %{_sysconfdir}/crowdsec/acquis.d/sshcop.yaml
%config(noreplace) %{_sysconfdir}/crowdsec/parsers/s01-parse/sshcop-logs.yml
%config(noreplace) %{_sysconfdir}/crowdsec/scenarios/sshcop-bf.yaml


%files sshguard
%{_bindir}/sshcop-sshguard
%{_unitdir}/sshcop-sshguard.service


%post sshguard
%systemd_post sshcop-sshguard.service


%preun sshguard
%systemd_preun sshcop-sshguard.service


%postun sshguard
%systemd_postun_with_restart sshcop-sshguard.service


%changelog
%autochangelog
