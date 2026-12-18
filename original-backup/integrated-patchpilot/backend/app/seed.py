"""Deterministic demo estate: assets, CVE intelligence, patch catalog and findings.

The catalog is realistic-but-offline. Live enrichment adapters can refresh EPSS/KEV and
scanner findings later; nothing here requires network access.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone

from . import db

ASSETS = [
    dict(id="asset-001", hostname="web-prod-01", ip="10.20.1.11", os="Ubuntu 22.04 LTS", os_family="linux",
         os_version="22.04", package_manager="apt", environment="production", criticality="high",
         business_unit="BEH Commerce", owner="web-platform@corp", exposure="internet",
         tags=["web", "nginx", "customer-facing"], source="crowdstrike+qualys", application_id="beh"),
    dict(id="asset-002", hostname="web-prod-02", ip="10.20.1.12", os="Ubuntu 22.04 LTS", os_family="linux",
         os_version="22.04", package_manager="apt", environment="production", criticality="high",
         business_unit="BEH Commerce", owner="web-platform@corp", exposure="internet",
         tags=["web", "apache", "customer-facing"], source="crowdstrike+qualys", application_id="beh"),
    dict(id="asset-003", hostname="api-prod-01", ip="10.20.2.21", os="Red Hat Enterprise Linux 9.4", os_family="linux",
         os_version="9.4", package_manager="dnf", environment="production", criticality="critical",
         business_unit="UPG Payments", owner="payments-core@corp", exposure="internet",
         tags=["payments", "java", "pci"], source="crowdstrike+tenable", application_id="upg"),
    dict(id="asset-004", hostname="db-prod-01", ip="10.20.2.31", os="Ubuntu 22.04 LTS", os_family="linux",
         os_version="22.04", package_manager="apt", environment="production", criticality="critical",
         business_unit="UPG Payments", owner="dba@corp", exposure="internal",
         tags=["database", "postgresql", "pci"], source="crowdstrike+nessus", application_id="upg"),
    dict(id="asset-005", hostname="win-app-01", ip="10.20.3.41", os="Windows Server 2022", os_family="windows",
         os_version="2022", package_manager="windows", environment="production", criticality="high",
         business_unit="Chaos Game", owner="windows-ops@corp", exposure="internal",
         tags=["iis", "game-api"], source="crowdstrike", application_id="chaos-game"),
    dict(id="asset-006", hostname="win-app-02", ip="10.20.3.42", os="Windows Server 2022", os_family="windows",
         os_version="2022", package_manager="windows", environment="production", criticality="medium",
         business_unit="Chaos Game", owner="windows-ops@corp", exposure="internal",
         tags=["iis", "backoffice"], source="crowdstrike", application_id="chaos-game"),
    dict(id="asset-007", hostname="k8s-node-01", ip="10.20.4.51", os="Ubuntu 22.04 LTS", os_family="linux",
         os_version="22.04", package_manager="apt", environment="production", criticality="high",
         business_unit="Chaos Game Platform", owner="platform@corp", exposure="internal",
         tags=["kubernetes", "container-runtime"], source="crowdstrike+rapid7", application_id="chaos-game"),
    dict(id="asset-008", hostname="gitlab-prod", ip="10.20.4.61", os="Ubuntu 22.04 LTS", os_family="linux",
         os_version="22.04", package_manager="apt", environment="production", criticality="high",
         business_unit="Chaos Game Platform", owner="platform@corp", exposure="internal",
         tags=["gitlab", "source-control"], source="crowdstrike+qualys", application_id="chaos-game-gitlab"),
    dict(id="asset-009", hostname="dev-build-01", ip="10.20.9.71", os="Ubuntu 22.04 LTS", os_family="linux",
         os_version="22.04", package_manager="apt", environment="development", criticality="low",
         business_unit="Engineering", owner="devtools@corp", exposure="internal",
         tags=["ci", "jenkins"], source="qualys", application_id="beh"),
    dict(id="asset-010", hostname="legacy-crm-01", ip="10.20.7.81", os="CentOS Linux 7.9 (EOL)", os_family="linux",
         os_version="7.9", package_manager="yum", environment="production", criticality="medium",
         business_unit="Sales Ops", owner="legacy-apps@corp", exposure="internal",
         tags=["crm", "end-of-life"], source="nessus", application_id="upg"),
]

# cve -> intelligence record
VULNS = [
    dict(cve="CVE-2021-44228", title="Log4Shell remote code execution", cvss=10.0, severity="critical",
         epss=0.975, kev=1, exploit_available=1, threat_actor="APT41, Lazarus, FIN7",
         published="2021-12-10", cwe="CWE-917",
         description="JNDI lookup injection in Apache Log4j 2 allows unauthenticated remote code execution."),
    dict(cve="CVE-2024-6387", title="regreSSHion: OpenSSH unauthenticated RCE", cvss=8.1, severity="high",
         epss=0.78, kev=1, exploit_available=1, threat_actor="Unknown (public PoC)",
         published="2024-07-01", cwe="CWE-364",
         description="Signal-handler race in OpenSSH sshd permits unauthenticated remote code execution as root on glibc Linux."),
    dict(cve="CVE-2023-4911", title="Looney Tunables glibc privilege escalation", cvss=7.8, severity="high",
         epss=0.52, kev=1, exploit_available=1, threat_actor="Unknown (public PoC)",
         published="2023-10-03", cwe="CWE-787",
         description="Buffer overflow in glibc dynamic loader LD_LIBRARY_PATH handling enables local root escalation."),
    dict(cve="CVE-2024-3094", title="XZ Utils backdoor (liblzma)", cvss=10.0, severity="critical",
         epss=0.34, kev=1, exploit_available=0, threat_actor="APT29 (attributed)",
         published="2024-03-29", cwe="CWE-506",
         description="Malicious build-to-build hook in xz/liblzma 5.6.x enables sshd authentication bypass."),
    dict(cve="CVE-2024-1086", title="Linux nf_tables use-after-free", cvss=7.8, severity="high",
         epss=0.81, kev=1, exploit_available=1, threat_actor="Unknown (public exploit)",
         published="2024-01-31", cwe="CWE-416",
         description="Use-after-free in netfilter nf_tables allows local privilege escalation to root."),
    dict(cve="CVE-2024-21626", title="runc container escape", cvss=8.6, severity="high",
         epss=0.12, kev=1, exploit_available=1, threat_actor="Unknown",
         published="2024-01-31", cwe="CWE-403",
         description="File-descriptor leak in runc lets a crafted container escape to the host filesystem."),
    dict(cve="CVE-2022-0847", title="Dirty Pipe kernel privilege escalation", cvss=7.8, severity="high",
         epss=0.08, kev=1, exploit_available=1, threat_actor="Unknown (public PoC)",
         published="2022-03-07", cwe="CWE-665",
         description="Uninitialised pipe-buffer flags allow overwriting read-only files and escalating to root."),
    dict(cve="CVE-2021-4034", title="PwnKit pkexec privilege escalation", cvss=7.8, severity="high",
         epss=0.9, kev=1, exploit_available=1, threat_actor="Unknown (public PoC)",
         published="2022-01-25", cwe="CWE-787",
         description="Argument injection in polkit pkexec allows any local user to gain root."),
    dict(cve="CVE-2024-23897", title="Jenkins arbitrary file read / RCE chain", cvss=9.8, severity="critical",
         epss=0.91, kev=1, exploit_available=1, threat_actor="Unknown (public exploit)",
         published="2024-01-24", cwe="CWE-22",
         description="CLI command parser allows arbitrary file reads, enabling key theft and remote code execution."),
    dict(cve="CVE-2023-7028", title="GitLab account takeover via password reset", cvss=10.0, severity="critical",
         epss=0.62, kev=1, exploit_available=1, threat_actor="Unknown (public exploit)",
         published="2024-01-11", cwe="CWE-640",
         description="Password-reset emails can be delivered to an unverified attacker-controlled address."),
    dict(cve="CVE-2022-22965", title="Spring4Shell remote code execution", cvss=9.8, severity="critical",
         epss=0.72, kev=1, exploit_available=1, threat_actor="Unknown (public exploit)",
         published="2022-04-01", cwe="CWE-94",
         description="Data binding on JDK 9+ Spring MVC allows remote code execution through class loader manipulation."),
    dict(cve="CVE-2023-46604", title="Apache ActiveMQ OpenWire RCE", cvss=9.8, severity="critical",
         epss=0.58, kev=1, exploit_available=1, threat_actor="Unknown (public exploit)",
         published="2023-10-27", cwe="CWE-502",
         description="Unsafe deserialization in the OpenWire protocol allows unauthenticated remote code execution."),
    dict(cve="CVE-2024-27316", title="Apache HTTP Server HTTP/2 memory exhaustion", cvss=7.5, severity="high",
         epss=0.18, kev=0, exploit_available=0, threat_actor="",
         published="2024-04-04", cwe="CWE-400",
         description="HTTP/2 CONTINUATION flood can exhaust memory and deny service."),
    dict(cve="CVE-2023-25690", title="Apache mod_proxy HTTP request smuggling", cvss=9.8, severity="critical",
         epss=0.16, kev=0, exploit_available=1, threat_actor="",
         published="2023-03-07", cwe="CWE-444",
         description="RewriteRule in mod_proxy can be tricked into forwarding crafted requests to backend services."),
    dict(cve="CVE-2023-48795", title="Terrapin SSH protocol prefix truncation", cvss=5.9, severity="medium",
         epss=0.02, kev=0, exploit_available=0, threat_actor="",
         published="2023-12-18", cwe="CWE-354",
         description="Prefix truncation in the SSH transport allows weakening of channel integrity."),
    dict(cve="CVE-2024-2961", title="glibc iconv ISO-2022-CN-EXT overflow", cvss=8.8, severity="high",
         epss=0.2, kev=0, exploit_available=1, threat_actor="",
         published="2024-04-17", cwe="CWE-787",
         description="Out-of-bounds write in glibc iconv when converting to ISO-2022-CN-EXT can lead to RCE in PHP/cURL."),
    dict(cve="CVE-2023-6246", title="glibc __vsyslog heap overflow", cvss=7.8, severity="high",
         epss=0.05, kev=0, exploit_available=0, threat_actor="",
         published="2024-01-30", cwe="CWE-787",
         description="Heap overflow in glibc syslog handling allows local privilege escalation."),
    dict(cve="CVE-2024-38063", title="Windows IPv6 remote code execution", cvss=9.8, severity="critical",
         epss=0.63, kev=1, exploit_available=1, threat_actor="Unknown",
         published="2024-08-13", cwe="CWE-191",
         description="Integer underflow in the Windows TCP/IP stack allows unauthenticated RCE via crafted IPv6 packets."),
    dict(cve="CVE-2023-36884", title="Windows Search / Office HTML RCE", cvss=7.5, severity="high",
         epss=0.2, kev=1, exploit_available=1, threat_actor="Storm-0978",
         published="2023-07-11", cwe="CWE-94",
         description="Specially crafted Office/HTML documents can execute code in the context of the user."),
    dict(cve="CVE-2020-1472", title="Zerologon Netlogon privilege escalation", cvss=10.0, severity="critical",
         epss=0.12, kev=1, exploit_available=1, threat_actor="Unknown",
         published="2020-08-11", cwe="CWE-330",
         description="Netlogon AES-CFB8 nonce reuse allows an unauthenticated attacker to become domain admin."),
    dict(cve="CVE-2024-5535", title="OpenSSL SSL_select_next_proto buffer overread", cvss=7.5, severity="high",
         epss=0.07, kev=0, exploit_available=0, threat_actor="",
         published="2024-06-27", cwe="CWE-125",
         description="Buffer overread in ALPN protocol selection can crash or leak memory in TLS clients."),
    dict(cve="CVE-2026-0001", title="libimagequant memory corruption (vendor patch pending)", cvss=8.2, severity="high",
         epss=0.21, kev=0, exploit_available=0, threat_actor="",
         published="2026-12-02", cwe="CWE-787",
         description="DEMO finding: image-processing library memory corruption. No vendor fix is published yet; compensating controls required."),
]

# cve|package|manager -> patch record (fixed version, compatibility, restart, alternatives)
PATCHES = [
    dict(cve="CVE-2021-44228", package="liblog4j2-java", package_manager="apt", fixed_version="2.17.1-0ubuntu1",
         kind="application", reboot_required=0, size_mb=12, supersedes="2.16.0,2.15.0",
         restart_service="java-api", notes="Restart JVM services after upgrade; verify JNDI lookups disabled.",
         alt_remediation="Set log4j2.formatMsgNoLookups=true and remove JndiLookup.class until upgrade."),
    dict(cve="CVE-2021-44228", package="log4j-core", package_manager="app", fixed_version="2.17.1",
         kind="application", reboot_required=0, size_mb=10, supersedes="2.16.0",
         restart_service="payments-api", notes="Application component upgrade; redeploy the service artifact.",
         alt_remediation="Set log4j2.formatMsgNoLookups=true and remove JndiLookup.class until upgrade."),
    dict(cve="CVE-2024-6387", package="openssh-server", package_manager="apt", fixed_version="1:9.6p1-3ubuntu1",
         kind="package", reboot_required=0, size_mb=3, restart_service="ssh",
         notes="Restart sshd; keep an existing session open during rollout.",
         alt_remediation="Restrict SSH to bastion hosts and lower LoginGraceTime to 0."),
    dict(cve="CVE-2024-6387", package="openssh-server", package_manager="dnf", fixed_version="9.6p1-1.el9",
         kind="package", reboot_required=0, size_mb=3, restart_service="sshd",
         notes="Restart sshd; verify SELinux context after upgrade.",
         alt_remediation="Restrict SSH to bastion hosts and lower LoginGraceTime to 0."),
    dict(cve="CVE-2023-4911", package="libc6", package_manager="apt", fixed_version="2.35-0ubuntu3.8",
         kind="package", reboot_required=1, size_mb=8, supersedes="2.35-0ubuntu3.7",
         notes="glibc upgrade requires a reboot to fully replace loaded mappings.",
         alt_remediation="Restrict local shell access and monitor setuid execution until reboot window."),
    dict(cve="CVE-2024-3094", package="xz-utils", package_manager="apt", fixed_version="5.6.2-1",
         kind="package", reboot_required=0, size_mb=2, supersedes="5.6.1-1",
         notes="Verify package provenance and checksum before applying; restart sshd after rollback to a clean build.",
         alt_remediation="Downgrade to 5.4.6 from a trusted repository and rotate SSH host keys."),
    dict(cve="CVE-2024-1086", package="linux-image-generic", package_manager="apt", fixed_version="6.5.0-35.35",
         kind="kernel", reboot_required=1, size_mb=118, supersedes="6.5.0-27.28",
         notes="Kernel update; schedule maintenance window and verify module dependencies first.",
         alt_remediation="Disable unprivileged user namespaces (kernel.unprivileged_userns_clone=0)."),
    dict(cve="CVE-2024-21626", package="runc", package_manager="apt", fixed_version="1.1.12-0ubuntu1",
         kind="package", reboot_required=0, size_mb=6, restart_service="containerd",
         notes="Restart container runtime; existing containers keep the old binary until recreated.",
         alt_remediation="Block containers with leaked working-directory handles via admission policy."),
    dict(cve="CVE-2022-0847", package="linux-image-generic", package_manager="apt", fixed_version="5.15.0-91.101",
         kind="kernel", reboot_required=1, size_mb=112, supersedes="5.15.0-89.99",
         notes="Kernel update; verify boot after reboot.",
         alt_remediation="Apply seccomp restrictions to block splice() misuse."),
    dict(cve="CVE-2021-4034", package="policykit-1", package_manager="apt", fixed_version="0.105-33ubuntu0.1",
         kind="package", reboot_required=0, size_mb=1,
         notes="No restart required; verify pkexec permissions.",
         alt_remediation="Remove the setuid bit from pkexec if polkit is not required."),
    dict(cve="CVE-2024-23897", package="jenkins", package_manager="app", fixed_version="2.442",
         kind="application", reboot_required=0, size_mb=95, restart_service="jenkins",
         notes="Upgrade the WAR/package and restart Jenkins; rotate API tokens afterwards.",
         alt_remediation="Disable the CLI endpoint and restrict the controller port to administrators."),
    dict(cve="CVE-2023-7028", package="gitlab-ce", package_manager="app", fixed_version="16.7.4",
         kind="application", reboot_required=0, size_mb=1200, restart_service="gitlab-runsvdir",
         notes="GitLab upgrade requires reconfigure and a maintenance window; rotate secrets.",
         alt_remediation="Disable password reset for SSO-only accounts and enforce MFA."),
    dict(cve="CVE-2022-22965", package="libspring-web-java", package_manager="dnf", fixed_version="5.3.18-1.el9",
         kind="application", reboot_required=0, size_mb=18, restart_service="payments-api",
         notes="Restart the Java service; confirm data-binder allowlists.",
         alt_remediation="Apply the Spring @InitBinder deny list for class.* properties."),
    dict(cve="CVE-2023-46604", package="activemq", package_manager="app", fixed_version="5.18.3",
         kind="application", reboot_required=0, size_mb=78, restart_service="activemq",
         notes="Upgrade the broker and restart; validate OpenWire clients.",
         alt_remediation="Restrict the OpenWire port to trusted broker peers and enable authentication."),
    dict(cve="CVE-2024-27316", package="apache2", package_manager="apt", fixed_version="2.4.59-1ubuntu4",
         kind="package", reboot_required=0, size_mb=4, restart_service="apache2",
         notes="Graceful restart; monitor memory after rollout.",
         alt_remediation="Disable HTTP/2 (Protocols http/1.1) until the package is applied."),
    dict(cve="CVE-2023-25690", package="apache2", package_manager="apt", fixed_version="2.4.59-1ubuntu4",
         kind="package", reboot_required=0, size_mb=4, restart_service="apache2",
         notes="Same fixed build also resolves CVE-2024-27316 (supersedence applied).",
         alt_remediation="Remove RewriteRule proxy mappings that interpolate untrusted paths."),
    dict(cve="CVE-2023-48795", package="openssh-server", package_manager="apt", fixed_version="1:9.6p1-3ubuntu1",
         kind="package", reboot_required=0, size_mb=3, restart_service="ssh",
         notes="Same package supersedes the older SSH build; restart sshd.",
         alt_remediation="Disable chacha20-poly1305 and *-etm MACs in sshd_config."),
    dict(cve="CVE-2024-2961", package="libc6", package_manager="apt", fixed_version="2.35-0ubuntu3.8",
         kind="package", reboot_required=1, size_mb=8, supersedes="2.35-0ubuntu3.6",
         notes="glibc upgrade; reboot to replace loaded mappings.",
         alt_remediation="Disable iconv ISO-2022-CN-EXT conversions in exposed services."),
    dict(cve="CVE-2023-6246", package="libc6", package_manager="apt", fixed_version="2.35-0ubuntu3.8",
         kind="package", reboot_required=1, size_mb=8, supersedes="2.35-0ubuntu3.4",
         notes="Same glibc build supersedes the older version; reboot required.",
         alt_remediation="Restrict syslog access to trusted local users."),
    dict(cve="CVE-2024-38063", package="windows-cumulative", package_manager="windows", fixed_version="KB5041585",
         kind="os", reboot_required=1, size_mb=420, supersedes="KB5039212",
         notes="Cumulative Windows update; requires reboot and a verified snapshot.",
         alt_remediation="Disable IPv6 on internet-facing interfaces until the update is applied."),
    dict(cve="CVE-2023-36884", package="windows-cumulative", package_manager="windows", fixed_version="KB5029247",
         kind="os", reboot_required=1, size_mb=390, supersedes="KB5027231",
         notes="Cumulative Windows update; reboot required.",
         alt_remediation="Block Office HTML exploit chain via ASR rules and attachment policy."),
    dict(cve="CVE-2020-1472", package="windows-cumulative", package_manager="windows", fixed_version="KB4571709",
         kind="os", reboot_required=1, size_mb=310, supersedes="KB4565483",
         notes="Netlogon hardening update; reboot domain member servers.",
         alt_remediation="Enforce Netlogon secure channel and restrict legacy connections."),
    dict(cve="CVE-2024-5535", package="openssl", package_manager="apt", fixed_version="3.0.14-0ubuntu1",
         kind="package", reboot_required=0, size_mb=3, restart_service="",
         notes="Restart linked TLS services; no reboot required.",
         alt_remediation="Disable ALPN negotiation in affected clients."),
]

FINDINGS = [
    # id, asset, cve, package, installed, manager, age_days, sim-hint
    ("f-001", "asset-001", "CVE-2021-44228", "liblog4j2-java", "2.14.1-0ubuntu1", "apt", 3, None),
    ("f-002", "asset-001", "CVE-2024-6387", "openssh-server", "1:8.9p1-3ubuntu0.6", "apt", 2, None),
    ("f-003", "asset-001", "CVE-2024-27316", "apache2", "2.4.58-1ubuntu1", "apt", 12, None),
    ("f-004", "asset-002", "CVE-2023-25690", "apache2", "2.4.57-1ubuntu1", "apt", 9, "rollback"),
    ("f-005", "asset-002", "CVE-2024-2961", "libc6", "2.35-0ubuntu3.6", "apt", 5, None),
    ("f-006", "asset-003", "CVE-2023-46604", "activemq", "5.17.3", "app", 4, None),
    ("f-007", "asset-003", "CVE-2022-22965", "libspring-web-java", "5.3.17-1.el9", "dnf", 7, None),
    ("f-008", "asset-003", "CVE-2024-6387", "openssh-server", "8.7p1-38.el9", "dnf", 1, None),
    ("f-009", "asset-004", "CVE-2023-4911", "libc6", "2.35-0ubuntu3", "apt", 15, None),
    ("f-010", "asset-004", "CVE-2024-21626", "runc", "1.1.11-0ubuntu1", "apt", 2, None),
    ("f-011", "asset-004", "CVE-2026-0001", "libimagequant", "4.3.0", "apt", 1, None),
    ("f-012", "asset-005", "CVE-2024-38063", "windows-cumulative", "KB5039212", "windows", 2, None),
    ("f-013", "asset-006", "CVE-2023-36884", "windows-cumulative", "KB5027231", "windows", 20, None),
    ("f-014", "asset-006", "CVE-2024-38063", "windows-cumulative", "KB5039212", "windows", 2, None),
    ("f-015", "asset-007", "CVE-2024-1086", "linux-image-generic", "6.5.0-27.28", "apt", 3, "flaky"),
    ("f-016", "asset-007", "CVE-2024-21626", "runc", "1.1.11-0ubuntu1", "apt", 2, None),
    ("f-017", "asset-007", "CVE-2022-0847", "linux-image-generic", "5.15.0-89.99", "apt", 21, None),
    ("f-018", "asset-008", "CVE-2023-7028", "gitlab-ce", "16.7.1", "app", 6, None),
    ("f-019", "asset-008", "CVE-2024-6387", "openssh-server", "1:8.9p1-3ubuntu0.6", "apt", 2, None),
    ("f-020", "asset-009", "CVE-2024-23897", "jenkins", "2.441", "app", 11, None),
    ("f-021", "asset-009", "CVE-2024-5535", "openssl", "3.0.13-0ubuntu3", "apt", 25, None),
    ("f-022", "asset-009", "CVE-2021-4034", "policykit-1", "0.105-33", "apt", 30, None),
    ("f-023", "asset-010", "CVE-2023-4911", "glibc", "2.17-326.el7_9", "yum", 40, None),
    ("f-024", "asset-010", "CVE-2023-48795", "openssh-server", "7.4p1-23.el7_9", "yum", 40, None),
    ("f-025", "asset-010", "CVE-2021-4034", "polkit", "0.112-26.el7", "yum", 40, None),
]

POLICIES = [
    dict(id="pol-prod-critical", name="Production · critical services", environment="production",
         description="Autonomous remediation for production assets when risk is high and the change is reversible.",
         min_risk_autonomous=55, require_approval_above_risk=88, require_approval_on_reboot=0,
         reboot_allowed=1, canary_enabled=1, max_concurrent=4, max_parallel_agents=8,
         enforce_window=0, window_start="00:00", window_end="06:00", retry_limit=2,
         auto_rollback=1, allow_mitigation=1, active=1),
    dict(id="pol-dev", name="Development · fast lane", environment="development",
         description="Aggressive automation for non-production; no approvals below risk 95.",
         min_risk_autonomous=35, require_approval_above_risk=95, require_approval_on_reboot=0,
         reboot_allowed=1, canary_enabled=1, max_concurrent=2, max_parallel_agents=6,
         enforce_window=0, window_start="00:00", window_end="23:59", retry_limit=2,
         auto_rollback=1, allow_mitigation=1, active=1),
    dict(id="pol-prod-cautious", name="Production · reboot guard", environment="production",
         description="Example stricter policy: reboot-requiring changes need human approval.",
         min_risk_autonomous=60, require_approval_above_risk=88, require_approval_on_reboot=1,
         reboot_allowed=1, canary_enabled=1, max_concurrent=3, max_parallel_agents=6,
         enforce_window=0, window_start="01:00", window_end="05:00", retry_limit=1,
         auto_rollback=1, allow_mitigation=1, active=0),
]


def _iso_days_ago(days: float) -> str:
    dt = datetime.now(timezone.utc) - timedelta(days=days)
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def patch_index() -> dict[tuple[str, str, str], dict]:
    return {(p["cve"], p["package"], p["package_manager"]): p for p in PATCHES}


def seed(force: bool = False) -> None:
    db.init_db()
    with db.locked_session() as conn:
        existing = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        if existing and not force:
            return
        if force:
            for table in ("events", "agents", "jobs", "approvals", "runs", "findings", "patches", "vulns", "assets", "policies", "meta", "llm_notes"):
                conn.execute(f"DELETE FROM {table}")

        for a in ASSETS:
            conn.execute(
                """INSERT INTO assets (id,hostname,ip,os,os_family,os_version,package_manager,environment,criticality,
                   business_unit,owner,exposure,tags,source,application_id,last_seen)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (a["id"], a["hostname"], a["ip"], a["os"], a["os_family"], a["os_version"], a["package_manager"],
                 a["environment"], a["criticality"], a["business_unit"], a["owner"], a["exposure"],
                 json.dumps(a["tags"]), a["source"], a["application_id"], db.now_iso()),
            )
        for v in VULNS:
            conn.execute(
                """INSERT INTO vulns (id,cve,title,description,cvss,severity,epss,kev,threat_actor,
                   exploit_available,published,cwe,source) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (v["cve"], v["cve"], v["title"], v["description"], v["cvss"], v["severity"], v["epss"],
                 v["kev"], v.get("threat_actor", ""), v["exploit_available"], v["published"], v["cwe"],
                 "catalog+kev+epss"),
            )
        for p in PATCHES:
            pid = "patch-" + p["cve"].lower() + "-" + p["package"].replace("/", "-").replace(" ", "-") + "-" + p["package_manager"]
            conn.execute(
                """INSERT INTO patches (id,cve,cves,package,package_manager,fixed_version,kind,reboot_required,
                   size_mb,supersedes,eol,source,notes,alt_remediation,restart_service)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (pid, p["cve"], json.dumps([p["cve"]]), p["package"], p["package_manager"], p["fixed_version"],
                 p["kind"], p["reboot_required"], p["size_mb"], p.get("supersedes", ""), 0, "vendor+distro",
                 p.get("notes", ""), p.get("alt_remediation", ""), p.get("restart_service", "")),
            )
        for pol in POLICIES:
            conn.execute(
                """INSERT INTO policies (id,name,description,environment,min_risk_autonomous,require_approval_above_risk,
                   require_approval_on_reboot,reboot_allowed,canary_enabled,max_concurrent,max_parallel_agents,
                   enforce_window,window_start,window_end,retry_limit,auto_rollback,allow_mitigation,active,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (pol["id"], pol["name"], pol["description"], pol["environment"], pol["min_risk_autonomous"],
                 pol["require_approval_above_risk"], pol["require_approval_on_reboot"], pol["reboot_allowed"],
                 pol["canary_enabled"], pol["max_concurrent"], pol["max_parallel_agents"], pol["enforce_window"],
                 pol["window_start"], pol["window_end"], pol["retry_limit"], pol["auto_rollback"],
                 pol["allow_mitigation"], pol["active"], db.now_iso()),
            )

        pidx = patch_index()
        from . import scoring  # local import to avoid a cycle at module import time

        for fid, asset_id, cve, package, installed, manager, age, sim in FINDINGS:
            patch = pidx.get((cve, package, manager))
            patch_available = 1 if patch else 0
            fixed = patch["fixed_version"] if patch else None
            detected = _iso_days_ago(age)
            conn.execute(
                """INSERT INTO findings (id,asset_id,cve,package,installed_version,fixed_version,package_manager,
                   patch_available,eol,exposure,status,risk_score,priority,sla_due,detected_at,sim,updated_at,
                   alt_remediation)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (fid, asset_id, cve, package, installed, fixed, manager, patch_available,
                 1 if asset_id == "asset-010" else 0,
                 "internet" if asset_id in {"asset-001", "asset-002", "asset-003"} else "internal",
                 "open", 0, "P3", None, detected, sim, db.now_iso(),
                 (patch or {}).get("alt_remediation", "")),
            )
            finding = dict(conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone())
            asset = dict(conn.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone())
            vuln = dict(conn.execute("SELECT * FROM vulns WHERE id=?", (cve,)).fetchone())
            result = scoring.score(asset, vuln, finding, patch)
            conn.execute(
                "UPDATE findings SET risk_score=?, priority=?, sla_due=? WHERE id=?",
                (result["risk_score"], result["priority"], result["sla_due"], fid),
            )
        db.log_event(conn, "system", "seed", "system", "estate.seeded",
                     {"assets": len(ASSETS), "findings": len(FINDINGS), "policies": len(POLICIES)})
        conn.execute("INSERT OR REPLACE INTO meta (key,value) VALUES ('seeded_at',?)", (db.now_iso(),))
        # Zero-HITL default: human approval gate is OFF unless PATCHPILOT_HITL=1.
        hitl_default = "1" if os.getenv("PATCHPILOT_HITL", "0").strip().lower() in {"1", "true", "yes", "on"} else "0"
        conn.execute("INSERT OR REPLACE INTO meta (key,value) VALUES ('hitl_enabled',?)", (hitl_default,))


def reset() -> None:
    seed(force=True)
