#!/usr/bin/env python3

import os
import sys
import json
import socket
import struct
import subprocess
import argparse
import platform
import re
import stat
from datetime import datetime
from dataclasses import dataclass, field, asdict
from typing import List, Optional
from pathlib import Path


# colour helpers 
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"

def colour(text: str, *codes: str) -> str:
    if not sys.stdout.isatty():
        return text
    return "".join(codes) + text + C.RESET


#data models
@dataclass
class Finding:
    id: str
    category: str
    severity: str          # CRITICAL | HIGH | MEDIUM | LOW | INFO
    title: str
    description: str
    details: dict = field(default_factory=dict)

@dataclass
class AuditReport:
    host: str
    os_info: str
    kernel: str
    audit_time: str
    auditor: str = "SysAudit v1.0"
    findings: List[Finding] = field(default_factory=list)
    summary: dict = field(default_factory=dict)


# resuable commands
def run(cmd: str, timeout: int = 10) -> tuple[int, str, str]:
    try:
        r = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as e:
        return -1, "", str(e)


def file_read(path: str) -> Optional[str]:
    try:
        return Path(path).read_text(errors="replace").strip()
    except Exception:
        return None


def sev_colour(s: str) -> str:
    return {
        "CRITICAL": colour(s, C.BOLD, C.RED),
        "HIGH":     colour(s, C.RED),
        "MEDIUM":   colour(s, C.YELLOW),
        "LOW":      colour(s, C.CYAN),
        "INFO":     colour(s, C.DIM),
    }.get(s, s)


# modules

class BaseChecker:
    category = "Generic"

    def run(self) -> List[Finding]:
        raise NotImplementedError


class KernelChecker(BaseChecker):
    category = "Kernel & OS"

    def run(self) -> List[Finding]:
        findings = []

        # 1. kernel version (detect old kernels)
        kernel = platform.release()
        major, minor = 0, 0
        m = re.match(r"(\d+)\.(\d+)", kernel)
        if m:
            major, minor = int(m[1]), int(m[2])

        if major < 5 or (major == 5 and minor < 10):
            findings.append(Finding(
                id="KERN-001",
                category=self.category,
                severity="HIGH",
                title="Outdated kernel version",
                description=f"Running kernel {kernel}. Kernels older than 5.10 lack "
                             "important security patches (Dirty Pipe CVE-2022-0847, etc.).",
                details={"current_kernel": kernel},
            ))

        # 2. ASLR check
        aslr = file_read("/proc/sys/kernel/randomize_va_space")
        if aslr != "2":
            findings.append(Finding(
                id="KERN-002",
                category=self.category,
                severity="MEDIUM",
                title="ASLR not fully enabled",
                description=f"kernel.randomize_va_space = {aslr!r}. "
                             "Value should be 2 (full randomisation).",
                details={"aslr_value": aslr},
            ))
        else:
            findings.append(Finding(
                id="KERN-002", category=self.category, severity="INFO",
                title="ASLR fully enabled", description="randomize_va_space=2. Good.",
            ))

        # 3. Dmesg restriction
        dmesg = file_read("/proc/sys/kernel/dmesg_restrict")
        if dmesg != "1":
            findings.append(Finding(
                id="KERN-003",
                category=self.category,
                severity="LOW",
                title="dmesg accessible to unprivileged users",
                description="kernel.dmesg_restrict=0 leaks kernel addresses and hardware info.",
                details={"dmesg_restrict": dmesg}
            ))

        # 4. kptr_restrict
        kptr = file_read("/proc/sys/kernel/kptr_restrict")
        if kptr not in ("1", "2"):
            findings.append(Finding(
                id="KERN-004",
                category=self.category,
                severity="MEDIUM",
                title="Kernel pointer exposure not restricted",
                description="kptr_restrict should be ≥1 to hide kernel symbol addresses.",
                details={"kptr_restrict": kptr},
            ))

        return findings


class NetworkChecker(BaseChecker):
    category = "Network"

    def _parse_proc_net(self, path: str) -> list:
        results = []
        content = file_read(path)
        if not content:
            return results
        for line in content.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            local = parts[1]
            state = parts[3]
            ip_hex, port_hex = local.rsplit(":", 1)
            try:
                port = int(port_hex, 16)
                # little-endian hex → IP
                packed = bytes.fromhex(ip_hex)
                ip = socket.inet_ntoa(struct.pack("<I", int.from_bytes(packed, "big")))
                results.append((ip, port, state))
            except Exception:
                continue
        return results

    def run(self) -> List[Finding]:
        findings = []

        # 1.open TCP ports
        listening = set()
        for path in ("/proc/net/tcp", "/proc/net/tcp6"):
            for ip, port, state in self._parse_proc_net(path):
                if state == "0A":  # LISTEN
                    listening.add(port)

        risky = {
            21: ("FTP", "Transmits credentials in plaintext. Use SFTP instead.", "HIGH"),
            23: ("Telnet", "Unencrypted remote access. Replace with SSH.", "CRITICAL"),
            512: ("rexec", "Legacy unencrypted remote exec service.", "HIGH"),
            513: ("rlogin", "Legacy unencrypted remote login service.", "HIGH"),
            514: ("rsh/syslog", "rsh is unencrypted. If syslog — use TCP 514 with TLS.", "MEDIUM"),
            1099: ("Java RMI", "RMI registry exposed; common deserialization target.", "HIGH"),
            6379: ("Redis", "Redis commonly left unauthenticated on default port.", "HIGH"),
            27017: ("MongoDB", "MongoDB may be exposed without auth on default port.", "HIGH"),
        }

        for port, (svc, reason, sev) in risky.items():
            if port in listening:
                findings.append(Finding(
                    id=f"NET-{port:04d}",
                    category=self.category,
                    severity=sev,
                    title=f"Risky service listening: {svc} on port {port}",
                    description=reason,
                    details={"port": port, "service": svc}
                ))

        # 2. IP forwarding
        fwd = file_read("/proc/sys/net/ipv4/ip_forward")
        if fwd == "1":
            findings.append(Finding(
                id="NET-FWD",
                category=self.category,
                severity="MEDIUM",
                title="IPv4 forwarding enabled",
                description="ip_forward=1 can make this host a pivot point in lateral movement.",
                details={"ip_forward": fwd}
            ))

        # 3. SYN cookies
        syncookies = file_read("/proc/sys/net/ipv4/tcp_syncookies")
        if syncookies != "1":
            findings.append(Finding(
                id="NET-SYN",
                category=self.category,
                severity="LOW",
                title="TCP SYN cookies disabled",
                description="SYN cookies mitigate SYN-flood DDoS attacks.",
                details={"tcp_syncookies": syncookies}
            ))

        return findings


class FilePermChecker(BaseChecker):
    category = "File Permissions"

    WORLD_WRITABLE_DIRS = ["/tmp", "/var/tmp", "/dev/shm"]
    SENSITIVE_FILES = {
        "/etc/shadow":  (0o640, "Shadow password file"),
        "/etc/gshadow": (0o640, "Shadow group file"),
        "/etc/passwd":  (0o644, "Passwd file"),
        "/etc/sudoers": (0o440, "Sudoers file"),
        "/etc/ssh/sshd_config": (0o600, "SSH daemon config"),
        "/root/.ssh/authorized_keys": (0o600, "Root SSH authorized keys"),
    }

    def run(self) -> List[Finding]:
        findings = []

        # 1. SUID/SGID binaries
        rc, out, _ = run("find / -perm /6000 -type f 2>/dev/null | head -40", timeout=20)
        if rc == 0 and out:
            suid_bins = out.splitlines()
            known_ok = {"/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/su",
                        "/usr/bin/newgrp", "/bin/su", "/bin/ping",
                        "/usr/bin/gpasswd", "/usr/bin/chfn", "/usr/bin/chsh",
                        "/usr/bin/mount", "/usr/bin/umount"}
            suspicious = [b for b in suid_bins if b not in known_ok]   # list comprehension
            if suspicious:
                findings.append(Finding(
                    id="PERM-001",
                    category=self.category,
                    severity="HIGH",
                    title=f"Unexpected SUID/SGID binaries ({len(suspicious)} found)",
                    description="SUID binaries run as the file owner (often root). "
                                "Unexpected SUID files are a common privilege escalation vector.",
                    details={"suid_count": len(suid_bins), "suspicious": suspicious[:15]},
                ))

        # 2. World-writable files in sensitive dirs
        for d in ["/etc", "/usr/bin", "/usr/sbin"]:
            rc, out, _ = run(f"find {d} -maxdepth 2 -writable -type f 2>/dev/null | head -10", timeout=10)
            if rc == 0 and out:
                ww = out.splitlines()
                findings.append(Finding(
                    id=f"PERM-WW-{d.replace('/','_')}",
                    category=self.category,
                    severity="CRITICAL",
                    title=f"World/group-writable files in {d}",
                    description=f"Found {len(ww)} writable files in {d}. "
                                "This allows arbitrary code execution or config tampering.",
                    details={"files": ww}
                ))

        # 3. Sensitive file permission checks
        for path, (expected_mode, desc) in self.SENSITIVE_FILES.items():
            if not os.path.exists(path):
                continue
            actual = stat.S_IMODE(os.stat(path).st_mode)       # get numeric value of permissions
            if actual & ~expected_mode:
                findings.append(Finding(
                    id=f"PERM-SENS-{path.replace('/','_').strip('_')}",
                    category=self.category,
                    severity="HIGH",
                    title=f"Over-permissive {desc}: {path}",
                    description=f"Expected mode {oct(expected_mode)}, found {oct(actual)}.",
                    details={"path": path, "expected": oct(expected_mode), "actual": oct(actual)}
                ))

        return findings


class UserChecker(BaseChecker):
    category = "Users & Auth"

    def run(self) -> List[Finding]:
        findings = []

        # 1. UID 0 accounts (other than root)
        rc, out, _ = run("awk -F: '($3==0){print $1}' /etc/passwd")
        if rc == 0:
            uid0 = [u for u in out.splitlines() if u != "root"]
            if uid0:
                findings.append(Finding(
                    id="USR-001",
                    category=self.category,
                    severity="CRITICAL",
                    title=f"Non-root accounts with UID 0: {', '.join(uid0)}",
                    description="Multiple UID 0 accounts means multiple root-equivalent users. "
                                "This is a major privilege escalation risk.",
                    details={"uid0_accounts": uid0}
                ))

        # 2. Empty password fields in /etc/shadow
        shadow = file_read("/etc/shadow")
        if shadow:
            empty_pw = []
            locked_pw = []
            for line in shadow.splitlines():
                parts = line.split(":")
                if len(parts) >= 2 and parts[1] == "":
                    empty_pw.append(parts[0])
                elif len(parts) >= 2 and parts[1] in ("!!", "!"):
                    locked_pw.append(parts[0])
            if empty_pw:
                findings.append(Finding(
                    id="USR-002",
                    category=self.category,
                    severity="CRITICAL",
                    title=f"Accounts with empty/no password: {', '.join(empty_pw)}",
                    description="Accounts without passwords allow login without credentials.",
                    details={"accounts": empty_pw}
                ))
            if locked_pw:
                findings.append(Finding(
                    id="USR-002",
                    category=self.category,
                    severity="INFO",
                    title=f"Accounts with locked password: {', '.join(locked_pw)}",
                    description="System Accounts with locked passwords. Please check the passwords with root priviledge.",
                    details={"accounts": locked_pw}
                ))

        # 3. Sudo without password (NOPASSWD)
        rc, out, _ = run("grep -r NOPASSWD /etc/sudoers /etc/sudoers.d/ 2>/dev/null")
        if rc == 0 and out:
            lines = [l for l in out.splitlines() if not l.strip().startswith("#")]
            if lines:
                findings.append(Finding(
                    id="USR-003",
                    category=self.category,
                    severity="HIGH",
                    title="NOPASSWD sudo rules found",
                    description="Users can execute sudo commands without a password. "
                                "Combined with a shell exploit, this is an immediate root escalation.",
                    details={"entries": lines}
                ))

        # 4. Password aging policy
        rc, out, _ = run("grep '^PASS_MAX_DAYS' /etc/login.defs")
        if rc == 0 and out:
            m = re.search(r"PASS_MAX_DAYS\s+(\d+)", out)
            if m and int(m[1]) > 90:
                findings.append(Finding(
                    id="USR-004",
                    category=self.category,
                    severity="LOW",
                    title=f"Password max age too long: {m[1]} days",
                    description="Passwords should expire within 90 days per CIS benchmark.",
                    details={"pass_max_days": m[1]}
                ))

        return findings


class ServiceChecker(BaseChecker):
    category = "Services"

    RISKY_SERVICES = [
        ("rsh", "HIGH", "Unencrypted remote shell — replace with SSH"),
        ("rlogin", "HIGH", "Unencrypted remote login — replace with SSH"),
        ("telnet", "CRITICAL", "Plaintext remote access — disable immediately, use SSH"),
        ("ftp", "HIGH", "Plaintext file transfer — use SFTP/FTPS"),
        ("xinetd", "MEDIUM", "Legacy inetd super-server — may expose legacy services"),
        ("avahi-daemon", "LOW", "mDNS/DNS-SD daemon — information leakage on network"),
        ("cups", "LOW", "Printing service — unnecessary on servers"),
        ("nfs-server", "MEDIUM", "NFS server — verify exports are restricted"),
    ]

    def run(self) -> List[Finding]:
        findings = []
        _, enabled, _ = run("systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null")

        for svc, sev, reason in self.RISKY_SERVICES:
            if svc in enabled.lower():
                findings.append(Finding(
                    id=f"SVC-{svc.upper().replace('-','_')}",
                    category=self.category,
                    severity=sev,
                    title=f"Risky service running: {svc}",
                    description=reason,
                    details={"service": svc}
                ))

        # SSH config checks
        sshd = file_read("/etc/ssh/sshd_config")
        if sshd:
            checks = [
                ("PermitRootLogin yes", "SSH-ROOT", "HIGH",
                 "Root login over SSH is allowed", "Set PermitRootLogin no in sshd_config"),
                ("PasswordAuthentication yes", "SSH-PWD", "MEDIUM",
                 "SSH password authentication enabled (brute-forceable)",
                 "Set PasswordAuthentication no; use key-based auth only"),
                ("X11Forwarding yes", "SSH-X11", "LOW",
                 "X11 forwarding enabled — can be used for display hijacking",
                 "Set X11Forwarding no if GUI forwarding is not needed"),
            ]
            for pattern, fid, sev, title, rec in checks:
                if re.search(rf"^\s*{re.escape(pattern)}", sshd, re.MULTILINE | re.IGNORECASE):
                    findings.append(Finding(
                        id=fid, category=self.category, severity=sev,
                        title=title, description=f"Found '{pattern}' in sshd_config.",
                        details={"match": pattern}
                    ))

        return findings


class PackageChecker(BaseChecker):
    category = "Packages"

    def run(self) -> List[Finding]:
        findings = []

        # Check for available security updates
        rc, out, _ = run("apt-get --simulate upgrade 2>/dev/null | grep '^Inst' | grep -i security | wc -l", timeout=30)
        if rc == 0:
            try:
                count = int(out.strip())
                if count > 0:
                    sev = "CRITICAL" if count > 20 else "HIGH" if count > 5 else "MEDIUM"
                    findings.append(Finding(
                        id="PKG-001",
                        category=self.category,
                        severity=sev,
                        title=f"{count} security updates pending",
                        description=f"{count} packages have available security updates. "
                                    "Unpatched packages are the most common initial attack vector.",
                        details={"pending_security_updates": count}
                    ))
            except ValueError:
                pass

        # Check if package manager DB is stale
        try:
            mtime = os.path.getmtime("/var/cache/apt/pkgcache.bin")
            age_days = (datetime.now().timestamp() - mtime) / 86400
            if age_days > 7:
                findings.append(Finding(
                    id="PKG-002",
                    category=self.category,
                    severity="LOW",
                    title=f"Package database is {age_days:.0f} days old",
                    description="Stale package metadata means security updates may not be visible.",
                    details={"cache_age_days": round(age_days, 1)}
                ))
        except Exception:
            pass

        return findings


# report display

def render_report(report: AuditReport, verbose: bool = False):
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings = sorted(report.findings, key=lambda f: sev_order.get(f.severity, 5))

    w = 72
    print("\n" + colour("═" * w, C.BOLD))
    print(colour(" SYSAUDIT — Linux Security Audit Report", C.BOLD, C.CYAN))
    print(colour("═" * w, C.BOLD))
    print(f"  Host      : {colour(report.host, C.BOLD)}")
    print(f"  OS        : {report.os_info}")
    print(f"  Kernel    : {report.kernel}")
    print(f"  Timestamp : {report.audit_time}")
    print(colour("─" * w, C.DIM))

    #summary
    s = report.summary
    print(f"\n  {'CRITICAL':<10} {colour(str(s.get('CRITICAL',0)), C.BOLD, C.RED)}")
    print(f"  {'HIGH':<10} {colour(str(s.get('HIGH',0)), C.RED)}")
    print(f"  {'MEDIUM':<10} {colour(str(s.get('MEDIUM',0)), C.YELLOW)}")
    print(f"  {'LOW':<10} {colour(str(s.get('LOW',0)), C.CYAN)}")
    print(f"  {'INFO':<10} {colour(str(s.get('INFO',0)), C.DIM)}")
    print(f"\n  Total findings : {len(findings)}")
    print(colour("─" * w, C.DIM))

    # findings
    for f in findings:
        if not verbose and f.severity == "INFO":
            continue
        sev_str = f"[{f.severity:<8}]"
        print(f"\n{sev_colour(sev_str)} {colour(f.id, C.DIM)} · {colour(f.title, C.BOLD)}")
        print(f"  Category : {f.category}")
        print(f"  {f.description}")
        if verbose and f.details:
            print(f"  {colour('Details:', C.DIM)} {json.dumps(f.details, indent=None)}")

    print("\n" + colour("═" * w, C.BOLD))
    print(colour(" Audit complete. Review CRITICAL and HIGH findings first.", C.BOLD))
    print(colour("═" * w, C.BOLD) + "\n")




def main():
    parser = argparse.ArgumentParser(
        description="SysAudit - Linux Endpoint Security Auditor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="  Example:\n    sudo python3 sysaudit.py --output report.json --verbose"
    )
    parser.add_argument("--output", "-o", help="Save JSON report to this file")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show INFO-level findings and extra details")
    parser.add_argument("--json-only", action="store_true", help="Only output JSON (for pipeline use)")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print(colour("[!] Some checks require root. Run with sudo for full coverage.", C.YELLOW))

    checkers = [
        KernelChecker(),
        NetworkChecker(),
        FilePermChecker(),
        UserChecker(),
        ServiceChecker(),
        PackageChecker(),
    ]

    all_findings: List[Finding] = []
    if not args.json_only:
        print(colour("\n[*] Running security checks...", C.CYAN))

    for checker in checkers:
        if not args.json_only:
            print(f"    {colour('✓', C.GREEN)} {checker.category}")
        findings = checker.run()
        all_findings.extend(findings)


    summary = {}
    for f in all_findings:
        summary[f.severity] = summary.get(f.severity, 0) + 1


    report = AuditReport(
        host=socket.gethostname(),
        os_info=f"{platform.system()} {platform.version()[:60]}",
        kernel=platform.release(),
        audit_time=datetime.now().isoformat(timespec="seconds"),
        findings=all_findings,
        summary=summary,
    )

    if not args.json_only:
        render_report(report, verbose=args.verbose)

    # JSON output
    report_dict = asdict(report)
    if args.json_only:
        print(json.dumps(report_dict, indent=2))
    elif args.output:
        with open(args.output, "w") as fh:
            json.dump(report_dict, fh, indent=2)
        print(colour(f"[+] JSON report saved to: {args.output}", C.GREEN))


if __name__ == "__main__":
    main()
