# SysAudit — Linux Endpoint Security Auditor

SysAudit is a lightweight, zero-dependency Python script designed to perform automated security configuration checks on Linux endpoints. It acts like a digital security guard, scanning your system for misconfigurations, weak file permissions, exposed network ports, and missing security updates, then generating a structured report.

## Features

*   **Zero Dependencies:** Runs entirely on native Python built-in libraries. No need to install third-party packages.
*   **Low Footprint:** Interrogates the system by reading virtual file systems (`/proc`) directly rather than spawning heavy system processes.
*   **Structured Output:** Generates clean, color-coded terminal readouts for humans or structured JSON files for automated tooling.

---

## What It Checks (Core Modules)

The tool divides its walkthrough into 5 basic security zones:

### 1. Identity & Access Checks (`UserChecker`)
*   Scans the user roster (`/etc/passwd`) to ensure no secret backdoor accounts have been granted administrative master privileges (`UID 0`).
*   Checks for high-risk accounts configured with completely blank passwords.
*   Flags dangerous administrative bypass rules (`NOPASSWD`) inside the sudoers configuration.

### 2. Lock & Key Checks (`FilePermChecker`)
*   Audits critical system files (like `/etc/shadow` and SSH configurations) to ensure their access permissions aren't left wide open.
*   Scans for unexpected `SUID` binaries—special programs that run with administrative privileges and could be abused to take over the machine.

### 3. Network Windows (`NetworkChecker`)
*   Parses the internal Linux network tables to identify which "windows" (ports) are open and listening to the outside world.
*   Alerts on dangerous, unencrypted legacy protocols (like Telnet or FTP) or exposed database engines.

### 4. System Memory & Diary Protection (`KernelChecker`)
*   Verifies that **ASLR** (Address Space Layout Randomization) is fully enabled to scramble system memory layouts and stop memory attacks.
*   Ensures the system kernel log diary (`dmesg`) and kernel pointers (`kptr`) are hidden from unprivileged local users.

### 5. Patch Deficits (`PackageChecker`)
*   Simulates an update manager query to calculate exactly how many urgent security updates the operating system is currently missing.
*   Warns you if the local package cache is stale, which would blind the system to newly discovered vulnerabilities.

---

## Getting Started

### Prerequisites
*   Linux Operating System (Ubuntu/Debian-based distributions preferred for package checks).
*   Python 3.9 or higher.
*   Root privileges (`sudo`) to read protected security files.

### Usage

1. **Make the script executable:**
   ```bash
   chmod +x sysaudit.py
   ```
2. **Run a basic audit:**
    ```bash
    sudo ./sysaudit.py
    ```
3. **Run a detailed audit (includes extra diagnostic details and information notes):**
   ```bash
   sudo ./sysaudit.py --verbose
   ```
4. **Save the results to a structured JSON file for tracking:**
    ```bash
    sudo ./sysaudit.py --output report.json
    ```

---

## Report Scoreboard

Findings are automatically categorized into five easy-to-read severity buckets:
1. **CRITICAL:** Immediate threats.
2. **HIGH:** Serious configuration gaps.
3. **MEDIUM:** Minor security deviations.
4. **LOW:** Items to be aware of.