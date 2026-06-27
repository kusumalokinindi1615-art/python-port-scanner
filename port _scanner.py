# ─────────────────────────────────────────────────────────
# Port Scanner — Entry Level Cybersecurity Project
# Author : [Your Name]
# Purpose: Scans a target host for open TCP ports (1–1024)
#          and saves a report to scan_report.txt
# ─────────────────────────────────────────────────────────

import socket
import datetime
import sys

# ── Known port → service name mapping ──────────────────
PORT_SERVICES = {
    21:  "FTP (File Transfer)",
    22:  "SSH (Secure Shell)",
    23:  "Telnet (Unencrypted remote)",
    25:  "SMTP (Email sending)",
    53:  "DNS (Domain Name System)",
    80:  "HTTP (Unsecure website)",
    110: "POP3 (Email receiving)",
    143: "IMAP (Email access)",
    443: "HTTPS (Secure website)",
    3306:"MySQL (Database)",
    3389:"RDP (Remote Desktop)",
    8080:"HTTP-Alt (Dev server)",
}

def get_service_name(port):
    """Return service name for a port, or 'Unknown Service' if not in our list."""
    return PORT_SERVICES.get(port, "Unknown Service")

def scan_port(host, port):
    """
    Try to connect to host:port using TCP.
    Returns True if port is open, False if closed/unreachable.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception:
        return False

def resolve_host(target):
    """
    Convert a hostname (e.g. 'localhost') to an IP address.
    Returns the IP string, or None if it can't be resolved.
    """
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        return None

def run_scan(target, start_port=1, end_port=1024):
    """
    Main scanning function.
    Scans ports from start_port to end_port on the given target.
    Prints results to screen and saves them to scan_report.txt
    """
    ip = resolve_host(target)
    if not ip:
        print(f"[ERROR] Cannot resolve host: {target}")
        sys.exit(1)

    scan_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("\n" + "="*55)
    print(f"  PORT SCANNER — Cybersecurity Project")
    print(f"  Target  : {target} ({ip})")
    print(f"  Ports   : {start_port} to {end_port}")
    print(f"  Started : {scan_time}")
    print("="*55 + "\n")

    open_ports = []

    for port in range(start_port, end_port + 1):
        print(f"  Scanning port {port}...", end="\r")
        is_open = scan_port(ip, port)
        if is_open:
            service = get_service_name(port)
            open_ports.append((port, service))
            print(f"  [OPEN]  Port {port:5} — {service}")

    end_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("\n" + "-"*55)
    print(f"  Scan complete at {end_time}")
    print(f"  {len(open_ports)} open port(s) found.")
    print("-"*55 + "\n")

    save_report(target, ip, scan_time, end_time, open_ports, start_port, end_port)

def save_report(target, ip, start_time, end_time, open_ports, sp, ep):
    """Write all findings to a text file called scan_report.txt"""
    filename = "scan_report.txt"
    with open(filename, "w") as f:
        f.write("PORT SCAN REPORT\n")
        f.write("="*50 + "\n")
        f.write(f"Target     : {target}\n")
        f.write(f"IP Address : {ip}\n")
        f.write(f"Port Range : {sp} to {ep}\n")
        f.write(f"Scan Start : {start_time}\n")
        f.write(f"Scan End   : {end_time}\n")
        f.write("="*50 + "\n\n")
        if open_ports:
            f.write("OPEN PORTS FOUND:\n")
            f.write("-"*50 + "\n")
            for port, service in open_ports:
                f.write(f"  Port {port:5} OPEN  — {service}\n")
        else:
            f.write("No open ports found in the scanned range.\n")
        f.write("\n--- Security Note ---\n")
        f.write("Open ports are potential entry points. Review each.\n")
    print(f"  [✔] Report saved to: {filename}\n")

# ── Entry Point ────────────────────────────────────────
if __name__ == "__main__":
    print("\nPort Scanner — Cybersecurity Project")
    print("Press Ctrl+C at any time to stop.\n")
    target = input("Enter target (press Enter for localhost): ").strip()
    if not target:
        target = "localhost"
    try:
        run_scan(target)
    except KeyboardInterrupt:
        print("\n\n[!] Scan stopped by user.")
        sys.exit(0)