#!/usr/bin/env python3
"""
lan_scanner.py — Discover devices on your local network, flag open ports,
and check for a short list of well-known default credentials on
cameras/routers/NVRs.

LEGAL / ETHICAL NOTICE
-----------------------
Only run this against networks you own or have explicit written
permission to test. Unauthorized scanning of networks you do not control
may be illegal in your country (e.g. under Malaysia's Computer Crimes
Act 1997, or equivalent laws elsewhere). This tool is for learning,
portfolio work, and securing your own devices — not for attacking
anyone else's network.
"""

import argparse
import concurrent.futures
import csv
import ipaddress
import json
import socket
import subprocess
import sys
import time
from datetime import datetime

try:
    import requests
    from requests.auth import HTTPBasicAuth, HTTPDigestAuth
    HAVE_REQUESTS = True
except ImportError:
    HAVE_REQUESTS = False

PORTS_TO_CHECK = {
    21: "FTP", 22: "SSH", 23: "Telnet", 80: "HTTP (web admin)",
    443: "HTTPS (web admin)", 554: "RTSP (camera stream)",
    445: "SMB (file sharing)", 8000: "HTTP-alt (common on DVR/NVR)",
    8080: "HTTP-alt (common on routers/cameras)",
    8081: "HTTP-alt (common on IP cameras)", 8443: "HTTPS-alt",
    9000: "HTTP-alt (common on NVRs)",
    37777: "Dahua DVR/NVR proprietary port",
    34567: "Hikvision-clone DVR proprietary port",
}

DEFAULT_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "12345"),
    ("admin", "123456"), ("admin", ""), ("root", "root"),
    ("root", "admin"), ("root", ""), ("user", "user"),
]

HTTP_PORTS = {80, 443, 8000, 8080, 8081, 8443, 9000}
TELNET_PORTS = {23}
CONNECT_TIMEOUT = 0.6
HTTP_TIMEOUT = 3


def get_local_subnet():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        network = ipaddress.ip_network(local_ip + "/24", strict=False)
        return str(network)
    except Exception:
        return None


def ping_host(ip):
    param = "-n" if sys.platform.startswith("win") else "-c"
    timeout_param = "-w" if sys.platform.startswith("win") else "-W"
    timeout_val = "500" if sys.platform.startswith("win") else "1"
    cmd = ["ping", param, "1", timeout_param, timeout_val, str(ip)]
    try:
        result = subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2
        )
        return result.returncode == 0
    except Exception:
        return False


def discover_hosts(subnet, max_workers=100):
    network = ipaddress.ip_network(subnet, strict=False)
    hosts = [str(h) for h in network.hosts()]
    live = []
    print(f"[*] Sweeping {len(hosts)} addresses in {subnet} ...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(ping_host, h): h for h in hosts}
        for future in concurrent.futures.as_completed(futures):
            ip = futures[future]
            try:
                if future.result():
                    live.append(ip)
            except Exception:
                pass
    live.sort(key=lambda x: ipaddress.ip_address(x))
    return live


def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def scan_port(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(CONNECT_TIMEOUT)
            result = s.connect_ex((ip, port))
            return result == 0
    except Exception:
        return False


def scan_host_ports(ip, ports=PORTS_TO_CHECK, max_workers=20):
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(scan_port, ip, p): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            port = futures[future]
            try:
                if future.result():
                    open_ports.append(port)
            except Exception:
                pass
    open_ports.sort()
    return open_ports


def check_http_default_creds(ip, port):
    if not HAVE_REQUESTS:
        return None
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{ip}:{port}/"
    try:
        r = requests.get(url, timeout=HTTP_TIMEOUT, verify=False)
    except Exception:
        return None

    if r.status_code != 401:
        return None

    for user, pwd in DEFAULT_CREDS:
        for auth_cls in (HTTPBasicAuth, HTTPDigestAuth):
            try:
                resp = requests.get(
                    url, timeout=HTTP_TIMEOUT, verify=False,
                    auth=auth_cls(user, pwd),
                )
                if resp.status_code != 401:
                    return {"username": user, "password": pwd, "method": auth_cls.__name__}
            except Exception:
                continue
    return None


def check_telnet_default_creds(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(CONNECT_TIMEOUT + 1)
            s.connect((ip, port))
            banner = s.recv(512).decode(errors="ignore").lower()
            if "login" not in banner and "username" not in banner:
                return None
            for user, pwd in DEFAULT_CREDS:
                try:
                    s.sendall((user + "\r\n").encode())
                    time.sleep(0.3)
                    s.recv(512)
                    s.sendall((pwd + "\r\n").encode())
                    time.sleep(0.3)
                    reply = s.recv(512).decode(errors="ignore").lower()
                    if "incorrect" not in reply and "fail" not in reply and reply.strip():
                        return {"username": user, "password": pwd, "method": "telnet"}
                except Exception:
                    break
            return None
    except Exception:
        return None


def check_default_creds(ip, open_ports):
    findings = []
    for port in open_ports:
        if port in HTTP_PORTS:
            result = check_http_default_creds(ip, port)
            if result:
                result["port"] = port
                findings.append(result)
        elif port in TELNET_PORTS:
            result = check_telnet_default_creds(ip, port)
            if result:
                result["port"] = port
                findings.append(result)
    return findings


def scan_network(subnet, do_creds=True):
    live_hosts = discover_hosts(subnet)
    print(f"[*] Found {len(live_hosts)} live host(s).\n")

    results = []
    for ip in live_hosts:
        print(f"[*] Scanning {ip} ...")
        hostname = resolve_hostname(ip)
        open_ports = scan_host_ports(ip)
        entry = {
            "ip": ip,
            "hostname": hostname,
            "open_ports": [
                {"port": p, "service": PORTS_TO_CHECK.get(p, "unknown")}
                for p in open_ports
            ],
            "default_creds_found": [],
        }
        if do_creds and open_ports:
            creds_relevant = [p for p in open_ports if p in HTTP_PORTS or p in TELNET_PORTS]
            if creds_relevant:
                entry["default_creds_found"] = check_default_creds(ip, creds_relevant)
        results.append(entry)
    return results


def print_report(results):
    print("\n" + "=" * 70)
    print("LAN SCAN REPORT —", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    print("=" * 70)
    if not results:
        print("No live hosts found.")
        return

    for entry in results:
        label = entry["hostname"] or "(no hostname)"
        print(f"\nHost: {entry['ip']}  [{label}]")
        if not entry["open_ports"]:
            print("  Open ports: none found in the checked list")
        else:
            for p in entry["open_ports"]:
                print(f"  Open port {p['port']:<6} -> {p['service']}")
        if entry["default_creds_found"]:
            for c in entry["default_creds_found"]:
                print(
                    f"  !! DEFAULT CREDENTIALS WORKED on port {c['port']} "
                    f"-> {c['username']}:{c['password'] or '(blank)'} ({c['method']})"
                )

    flagged = [e for e in results if e["default_creds_found"]]
    print("\n" + "-" * 70)
    print(f"Hosts scanned: {len(results)}")
    print(f"Hosts with default credentials still active: {len(flagged)}")
    if flagged:
        print("Change these passwords immediately — this is the single")
        print("biggest, easiest fix you can make to your network security.")
    print("-" * 70)


def save_json(results, path):
    with open(path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"[*] Saved JSON report to {path}")


def save_csv(results, path):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "hostname", "open_port", "service", "default_creds"])
        for entry in results:
            creds_summary = "; ".join(
                f"{c['username']}:{c['password'] or '(blank)'} on port {c['port']}"
                for c in entry["default_creds_found"]
            )
            if entry["open_ports"]:
                for p in entry["open_ports"]:
                    writer.writerow(
                        [entry["ip"], entry["hostname"] or "", p["port"], p["service"], creds_summary]
                    )
            else:
                writer.writerow([entry["ip"], entry["hostname"] or "", "", "", creds_summary])
    print(f"[*] Saved CSV report to {path}")


def main():
    parser = argparse.ArgumentParser(
        description="Scan your LAN for devices, open ports, and default credentials. "
                    "Only use on networks you own or have permission to test."
    )
    parser.add_argument(
        "--subnet", help="Subnet to scan, e.g. 192.168.1.0/24. Auto-detected if omitted."
    )
    parser.add_argument(
        "--no-creds", action="store_true", help="Skip default-credential checks."
    )
    parser.add_argument("--json", metavar="PATH", help="Save results as JSON to PATH.")
    parser.add_argument("--csv", metavar="PATH", help="Save results as CSV to PATH.")
    parser.add_argument(
        "--i-have-permission", action="store_true",
        help="Confirm you own this network or have written permission to scan it."
    )
    args = parser.parse_args()

    if not args.i_have_permission:
        print(
            "Refusing to run: pass --i-have-permission to confirm you own this\n"
            "network or have explicit written permission to scan it. Unauthorized\n"
            "scanning may be illegal where you live."
        )
        sys.exit(1)

    subnet = args.subnet or get_local_subnet()
    if not subnet:
        print("Could not auto-detect your subnet. Pass one with --subnet 192.168.1.0/24")
        sys.exit(1)

    if not HAVE_REQUESTS and not args.no_creds:
        print(
            "[!] 'requests' not installed — HTTP default-credential checks will be "
            "skipped. Telnet checks will still run. Install with:\n"
            "    pip install requests --break-system-packages\n"
        )

    results = scan_network(subnet, do_creds=not args.no_creds)
    print_report(results)

    if args.json:
        save_json(results, args.json)
    if args.csv:
        save_csv(results, args.csv)


if __name__ == "__main__":
    main()
