
# LAN Scanner — Device, Open-Port & Default-Credential Checker

A small Python tool that scans your local network, lists the devices it
finds, flags open ports commonly seen on routers/cameras/NVRs, and checks
whether any of them are still using well-known **default** credentials.

Built as a portfolio project for home-lab / network-security practice.

## ⚠️ Legal notice — read this first

**Only run this against networks you own or have explicit written
permission to test.** Scanning a network without authorization can be
illegal (for example, under Malaysia's Computer Crimes Act 1997, the US
Computer Fraud and Abuse Act, or the UK Computer Misuse Act, depending on
where you and the network are). This tool requires you to pass
`--i-have-permission` before it will run, as a reminder — that flag is
not a legal shield, it's just a speed bump to make you stop and check.

Good places to run this safely:
- Your own home network.
- A lab network you built yourself (e.g. in VMware/VirtualBox).
- A client or employer's network, with their written sign-off.

## What it does

1. **Discovers live hosts** on your subnet with a ping sweep.
2. **Scans each host** for a short list of ports commonly left open on
   routers, IP cameras, DVRs/NVRs, and similar devices (HTTP admin
   panels, RTSP, Telnet, SMB, and a few vendor-specific ports like
   Dahua's 37777).
3. **Checks default credentials** — for any host with an open web-admin
   or Telnet port, it tries a short, fixed list of well-known default
   logins (`admin/admin`, `admin/password`, etc.). It stops at the first
   match and never brute-forces beyond that list.
4. **Prints a plain-language report**, and can export to JSON or CSV.

## What it deliberately does *not* do

- No password brute-forcing beyond the fixed default-credential list.
- No exploitation of vulnerabilities — it only reports exposure.
- No changes to any device it scans.

## Known limitation

The automated credential check only tests HTTP **Basic/Digest** auth and
Telnet. Most consumer routers and printers use a custom HTML login form
instead, which this script does not currently test. On a real scan,
"no default creds found" means "none found using these two methods" —
not a guarantee the device's web login is secure. Manually checking the
web admin page is still worthwhile even when the scanner reports clean.

## Requirements

- Python 3.8+
- `requests` (optional — only needed for the HTTP credential checks;
  Telnet checks and port scanning work without it)

```bash
pip install -r requirements.txt --break-system-packages
```

## Usage

```bash
# Auto-detect your subnet and scan it
python3 lan_scanner.py --i-have-permission

# Scan a specific subnet
python3 lan_scanner.py --subnet 192.168.1.0/24 --i-have-permission

# Skip the default-credential checks, just list devices and ports
python3 lan_scanner.py --no-creds --i-have-permission

# Save results
python3 lan_scanner.py --json results.json --i-have-permission
python3 lan_scanner.py --csv results.csv --i-have-permission
```

## Why this is a decent portfolio piece

- It touches networking (ping sweep, port scanning), web (HTTP auth),
  and a bit of protocol-level work (Telnet) — a good spread for an
  entry-level security/networking CV.
- It's directly relevant if your background includes CCTV, NVR, or
  router installation work — this is the "security audit" version of
  that same hands-on field experience.
- It's safe to demo: run it on your own home lab, screenshot the
  report, and talk through it in an interview.

## Suggested next steps (if you want to extend it)

- Add banner grabbing to identify device make/model more precisely.
- Add support for testing common router HTML login forms, not just
  HTTP Basic/Digest auth — this would close the main gap noted above.
- Add a `--quiet` host-discovery mode using ARP instead of ICMP ping.
- Turn the findings into an auto-generated PDF report.

## License

Use and modify freely for your own learning and portfolio. No warranty —
you're responsible for how and where you run it.

# lan-security-scanner
Python tool to discover LAN devices, scan common router/camera/NVR ports, and flag default credentials — home-network security auditing project
