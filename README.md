# ⬡ NetScanX

> **Authorised network scanning only.** Scanning targets without explicit permission is illegal in most jurisdictions.

A powerful, beginner-friendly GUI port scanner built on top of **Nmap** and **Python's tkinter** — with risk ratings, export, scan history, and dark/light mode.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey?style=flat-square)

---

## Features

| Category | Feature |
|---|---|
| **Scanning** | Single host, domain, and CIDR range scanning |
| | Custom port range (e.g. `22`, `80-443`, `22,80,443`) |
| | 14 Nmap scan modes (TCP SYN, UDP, Intense, OS detection…) |
| | TCP and UDP protocol support |
| | Service and version detection |
| | OS detection and traceroute |
| | Script scan (NSE) support |
| **Results** | Clean table-based scan results |
| | Risk rating (High / Medium / Low) for 30+ common ports |
| | Per-port security recommendations |
| | Scan summary dashboard (open, filtered, high-risk, time) |
| | Raw Nmap output viewer |
| | Live Nmap command preview |
| **History** | Scan history stored in **SQLite** and **JSON** |
| | Load and re-view any previous scan |
| | Side-by-side diff comparison between two scans |
| **Export** | TXT, CSV, JSON, and HTML report formats |
| **UX** | Dark / light theme toggle |
| | Background scanning (non-blocking GUI) |
| | Input validation and error handling |
| | Legal / ethical confirmation prompt before every scan |

---

## Screenshots

> *(Add screenshots here after first run)*

---

## Requirements

- Python 3.8+
- [Nmap](https://nmap.org/download.html) installed on your system
- `python-nmap` Python library

```bash
pip install python-nmap
```

> **Note:** Some scan types (TCP SYN, OS detection) require **root/administrator privileges**.  
> Run with `sudo python NetScanX.py` on Linux/macOS, or as Administrator on Windows.

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/NetScanX.git
cd NetScanX

# 2. Install the Python dependency
pip install python-nmap

# 3. Run
python NetScanX.py
```

---

## Usage

1. Enter a **target** — IP address, hostname, or CIDR range (e.g. `192.168.1.0/24`)
2. Set a **port range** (e.g. `1-1024`)
3. Choose a **scan type** from the dropdown
4. Preview the exact **Nmap command** that will run
5. Click **▶ Scan** and confirm the ethical-use prompt
6. View results in the **Results** tab with colour-coded risk ratings
7. Read automatic **Recommendations** for exposed services
8. **Export** the report in TXT / CSV / JSON / HTML
9. Use **Compare** to diff the current scan against a saved baseline

---

## Scan history

Scans are automatically saved to two files in the working directory:

| File | Format | Purpose |
|---|---|---|
| `netscanx_history.db` | SQLite | Structured query, fast lookup |
| `netscanx_history.json` | JSON | Human-readable, portable |

---

## Ethical & legal notice

This tool is intended for:
- Network administrators auditing their own infrastructure
- Penetration testers with written authorisation
- Security students in lab environments

**Do not scan systems you do not own or have written permission to test.**

---

## License

MIT — see [LICENSE](LICENSE)

---

## Contributing

Pull requests welcome. Please open an issue first for major changes.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Commit your changes (`git commit -m 'Add my feature'`)
4. Push and open a Pull Request
