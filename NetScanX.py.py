"""
NetScanX v1.1.0 — Cyber Dark GUI Edition v3 - Strong Glow
Advanced Network Port Scanner

Requires:
    pip install python-nmap

Also install Nmap separately and add it to PATH:
    https://nmap.org/download.html

Run PowerShell as Administrator for SYN/OS scans.
Only scan systems you own or have written permission to test.
"""

import tkinter as tk
from tkinter import messagebox, filedialog
import threading
import sqlite3
import json
import csv
import os
import datetime
import re
import math

try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False

# ─────────────────────────────────────────────────────────────────────────────
# App constants
# ─────────────────────────────────────────────────────────────────────────────

APP_NAME = "NetScanX"
APP_VERSION = "1.1.0"
DB_FILE = "netscanx_history.db"
JSON_FILE = "netscanx_history.json"

SCAN_TYPES = {
    "TCP SYN (-sS)": "-sS",
    "TCP Connect (-sT)": "-sT",
    "TCP ACK (-sA)": "-sA",
    "TCP Window (-sW)": "-sW",
    "TCP Null (-sN)": "-sN",
    "TCP FIN (-sF)": "-sF",
    "TCP Xmas (-sX)": "-sX",
    "UDP (-sU)": "-sU",
    "Intense (-A)": "-A",
    "Intense + Scripts": "-A -sV -sC",
    "Version Detection (-sV)": "-sV",
    "OS Detection (-O)": "-O",
    "Script Scan (-sC)": "-sC",
    "Traceroute": "--traceroute",
}

PORT_RISK = {
    21: ("High", "FTP — plaintext credentials. Replace with SFTP/FTPS."),
    22: ("Low", "SSH — use key-based auth, disable root login, use fail2ban."),
    23: ("High", "Telnet — plaintext. Disable immediately; use SSH."),
    25: ("Medium", "SMTP — restrict relay. Set SPF/DKIM/DMARC records."),
    53: ("Medium", "DNS — restrict zone transfers. Consider DNSSEC."),
    80: ("Medium", "HTTP — redirect all traffic to HTTPS (443)."),
    110: ("Medium", "POP3 — use POP3S on port 995 over TLS only."),
    111: ("High", "RPC portmapper — block at firewall; not internet-facing."),
    135: ("High", "MS-RPC — restrict to internal network only."),
    139: ("High", "NetBIOS — disable if not needed; block externally."),
    143: ("Medium", "IMAP — use IMAPS (993) over TLS instead."),
    443: ("Low", "HTTPS — verify TLS cert is valid and not expired."),
    445: ("High", "SMB — never expose publicly. Patch EternalBlue (MS17-010)."),
    512: ("High", "RSH — unauthenticated remote shell. Disable immediately."),
    513: ("High", "Rlogin — plaintext remote login. Disable; use SSH."),
    873: ("Medium", "Rsync — restrict with auth and ACLs."),
    1433: ("High", "MSSQL — not internet-facing. Use VPN for remote access."),
    1521: ("High", "Oracle DB — restrict to internal; enforce strong auth."),
    2049: ("High", "NFS — block externally; enforce Kerberos auth."),
    3306: ("Medium", "MySQL — bind to localhost or VPN; never expose publicly."),
    3389: ("High", "RDP — high brute-force target. Use VPN; enable NLA."),
    5432: ("Medium", "PostgreSQL — restrict with pg_hba.conf; avoid public exposure."),
    5900: ("High", "VNC — plaintext by default. Tunnel through VPN."),
    6379: ("High", "Redis — no auth by default. Bind to 127.0.0.1; add requirepass."),
    8080: ("Medium", "HTTP-alt — ensure no admin/dev interfaces are exposed."),
    8443: ("Low", "HTTPS-alt — verify TLS config and certificate."),
    27017: ("High", "MongoDB — no auth by default. Enable auth; never expose publicly."),
}

T = {
    "app_bg": "#050b0f",
    "nav_bg": "#071015",
    "panel": "#0c151c",
    "panel2": "#101c24",
    "panel3": "#121f29",
    "line": "#1d313b",
    "line2": "#233844",
    "fg": "#e6edf3",
    "fg2": "#a6b2bd",
    "muted": "#65727e",
    "green": "#54f25d",
    "green2": "#26bf3c",
    "blue": "#32a8ff",
    "yellow": "#ffc61a",
    "red": "#ff4242",
    "purple": "#b35cff",
    "entry": "#0f1b23",
    "entry2": "#162633",
    "white": "#ffffff",
}

RISK_COLOURS = {
    "High": T["red"],
    "Medium": T["yellow"],
    "Low": T["green"],
    "Info": T["blue"],
}

# ─────────────────────────────────────────────────────────────────────────────
# Database + JSON history helpers
# ─────────────────────────────────────────────────────────────────────────────

def db_init():
    c = sqlite3.connect(DB_FILE)
    c.execute("""CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        target TEXT,
        ports TEXT,
        scan_type TEXT,
        results TEXT
    )""")
    c.commit()
    c.close()


def db_save(ts, target, ports, stype, rjson):
    c = sqlite3.connect(DB_FILE)
    c.execute(
        "INSERT INTO scans(timestamp,target,ports,scan_type,results) VALUES(?,?,?,?,?)",
        (ts, target, ports, stype, rjson),
    )
    c.commit()
    c.close()


def db_load_all(limit=100):
    c = sqlite3.connect(DB_FILE)
    rows = c.execute(
        "SELECT id,timestamp,target,ports,scan_type,results FROM scans ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    c.close()
    return rows


def json_save(ts, target, ports, stype, results):
    data = []
    if os.path.exists(JSON_FILE):
        try:
            with open(JSON_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = []
    data.insert(0, {"timestamp": ts, "target": target, "ports": ports, "scan_type": stype, "results": results})
    with open(JSON_FILE, "w", encoding="utf-8") as f:
        json.dump(data[:200], f, indent=2)

# ─────────────────────────────────────────────────────────────────────────────
# Validation + risk helpers
# ─────────────────────────────────────────────────────────────────────────────

def validate_target(t):
    t = t.strip()
    if not t:
        return False, "Target cannot be empty."
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$", t):
        parts = t.split("/")[0].split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            return True, ""
    if re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-\.]{0,253}[a-zA-Z0-9])?$", t):
        return True, ""
    return False, f"'{t}' is not a valid IP, CIDR, or hostname."


def validate_ports(p):
    p = p.strip()
    if not p:
        return False, "Port range cannot be empty."
    if not re.match(r"^(\d+(-\d+)?)(,\d+(-\d+)?)*$", p):
        return False, "Invalid ports. Use e.g. 22 or 80-443 or 22,80,443"
    for chunk in p.split(","):
        if "-" in chunk:
            a, b = [int(x) for x in chunk.split("-", 1)]
            if a > b or a < 1 or b > 65535:
                return False, "Port ranges must be between 1 and 65535, e.g. 1-1024."
        else:
            n = int(chunk)
            if n < 1 or n > 65535:
                return False, "Ports must be between 1 and 65535."
    return True, ""


def get_risk(port):
    try:
        return PORT_RISK.get(int(port), ("Info", "No specific risk data for this port."))
    except Exception:
        return "Info", "No specific risk data for this port."

# ─────────────────────────────────────────────────────────────────────────────
# UI helper widgets
# ─────────────────────────────────────────────────────────────────────────────

class HoverButton(tk.Button):
    def __init__(self, master, hover_bg=None, normal_bg=None, **kwargs):
        self.normal_bg = normal_bg or kwargs.get("bg", T["panel2"])
        self.hover_bg = hover_bg or T["panel3"]
        super().__init__(master, **kwargs)
        self.configure(
            bg=self.normal_bg,
            activebackground=self.hover_bg,
            relief="flat",
            bd=0,
            cursor="hand2",
        )
        self.bind("<Enter>", self._hover_on)
        self.bind("<Leave>", self._hover_off)

    def _hover_on(self, _event=None):
        if str(self.cget("state")) != "disabled":
            self.configure(bg=self.hover_bg)

    def _hover_off(self, _event=None):
        self.configure(bg=self.normal_bg)

    def set_colours(self, normal_bg, hover_bg=None):
        self.normal_bg = normal_bg
        self.hover_bg = hover_bg or normal_bg
        self.configure(bg=normal_bg, activebackground=self.hover_bg)


class MetricCard(tk.Frame):
    """Dashboard metric card with a visible neon-style glow.

    Tkinter does not support real CSS blur/shadow, so the glow is created with
    layered canvas strokes and coloured borders. This version is intentionally
    stronger than v2 so the glow is visible on Windows screens.
    """
    def __init__(self, master, title, icon, colour, value_font=("Segoe UI", 21, "bold")):
        super().__init__(
            master,
            bg=T["panel"],
            highlightbackground=colour,
            highlightcolor=colour,
            highlightthickness=2,
            bd=0,
        )
        self.title = title
        self.icon = icon
        self.colour = colour
        self.value_font = value_font
        self.value_var = tk.StringVar(value="—")
        self.status_var = tk.StringVar(value="")

        self.columnconfigure(1, weight=1)
        self.rowconfigure(1, weight=1)

        # Strong neon top line + small side strip. This is the part that makes
        # the card look close to the mockup instead of plain/flat.
        self.accent = tk.Canvas(self, height=5, bg=T["panel"], highlightthickness=0)
        self.accent.grid(row=0, column=0, columnspan=3, sticky="ew")
        self.accent.bind("<Configure>", self._draw_card_accent)

        self.side_glow = tk.Frame(self, bg=colour, width=4)
        self.side_glow.grid(row=1, column=0, rowspan=3, sticky="nsw")

        self.icon_canvas = tk.Canvas(self, width=66, height=66, bg=T["panel"], highlightthickness=0)
        self.icon_canvas.grid(row=1, column=0, rowspan=2, padx=(16, 10), pady=(12, 2), sticky="n")
        self._draw_icon_glow()

        tk.Label(self, text=title.upper(), bg=T["panel"], fg=T["fg2"], font=("Segoe UI", 9, "bold")).grid(
            row=1, column=1, sticky="sw", pady=(13, 0)
        )
        self.value_label = tk.Label(
            self,
            textvariable=self.value_var,
            bg=T["panel"],
            fg=T["fg"],
            font=value_font,
            anchor="w",
        )
        self.value_label.grid(row=2, column=1, sticky="nw")
        self.status_label = tk.Label(
            self,
            textvariable=self.status_var,
            bg=T["panel"],
            fg=colour,
            font=("Segoe UI", 9, "bold"),
        )
        self.status_label.grid(row=2, column=2, sticky="nw", padx=(2, 10), pady=(8, 0))

        self.spark = tk.Canvas(self, height=36, bg=T["panel"], highlightthickness=0)
        self.spark.grid(row=3, column=0, columnspan=3, sticky="ew", padx=18, pady=(0, 12))
        self.series = [2, 3, 3, 4, 4, 5, 5, 4, 5, 6, 7, 8]
        self.bind("<Configure>", lambda _e: self.draw_sparkline())

    def _soft(self, hex_colour):
        mapping = {
            T["green"]: "#134f20",
            T["blue"]: "#0b4675",
            T["yellow"]: "#604807",
            T["red"]: "#5a171b",
            T["purple"]: "#411169",
        }
        return mapping.get(hex_colour, T["panel2"])

    def _glow(self, hex_colour):
        mapping = {
            T["green"]: "#0b2f14",
            T["blue"]: "#08283f",
            T["yellow"]: "#352806",
            T["red"]: "#321014",
            T["purple"]: "#2b0b42",
        }
        return mapping.get(hex_colour, T["panel2"])

    def _draw_card_accent(self, event=None):
        self.accent.delete("all")
        w = max(10, self.accent.winfo_width())
        # layered lines = visible neon glow
        self.accent.create_rectangle(0, 0, w, 5, fill=T["panel"], outline="")
        self.accent.create_line(0, 3, w, 3, fill=self._glow(self.colour), width=5)
        self.accent.create_line(0, 2, w, 2, fill=self._soft(self.colour), width=3)
        self.accent.create_line(0, 1, w, 1, fill=self.colour, width=1)

    def _draw_icon_glow(self):
        self.icon_canvas.delete("all")
        # Fake glow using multiple rings. The outer rings are intentionally
        # bright enough to show clearly on normal Windows laptop displays.
        self.icon_canvas.create_oval(2, 2, 64, 64, fill=self._glow(self.colour), outline="")
        self.icon_canvas.create_oval(7, 7, 59, 59, fill=self._soft(self.colour), outline="")
        self.icon_canvas.create_oval(13, 13, 53, 53, fill=self._glow(self.colour), outline=self.colour, width=2)
        self.icon_canvas.create_oval(19, 19, 47, 47, fill=self._soft(self.colour), outline="")
        self.icon_canvas.create_text(33, 33, text=self.icon, fill=self.colour, font=("Segoe UI Symbol", 19, "bold"))

    def set_value(self, value, status="", series=None):
        text = str(value)
        if self.title.lower() == "target" and len(text) > 15:
            text = text[:13] + "…"
        self.value_var.set(text)
        self.status_var.set(status)
        if series:
            self.series = series[-14:]
        self.draw_sparkline()

    def draw_sparkline(self):
        self.spark.delete("all")
        w = max(90, self.spark.winfo_width())
        h = max(32, self.spark.winfo_height())
        data = self.series or [0]
        mn, mx = min(data), max(data)
        if mn == mx:
            mn -= 1
            mx += 1
        pts = []
        for i, val in enumerate(data):
            x = 6 + i * ((w - 12) / max(1, len(data) - 1))
            y = h - 7 - ((val - mn) / (mx - mn)) * (h - 14)
            pts.extend([x, y])
        if len(pts) >= 4:
            # Glow layers under the neon line.
            self.spark.create_line(*pts, fill=self._glow(self.colour), width=10, smooth=True)
            self.spark.create_line(*pts, fill=self._soft(self.colour), width=6, smooth=True)
            self.spark.create_line(*pts, fill=self.colour, width=2, smooth=True)
            # Small bright dots at data points like the preview dashboard.
            xy = list(zip(pts[0::2], pts[1::2]))
            for x, y in xy[-3:]:
                self.spark.create_oval(x-2, y-2, x+2, y+2, fill=self.colour, outline="")


class DonutChart(tk.Canvas):
    def __init__(self, master, width=155, height=155):
        super().__init__(master, width=width, height=height, bg=T["panel"], highlightthickness=0)
        self.data = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}

    def set_data(self, data):
        self.data = data
        self.draw()

    def draw(self):
        self.delete("all")
        total = sum(max(0, v) for v in self.data.values())
        x0, y0, x1, y1 = 18, 18, 137, 137
        if total == 0:
            self.create_oval(x0, y0, x1, y1, outline=T["line2"], width=18)
            self.create_text(78, 78, text="No data", fill=T["muted"], font=("Segoe UI", 9))
            return
        start = 90
        for key in ["High", "Medium", "Low", "Info"]:
            val = max(0, self.data.get(key, 0))
            if val == 0:
                continue
            extent = 359.9 * val / total
            self.create_arc(x0, y0, x1, y1, start=start, extent=-extent, style="arc", width=20, outline=RISK_COLOURS[key])
            start -= extent
        self.create_oval(49, 49, 106, 106, fill=T["panel"], outline=T["panel"])
        self.create_text(78, 74, text=str(total), fill=T["fg"], font=("Segoe UI", 18, "bold"))
        self.create_text(78, 96, text="ports", fill=T["muted"], font=("Segoe UI", 8))

# ─────────────────────────────────────────────────────────────────────────────
# Main application
# ─────────────────────────────────────────────────────────────────────────────

class NetScanX:
    def __init__(self, root):
        self.root = root
        self.root.title(f"{APP_NAME} v{APP_VERSION}")
        self.root.geometry("1420x820")
        self.root.minsize(1180, 690)
        self.root.configure(bg=T["app_bg"])

        self.scanning = False
        self.scan_results = []
        self.history_rows = []
        self.compare_data = None
        self.active_tab = tk.StringVar(value="Results")
        self._prog_active = False
        self._prog_pos = 0

        db_init()
        self._build()
        self._load_history()
        self._reset_metrics()

    # ── Build layout ─────────────────────────────────────────────────────────

    def _build(self):
        self.root.columnconfigure(1, weight=1)
        self.root.rowconfigure(1, weight=1)

        self._build_sidebar()
        self._build_topbar()
        self._build_body()
        self._build_statusbar()

    def _build_sidebar(self):
        self.nav = tk.Frame(self.root, bg=T["nav_bg"], width=172, highlightbackground="#0e1c24", highlightthickness=1)
        self.nav.grid(row=0, column=0, rowspan=3, sticky="nsw")
        self.nav.grid_propagate(False)
        self.nav.rowconfigure(8, weight=1)

        logo = tk.Frame(self.nav, bg=T["nav_bg"])
        logo.grid(row=0, column=0, sticky="ew", padx=14, pady=(18, 18))
        tk.Label(logo, text="◉", bg=T["nav_bg"], fg=T["green"], font=("Segoe UI Symbol", 25, "bold")).pack(side="left")
        tk.Label(logo, text=APP_NAME, bg=T["nav_bg"], fg=T["fg"], font=("Segoe UI", 14, "bold")).pack(side="left", padx=(8, 0))
        tk.Label(logo, text=f"v{APP_VERSION}", bg=T["nav_bg"], fg=T["fg2"], font=("Segoe UI", 8)).pack(side="left", padx=(4, 0), pady=(5, 0))

        self.nav_buttons = {}
        nav_items = [
            ("⌂", "Dashboard", self._nav_dashboard),
            ("⌕", "Scan", self._nav_scan),
            ("◷", "History", self._nav_history),
            ("⇄", "Compare", self._nav_compare),
            ("⚙", "Settings", self._nav_settings),
            ("ⓘ", "About", self._nav_about),
        ]
        for i, (icon, text, cmd) in enumerate(nav_items, start=1):
            b = HoverButton(
                self.nav,
                text=f"  {icon}   {text}",
                anchor="w",
                normal_bg=T["nav_bg"],
                hover_bg="#10231a",
                fg=T["fg2"],
                activeforeground=T["green"],
                font=("Segoe UI", 10),
                command=cmd,
                padx=10,
                pady=10,
            )
            b.grid(row=i, column=0, sticky="ew", padx=14, pady=3)
            self.nav_buttons[text] = b
        self._activate_nav("Dashboard")

        health = tk.Frame(self.nav, bg=T["panel"], highlightbackground=T["line"], highlightthickness=1)
        health.grid(row=9, column=0, sticky="ew", padx=14, pady=(10, 14))
        tk.Label(health, text="🛡", bg=T["panel"], fg=T["green"], font=("Segoe UI Symbol", 20)).grid(row=0, column=0, rowspan=2, padx=(14, 8), pady=10)
        tk.Label(health, text="Ready", bg=T["panel"], fg=T["fg"], font=("Segoe UI", 9, "bold")).grid(row=0, column=1, sticky="w", pady=(11, 0))
        tk.Label(health, text=f"v{APP_VERSION}", bg=T["panel"], fg=T["fg2"], font=("Segoe UI", 8)).grid(row=1, column=1, sticky="w", pady=(0, 11))
        self.ready_dot = tk.Canvas(health, width=14, height=14, bg=T["panel"], highlightthickness=0)
        self.ready_dot.grid(row=0, column=2, rowspan=2, padx=(8, 12))
        self.ready_dot.create_oval(4, 4, 10, 10, fill=T["green"], outline="")

    def _build_topbar(self):
        self.topbar = tk.Frame(self.root, bg=T["app_bg"], height=62)
        self.topbar.grid(row=0, column=1, sticky="ew")
        self.topbar.grid_propagate(False)
        self.topbar.columnconfigure(0, weight=1)
        tk.Label(
            self.topbar,
            text="⚠  For authorised use only — scanning targets without permission is illegal",
            bg=T["app_bg"],
            fg=T["green"],
            font=("Segoe UI", 11),
        ).grid(row=0, column=0, pady=18)
        tk.Label(
            self.topbar,
            text="☾     −    □    × ",
            bg=T["app_bg"],
            fg=T["fg2"],
            font=("Segoe UI Symbol", 14),
        ).grid(row=0, column=1, padx=18, sticky="e")

    def _build_body(self):
        self.body = tk.Frame(self.root, bg=T["app_bg"])
        self.body.grid(row=1, column=1, sticky="nsew", padx=(12, 16), pady=(0, 8))
        self.body.columnconfigure(1, weight=1)
        self.body.rowconfigure(1, weight=1)

        self._build_controls_panel()
        self._build_metrics()
        self._build_workspace()
        self._build_right_panel()

    def _panel(self, master, **grid):
        f = tk.Frame(master, bg=T["panel"], highlightbackground=T["line"], highlightthickness=1)
        f.grid(**grid)
        return f

    # ── Control panel ────────────────────────────────────────────────────────

    def _build_controls_panel(self):
        self.ctrl = self._panel(self.body, row=0, column=0, rowspan=2, sticky="nsew", padx=(0, 12), pady=(0, 0))
        self.ctrl.configure(width=250)
        self.ctrl.grid_propagate(False)
        self.ctrl.columnconfigure(0, weight=1)
        self.ctrl.rowconfigure(13, weight=1)

        self._section(self.ctrl, "TARGET", 0)
        self.lbl_target = self._label(self.ctrl, "Host / IP / CIDR")
        self.lbl_target.grid(row=1, column=0, padx=18, sticky="w")
        self.target_var = tk.StringVar(value="")
        self.target_entry = self._entry(self.ctrl, self.target_var)
        self.target_entry.grid(row=2, column=0, padx=18, pady=(4, 12), sticky="ew", ipady=8)

        self.lbl_port = self._label(self.ctrl, "Port range (e.g. 1-1024, 22,80,443)")
        self.lbl_port.grid(row=3, column=0, padx=18, sticky="w")
        self.port_var = tk.StringVar(value="1-1024")
        self.port_entry = self._entry(self.ctrl, self.port_var)
        self.port_entry.grid(row=4, column=0, padx=18, pady=(4, 12), sticky="ew", ipady=8)

        self.lbl_stype = self._label(self.ctrl, "Scan type")
        self.lbl_stype.grid(row=5, column=0, padx=18, sticky="w")
        self.scan_type_var = tk.StringVar(value=list(SCAN_TYPES.keys())[0])
        self.scan_menu = tk.OptionMenu(self.ctrl, self.scan_type_var, *list(SCAN_TYPES.keys()), command=lambda _v: self._update_cmd())
        self.scan_menu.configure(
            bg=T["entry"], fg=T["fg"], activebackground=T["entry2"], activeforeground=T["fg"],
            highlightbackground=T["line2"], highlightcolor=T["green"], highlightthickness=1,
            relief="flat", bd=0, font=("Segoe UI", 10), anchor="w", cursor="hand2"
        )
        self.scan_menu["menu"].configure(bg=T["entry"], fg=T["fg"], activebackground=T["green"], activeforeground="#06100a")
        self.scan_menu.grid(row=6, column=0, padx=18, pady=(4, 14), sticky="ew", ipady=4)

        btns = tk.Frame(self.ctrl, bg=T["panel"])
        btns.grid(row=7, column=0, padx=18, sticky="ew")
        btns.columnconfigure(0, weight=1)
        btns.columnconfigure(1, weight=1)
        self.scan_btn = HoverButton(
            btns, text="▶  Start Scan", normal_bg="#35c844", hover_bg="#4bf45d",
            fg="#06100a", activeforeground="#06100a", font=("Segoe UI", 10, "bold"), command=self._start_scan, pady=9
        )
        self.scan_btn.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.stop_btn = HoverButton(
            btns, text="■  Stop", normal_bg=T["panel3"], hover_bg="#26333d",
            fg=T["muted"], activeforeground=T["fg"], font=("Segoe UI", 10, "bold"), command=self._stop_scan, pady=9, state="disabled"
        )
        self.stop_btn.grid(row=0, column=1, sticky="ew")

        self._section(self.ctrl, "NMAP COMMAND", 8)
        self.cmd_var = tk.StringVar()
        self.cmd_lbl = tk.Label(self.ctrl, textvariable=self.cmd_var, bg=T["entry"], fg=T["green"], font=("Consolas", 8), anchor="w", justify="left", wraplength=205, padx=10, pady=9)
        self.cmd_lbl.grid(row=9, column=0, padx=18, pady=(4, 10), sticky="ew")
        self.target_var.trace_add("write", lambda *_a: self._update_cmd())
        self.port_var.trace_add("write", lambda *_a: self._update_cmd())
        self._update_cmd()

        self._section(self.ctrl, "EXPORT", 10)
        exp = tk.Frame(self.ctrl, bg=T["panel"])
        exp.grid(row=11, column=0, padx=18, sticky="ew")
        for col, fmt in enumerate(["TXT", "CSV", "JSON", "HTML"]):
            b = HoverButton(
                exp, text=fmt, normal_bg=T["panel2"], hover_bg=T["panel3"], fg=T["fg"],
                font=("Segoe UI", 9, "bold"), command=lambda f=fmt: self._export(f), padx=12, pady=7
            )
            b.grid(row=0, column=col, padx=(0, 6), pady=2)

        self._section(self.ctrl, "SCAN HISTORY", 12)
        hist_frame = tk.Frame(self.ctrl, bg=T["panel"])
        hist_frame.grid(row=13, column=0, padx=18, pady=(4, 8), sticky="nsew")
        hist_frame.columnconfigure(0, weight=1)
        hist_frame.rowconfigure(0, weight=1)
        self.hist_lb = tk.Listbox(
            hist_frame, bg=T["entry"], fg=T["fg2"], selectbackground="#15351d", selectforeground=T["green"],
            font=("Consolas", 8), relief="flat", bd=0, highlightthickness=0, activestyle="none"
        )
        self.hist_lb.grid(row=0, column=0, sticky="nsew")
        scroll = tk.Scrollbar(hist_frame, command=self.hist_lb.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        self.hist_lb.configure(yscrollcommand=scroll.set)
        self.hist_lb.bind("<Double-Button-1>", self._load_history_item)
        self.load_hist_btn = HoverButton(
            self.ctrl, text="▣  Load selected scan", normal_bg=T["panel2"], hover_bg=T["panel3"],
            fg=T["fg"], font=("Segoe UI", 9, "bold"), command=self._load_history_item, pady=8
        )
        self.load_hist_btn.grid(row=14, column=0, padx=18, pady=(0, 16), sticky="ew")

    def _section(self, parent, text, row):
        tk.Label(parent, text=text, bg=T["panel"], fg=T["fg"], font=("Segoe UI", 9, "bold")).grid(row=row, column=0, padx=18, pady=(15, 8), sticky="w")

    def _label(self, parent, text):
        return tk.Label(parent, text=text, bg=T["panel"], fg=T["fg2"], font=("Segoe UI", 8))

    def _entry(self, parent, var):
        return tk.Entry(
            parent, textvariable=var, bg=T["entry"], fg=T["fg"], insertbackground=T["green"],
            relief="flat", highlightbackground=T["line2"], highlightcolor=T["green"], highlightthickness=1,
            font=("Segoe UI", 10)
        )

    # ── Metrics row ──────────────────────────────────────────────────────────

    def _build_metrics(self):
        self.metrics = tk.Frame(self.body, bg=T["app_bg"])
        self.metrics.grid(row=0, column=1, columnspan=2, sticky="ew", pady=(0, 12))
        for i in range(5):
            self.metrics.columnconfigure(i, weight=1)

        self.cards = {
            "open": MetricCard(self.metrics, "Open Ports", "☘", T["green"]),
            "filtered": MetricCard(self.metrics, "Filtered", "⬟", T["yellow"]),
            "high": MetricCard(self.metrics, "High Risk", "⚠", T["red"]),
            "time": MetricCard(self.metrics, "Scan Time", "◷", T["blue"]),
            "host": MetricCard(self.metrics, "Target", "⌾", T["purple"], value_font=("Segoe UI", 14, "bold")),
        }
        for i, key in enumerate(["open", "filtered", "high", "time", "host"]):
            self.cards[key].grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 8, 0))

    # ── Workspace tabs and table ─────────────────────────────────────────────

    def _build_workspace(self):
        self.work = self._panel(self.body, row=1, column=1, sticky="nsew")
        self.work.columnconfigure(0, weight=1)
        self.work.rowconfigure(2, weight=1)

        tabs = tk.Frame(self.work, bg=T["panel"])
        tabs.grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 0))
        self.tab_buttons = {}
        for tab in ["Results", "Recommendations", "Raw Output", "Compare"]:
            b = HoverButton(
                tabs, text=f"  {tab}  ", normal_bg=T["panel"], hover_bg=T["panel2"], fg=T["fg2"],
                font=("Segoe UI", 10, "bold" if tab == "Results" else "normal"),
                command=lambda name=tab: self._switch_tab(name), pady=9
            )
            b.pack(side="left", padx=(0, 8))
            self.tab_buttons[tab] = b

        self.tab_underline = tk.Frame(self.work, bg=T["green"], height=2)
        self.tab_underline.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 10))

        self.content = tk.Frame(self.work, bg=T["panel"])
        self.content.grid(row=2, column=0, sticky="nsew", padx=12, pady=(0, 10))
        self.content.columnconfigure(0, weight=1)
        self.content.rowconfigure(0, weight=1)

        self.tab_frames = {}
        self._build_results_tab()
        self._build_recs_tab()
        self._build_raw_tab()
        self._build_compare_tab()

        self.detail_var = tk.StringVar(value="ⓘ  Select a port to see details and recommendations.")
        self.detail_lbl = tk.Label(self.work, textvariable=self.detail_var, bg=T["panel"], fg=T["fg2"], anchor="w", justify="left", wraplength=880, font=("Segoe UI", 9), padx=10, pady=9)
        self.detail_lbl.grid(row=3, column=0, sticky="ew", padx=12, pady=(0, 12))

        self._switch_tab("Results")

    def _build_results_tab(self):
        f = tk.Frame(self.content, bg=T["panel"])
        f.grid(row=0, column=0, sticky="nsew")
        f.columnconfigure(0, weight=1)
        f.rowconfigure(1, weight=1)
        self.tab_frames["Results"] = f

        self.cols = ["Port", "State", "Protocol", "Service", "Version", "Risk"]
        self.col_widths = [90, 110, 120, 150, 280, 120]
        header = tk.Frame(f, bg=T["panel2"], highlightbackground=T["line"], highlightthickness=1)
        header.grid(row=0, column=0, sticky="ew")
        for ci, (col, w) in enumerate(zip(self.cols, self.col_widths)):
            header.columnconfigure(ci, minsize=w, weight=1 if ci == 4 else 0)
            tk.Label(header, text=col, bg=T["panel2"], fg=T["fg2"], font=("Segoe UI", 9, "bold"), anchor="w", padx=14, pady=10).grid(row=0, column=ci, sticky="ew")

        wrap = tk.Frame(f, bg=T["panel"], highlightbackground=T["line"], highlightthickness=1)
        wrap.grid(row=1, column=0, sticky="nsew")
        wrap.columnconfigure(0, weight=1)
        wrap.rowconfigure(0, weight=1)
        self.canvas = tk.Canvas(wrap, bg=T["panel"], highlightthickness=0)
        self.table_inner = tk.Frame(self.canvas, bg=T["panel"])
        self.canvas_window = self.canvas.create_window((0, 0), window=self.table_inner, anchor="nw")
        vsb = tk.Scrollbar(wrap, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=vsb.set)
        self.canvas.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        self.table_inner.bind("<Configure>", lambda _e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self.canvas_window, width=e.width))

    def _build_recs_tab(self):
        f = tk.Frame(self.content, bg=T["panel"])
        f.columnconfigure(0, weight=1)
        f.rowconfigure(0, weight=1)
        self.tab_frames["Recommendations"] = f
        self.recs_text = self._text_widget(f, "Segoe UI", 10, wrap="word")
        self.recs_text.grid(row=0, column=0, sticky="nsew")

    def _build_raw_tab(self):
        f = tk.Frame(self.content, bg=T["panel"])
        f.columnconfigure(0, weight=1)
        f.rowconfigure(0, weight=1)
        self.tab_frames["Raw Output"] = f
        self.raw_text = self._text_widget(f, "Consolas", 9, wrap="none")
        self.raw_text.grid(row=0, column=0, sticky="nsew")

    def _build_compare_tab(self):
        f = tk.Frame(self.content, bg=T["panel"])
        f.columnconfigure(0, weight=1)
        f.rowconfigure(1, weight=1)
        self.tab_frames["Compare"] = f

        top = tk.Frame(f, bg=T["panel"])
        top.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        tk.Label(top, text="Select a history entry, then:", bg=T["panel"], fg=T["fg2"], font=("Segoe UI", 9)).pack(side="left")
        self.baseline_btn = HoverButton(top, text="Set as baseline", normal_bg=T["panel2"], hover_bg=T["panel3"], fg=T["fg"], font=("Segoe UI", 9, "bold"), command=self._set_compare_baseline, padx=10, pady=7)
        self.baseline_btn.pack(side="left", padx=8)
        self.compare_btn = HoverButton(top, text="Compare with current scan", normal_bg=T["panel2"], hover_bg=T["panel3"], fg=T["fg"], font=("Segoe UI", 9, "bold"), command=self._do_compare, padx=10, pady=7)
        self.compare_btn.pack(side="left")
        self.compare_status = tk.Label(top, text="  No baseline set.", bg=T["panel"], fg=T["muted"], font=("Segoe UI", 9, "italic"))
        self.compare_status.pack(side="left", padx=10)
        self.compare_text = self._text_widget(f, "Consolas", 9, wrap="none")
        self.compare_text.grid(row=1, column=0, sticky="nsew")

    def _text_widget(self, master, font_name, font_size, wrap):
        tw = tk.Text(master, bg="#091117", fg=T["fg"], insertbackground=T["green"], relief="flat", bd=0, highlightbackground=T["line"], highlightthickness=1, font=(font_name, font_size), padx=14, pady=12, wrap=wrap, state="disabled")
        tw.tag_configure("high", foreground=T["red"])
        tw.tag_configure("medium", foreground=T["yellow"])
        tw.tag_configure("low", foreground=T["green"])
        return tw

    # ── Right panel ──────────────────────────────────────────────────────────

    def _build_right_panel(self):
        self.right = tk.Frame(self.body, bg=T["app_bg"], width=290)
        self.right.grid(row=1, column=2, sticky="nsew", padx=(12, 0))
        self.right.grid_propagate(False)
        self.right.columnconfigure(0, weight=1)
        self.right.rowconfigure(1, weight=1)

        risk_panel = self._panel(self.right, row=0, column=0, sticky="ew", pady=(0, 12))
        risk_panel.columnconfigure(0, weight=1)
        tk.Label(risk_panel, text="RISK SUMMARY", bg=T["panel"], fg=T["fg"], font=("Segoe UI", 10, "bold")).grid(row=0, column=0, columnspan=2, sticky="w", padx=16, pady=(14, 4))
        self.donut = DonutChart(risk_panel)
        self.donut.grid(row=1, column=0, padx=(16, 8), pady=(2, 16))
        self.risk_legend = tk.Frame(risk_panel, bg=T["panel"])
        self.risk_legend.grid(row=1, column=1, sticky="nsew", padx=(0, 16), pady=(14, 16))
        self.risk_vars = {}
        for i, key in enumerate(["High", "Medium", "Low", "Info"]):
            tk.Label(self.risk_legend, text="■", bg=T["panel"], fg=RISK_COLOURS[key], font=("Segoe UI", 10)).grid(row=i, column=0, sticky="w", padx=(0, 6), pady=5)
            tk.Label(self.risk_legend, text=key, bg=T["panel"], fg=T["fg2"], font=("Segoe UI", 9)).grid(row=i, column=1, sticky="w", pady=5)
            var = tk.StringVar(value="0")
            self.risk_vars[key] = var
            tk.Label(self.risk_legend, textvariable=var, bg=T["panel"], fg=T["fg"], font=("Segoe UI", 9, "bold")).grid(row=i, column=2, sticky="e", padx=(20, 0), pady=5)

        recent = self._panel(self.right, row=1, column=0, sticky="nsew")
        recent.columnconfigure(0, weight=1)
        recent.rowconfigure(1, weight=1)
        tk.Label(recent, text="SCAN HISTORY (RECENT)", bg=T["panel"], fg=T["fg"], font=("Segoe UI", 10, "bold")).grid(row=0, column=0, sticky="w", padx=16, pady=(14, 8))
        self.recent_frame = tk.Frame(recent, bg=T["panel"])
        self.recent_frame.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 12))
        HoverButton(recent, text="View all  →", normal_bg=T["panel"], hover_bg=T["panel2"], fg=T["green"], font=("Segoe UI", 9, "bold"), command=self._nav_history, padx=8, pady=8).grid(row=2, column=0, sticky="w", padx=16, pady=(0, 12))

    def _build_statusbar(self):
        self.status = tk.Frame(self.root, bg=T["app_bg"], height=34)
        self.status.grid(row=2, column=1, sticky="ew")
        self.status.grid_propagate(False)
        self.status.columnconfigure(0, weight=1)
        self.status_var = tk.StringVar(value="Ready.")
        tk.Label(self.status, textvariable=self.status_var, bg=T["app_bg"], fg=T["fg2"], font=("Segoe UI", 9), anchor="w").grid(row=0, column=0, sticky="ew", padx=6, pady=8)
        self.prog_canvas = tk.Canvas(self.status, width=180, height=13, bg=T["panel2"], highlightthickness=0)
        self.prog_canvas.grid(row=0, column=1, padx=16)

    # ── UI updates ───────────────────────────────────────────────────────────

    def _activate_nav(self, name):
        for label, btn in getattr(self, "nav_buttons", {}).items():
            active = label == name
            if active:
                btn.set_colours("#123f1e", "#1d5a2b")
                btn.configure(fg=T["green"], activeforeground=T["green"], font=("Segoe UI", 10, "bold"), highlightbackground=T["green"], highlightthickness=1)
            else:
                btn.set_colours(T["nav_bg"], "#10231a")
                btn.configure(fg=T["fg2"], activeforeground=T["fg"], font=("Segoe UI", 10, "normal"), highlightbackground=T["nav_bg"], highlightthickness=0)

    def _nav_dashboard(self):
        self._activate_nav("Dashboard")
        self._switch_tab("Results", sync_nav=False)

    def _nav_scan(self):
        self._activate_nav("Scan")
        self._switch_tab("Results", sync_nav=False)
        self.target_entry.focus_set()

    def _nav_history(self):
        self._activate_nav("History")
        self.hist_lb.focus_set()

    def _nav_compare(self):
        self._activate_nav("Compare")
        self._switch_tab("Compare", sync_nav=False)

    def _nav_settings(self):
        self._activate_nav("Settings")
        self._settings_info()

    def _nav_about(self):
        self._activate_nav("About")
        self._about()

    def _switch_tab(self, name, sync_nav=True):
        self.active_tab.set(name)
        for tab_name, frame in self.tab_frames.items():
            if tab_name == name:
                frame.grid(row=0, column=0, sticky="nsew")
            else:
                frame.grid_remove()
        for tab_name, btn in self.tab_buttons.items():
            active = tab_name == name
            btn.set_colours(T["panel"], T["panel2"])
            btn.configure(fg=T["fg"] if active else T["fg2"], font=("Segoe UI", 10, "bold" if active else "normal"))
        if sync_nav:
            self._activate_nav("Compare" if name == "Compare" else "Dashboard")

    def _reset_metrics(self):
        self.cards["open"].set_value("—", series=[2, 2, 2, 1, 3, 2, 2])
        self.cards["filtered"].set_value("—", series=[2, 1, 3, 2, 3, 1, 2])
        self.cards["high"].set_value("—", series=[1, 1, 1, 2, 1, 3, 1, 2])
        self.cards["time"].set_value("—", series=[1, 2, 3, 2, 3, 1, 2, 3])
        self.cards["host"].set_value("—", series=[2, 2, 1, 3, 1, 2, 1, 2])
        self._update_risk_summary({"High": 0, "Medium": 0, "Low": 0, "Info": 0})

    def _update_risk_summary(self, counts):
        for k in ["High", "Medium", "Low", "Info"]:
            self.risk_vars[k].set(str(counts.get(k, 0)))
        self.donut.set_data(counts)

    def _update_cmd(self):
        tgt = self.target_var.get().strip() or "<target>"
        ports = self.port_var.get().strip() or "<ports>"
        args = SCAN_TYPES.get(self.scan_type_var.get(), "-sS")
        self.cmd_var.set(f"nmap {args} {tgt} -p {ports}")

    def _set_status(self, msg):
        self.status_var.set(msg)

    def _set_text(self, widget, text):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", text)
        widget.configure(state="disabled")

    def _prog_start(self):
        self._prog_active = True
        self._prog_pos = 0
        self._prog_tick()

    def _prog_tick(self):
        if not self._prog_active:
            return
        self.prog_canvas.delete("all")
        self.prog_canvas.configure(bg=T["panel2"])
        x = int(self._prog_pos % 180)
        self.prog_canvas.create_rectangle(x, 2, x + 52, 11, fill=T["green"], outline="")
        self._prog_pos += 7
        self.root.after(45, self._prog_tick)

    def _prog_stop(self):
        self._prog_active = False
        self.prog_canvas.delete("all")
        self.prog_canvas.configure(bg=T["panel2"])

    # ── Table rendering ──────────────────────────────────────────────────────

    def _render_table(self, results):
        for child in self.table_inner.winfo_children():
            child.destroy()

        if not results:
            tk.Label(self.table_inner, text="No scan results yet. Enter a target and start a scan.", bg=T["panel"], fg=T["muted"], font=("Segoe UI", 11), pady=28).pack(anchor="center", fill="x")
            self.canvas.yview_moveto(0)
            return

        for ri, r in enumerate(results):
            bg = "#0b141b" if ri % 2 == 0 else "#0e1921"
            row = tk.Frame(self.table_inner, bg=bg, cursor="hand2")
            row.pack(fill="x")
            vals = [str(r.get("port", "")), r.get("state", ""), r.get("proto", ""), r.get("service", ""), r.get("version", ""), r.get("risk", "Info")]
            for ci, (val, w) in enumerate(zip(vals, self.col_widths)):
                fg = RISK_COLOURS.get(val, T["fg"]) if ci == 5 else (T["green"] if ci == 1 and val == "open" else T["fg"])
                font = ("Segoe UI", 9, "bold") if ci in (1, 5) else ("Segoe UI", 9)
                cell = tk.Label(row, text=val, bg=bg, fg=fg, font=font, anchor="w", padx=14, pady=12)
                cell.grid(row=0, column=ci, sticky="ew")
                row.columnconfigure(ci, minsize=w, weight=1 if ci == 4 else 0)
                cell.bind("<Button-1>", lambda _e, rd=r: self._on_row_click(rd))
            row.bind("<Button-1>", lambda _e, rd=r: self._on_row_click(rd))

        self.canvas.yview_moveto(0)

    def _on_row_click(self, r):
        risk, rec = get_risk(r.get("port"))
        self.detail_var.set(
            f"ⓘ  Port {r.get('port')} | {str(r.get('proto','')).upper()} | Service: {r.get('service') or 'unknown'} | "
            f"Version: {r.get('version') or '—'} | Risk: {risk}\n{rec}"
        )
        self.detail_lbl.configure(fg=T["fg"])

    # ── Scan logic ───────────────────────────────────────────────────────────

    def _start_scan(self):
        if self.scanning:
            return
        if not NMAP_AVAILABLE:
            messagebox.showerror("Missing library", "python-nmap is not installed.\nRun: pip install python-nmap")
            return

        target = self.target_var.get().strip()
        ports = self.port_var.get().strip()
        ok, msg = validate_target(target)
        if not ok:
            messagebox.showerror("Invalid target", msg)
            return
        ok, msg = validate_ports(ports)
        if not ok:
            messagebox.showerror("Invalid ports", msg)
            return

        if not messagebox.askyesno(
            "Confirm — authorised use only",
            f"You are about to scan:\n\n  {target}\n\nConfirm you have explicit written permission to scan this target.\nUnauthorised scanning may be illegal.",
            icon="warning",
        ):
            return

        self.scanning = True
        self.scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal", fg=T["red"])
        self._prog_start()
        self._clear_results()
        self._set_status(f"Scanning {target} …")
        self.cards["host"].set_value(target, "Up")
        threading.Thread(target=self._run_scan, args=(target, ports, self.scan_type_var.get()), daemon=True).start()

    def _run_scan(self, target, ports, scan_type_name):
        scanner = nmap.PortScanner()
        args = SCAN_TYPES.get(scan_type_name, "-sS")
        t0 = datetime.datetime.now()
        results = []
        try:
            scanner.scan(target, ports, arguments=args)
            elapsed = (datetime.datetime.now() - t0).total_seconds()
            raw_out = scanner.get_nmap_last_output()

            for host in scanner.all_hosts():
                for proto in scanner[host].all_protocols():
                    for port in sorted(scanner[host][proto].keys()):
                        info = scanner[host][proto][port]
                        risk, _ = get_risk(port)
                        results.append({
                            "host": host,
                            "port": port,
                            "proto": proto,
                            "state": info.get("state", ""),
                            "service": info.get("name", ""),
                            "version": f"{info.get('product', '')} {info.get('version', '')}".strip(),
                            "risk": risk,
                        })
            self.root.after(0, self._display_results, results, raw_out, elapsed, target, ports, scan_type_name, t0.isoformat())
        except nmap.PortScannerError as e:
            self.root.after(0, self._scan_error, f"Nmap error:\n{e}")
        except Exception as e:
            self.root.after(0, self._scan_error, f"Unexpected error:\n{e}")

    def _display_results(self, results, raw_out, elapsed, target, ports, scan_type_name, timestamp):
        self._scan_done()
        self.scan_results = results
        self._render_table(results)

        open_ports = [r for r in results if r.get("state") == "open"]
        filtered = [r for r in results if r.get("state") == "filtered"]
        high_risk = [r for r in open_ports if r.get("risk") == "High"]
        counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for r in open_ports:
            counts[r.get("risk", "Info")] = counts.get(r.get("risk", "Info"), 0) + 1

        self.cards["open"].set_value(str(len(open_ports)), series=[1, 2, 2, len(open_ports) + 1, 2, len(open_ports) + 2])
        self.cards["filtered"].set_value(str(len(filtered)), series=[1, len(filtered) + 1, 2, 1, len(filtered) + 2])
        self.cards["high"].set_value(str(len(high_risk)), series=[1, 1, len(high_risk) + 1, 1, len(high_risk) + 2])
        self.cards["time"].set_value(self._fmt_time(elapsed), series=[1, 2, 1, 2, max(1, int(elapsed) + 1)])
        self.cards["host"].set_value(target, "Up", series=[2, 1, 2, 1, 3, 2])
        self._update_risk_summary(counts)

        self._populate_recs(open_ports)
        self._set_text(self.raw_text, raw_out or "No raw output available.")

        db_save(timestamp, target, ports, scan_type_name, json.dumps(results))
        json_save(timestamp, target, ports, scan_type_name, results)
        self._load_history()

        self._set_status(f"Scan complete — {len(open_ports)} open | {len(high_risk)} high-risk | {elapsed:.1f}s")
        self._switch_tab("Results")

    def _fmt_time(self, seconds):
        seconds = int(round(seconds))
        return f"00:{seconds // 60:02d}:{seconds % 60:02d}"

    def _populate_recs(self, open_ports):
        lines = []
        seen = set()
        for r in open_ports:
            p = r.get("port")
            if p in seen:
                continue
            seen.add(p)
            risk, rec = get_risk(p)
            marker = {"High": "🔴", "Medium": "🟡", "Low": "🟢", "Info": "🔵"}.get(risk, "⚪")
            lines.append(f"{marker}  Port {p} / {r.get('service') or 'unknown'}  [{risk} risk]")
            lines.append(f"    {rec}\n")
        if not lines:
            lines = ["No open ports with known risk data found."]
        self._set_text(self.recs_text, "\n".join(lines))

    def _stop_scan(self):
        # python-nmap scan runs in its own blocking call; this stops UI progress and ignores follow-up intent.
        self.scanning = False
        self._scan_done()
        self._set_status("Scan stop requested. Nmap may finish its current process in the background.")

    def _scan_done(self):
        self.scanning = False
        self.scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled", fg=T["muted"])
        self._prog_stop()

    def _scan_error(self, msg):
        self._scan_done()
        messagebox.showerror("Scan error", msg)
        self._set_status("Scan failed.")

    def _clear_results(self):
        for child in self.table_inner.winfo_children():
            child.destroy()
        self._set_text(self.recs_text, "")
        self._set_text(self.raw_text, "")
        self._set_text(self.compare_text, "")
        self.detail_var.set("ⓘ  Select a port to see details and recommendations.")
        self._reset_metrics()

    # ── History and recent cards ─────────────────────────────────────────────

    def _load_history(self):
        self.history_rows = db_load_all()
        self.hist_lb.delete(0, "end")
        for row in self.history_rows:
            ts = (row[1] or "")[:16].replace("T", " ")
            self.hist_lb.insert("end", f"{ts}   {row[2]}")
        self._render_recent_history()

    def _render_recent_history(self):
        for child in self.recent_frame.winfo_children():
            child.destroy()
        if not self.history_rows:
            tk.Label(self.recent_frame, text="No previous scans yet.", bg=T["panel"], fg=T["muted"], font=("Segoe UI", 9)).pack(anchor="w", pady=8)
            return
        for i, row in enumerate(self.history_rows[:5]):
            ts = (row[1] or "")[:19].replace("T", " ")
            target = row[2]
            stype = row[4].replace("(-sS)", "").replace("(-sT)", "").strip()
            line = tk.Frame(self.recent_frame, bg=T["panel"])
            line.pack(fill="x", pady=5)
            fg = T["green"] if i == 0 else T["fg2"]
            tk.Label(line, text=ts[5:], bg=T["panel"], fg=fg, font=("Consolas", 8, "bold" if i == 0 else "normal"), width=14, anchor="w").pack(side="left")
            tk.Label(line, text=target, bg=T["panel"], fg=fg, font=("Consolas", 8, "bold" if i == 0 else "normal"), width=13, anchor="w").pack(side="left")
            tk.Label(line, text=stype[:13], bg=T["panel"], fg=fg, font=("Segoe UI", 8, "bold" if i == 0 else "normal"), anchor="w").pack(side="left")

    def _load_history_item(self, event=None):
        sel = self.hist_lb.curselection()
        if not sel:
            return
        row = self.history_rows[sel[0]]
        try:
            results = json.loads(row[5])
        except Exception:
            messagebox.showerror("Load error", "Could not parse stored results.")
            return
        self.scan_results = results
        self._render_table(results)
        open_ports = [r for r in results if r.get("state") == "open"]
        counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for r in open_ports:
            counts[r.get("risk", "Info")] = counts.get(r.get("risk", "Info"), 0) + 1
        self._populate_recs(open_ports)
        self.cards["host"].set_value(row[2], "Loaded")
        self.cards["open"].set_value(str(len(open_ports)))
        self.cards["filtered"].set_value(str(len([r for r in results if r.get("state") == "filtered"])))
        self.cards["high"].set_value(str(len([r for r in open_ports if r.get("risk") == "High"])))
        self.cards["time"].set_value("—")
        self._update_risk_summary(counts)
        self._switch_tab("Results")
        self._set_status(f"Loaded: {row[2]} ({(row[1] or '')[:16].replace('T', ' ')})")

    # ── Compare ──────────────────────────────────────────────────────────────

    def _set_compare_baseline(self):
        sel = self.hist_lb.curselection()
        if not sel:
            messagebox.showinfo("Compare", "Select a history entry first.")
            return
        row = self.history_rows[sel[0]]
        try:
            self.compare_data = json.loads(row[5])
            self.compare_status.configure(text=f"  Baseline: {row[2]} ({(row[1] or '')[:16].replace('T', ' ')})")
        except Exception:
            messagebox.showerror("Error", "Could not load baseline.")

    def _do_compare(self):
        if not self.compare_data:
            messagebox.showinfo("Compare", "Set a baseline first.")
            return
        if not self.scan_results:
            messagebox.showinfo("Compare", "No current scan results.")
            return

        base = {str(r.get("port")): r for r in self.compare_data}
        curr = {str(r.get("port")): r for r in self.scan_results}
        new_p = [p for p in curr if p not in base]
        del_p = [p for p in base if p not in curr]
        chg = [p for p in curr if p in base and curr[p].get("state") != base[p].get("state")]

        lines = ["── Comparison report ──────────────────────────────────────\n"]
        if new_p:
            lines.append("🔴  NEW (appeared since baseline):")
            for p in sorted(new_p, key=lambda x: int(x) if x.isdigit() else x):
                r = curr[p]
                lines.append(f"    {p}/{r.get('proto')}  {r.get('service')}  [{r.get('risk')}]")
            lines.append("")
        if del_p:
            lines.append("🟢  CLOSED (no longer seen):")
            for p in sorted(del_p, key=lambda x: int(x) if x.isdigit() else x):
                r = base[p]
                lines.append(f"    {p}/{r.get('proto')}  {r.get('service')}")
            lines.append("")
        if chg:
            lines.append("🟡  CHANGED state:")
            for p in sorted(chg, key=lambda x: int(x) if x.isdigit() else x):
                lines.append(f"    {p}: {base[p].get('state')} → {curr[p].get('state')}")
            lines.append("")
        if not new_p and not del_p and not chg:
            lines.append("✅  No differences — scans are identical.")
        self._set_text(self.compare_text, "\n".join(lines))
        self._switch_tab("Compare")

    # ── Export ───────────────────────────────────────────────────────────────

    def _export(self, fmt):
        if not self.scan_results:
            messagebox.showinfo("Export", "No scan results to export.")
            return
        ext = fmt.lower()
        path = filedialog.asksaveasfilename(
            defaultextension=f".{ext}",
            filetypes=[(f"{fmt} files", f"*.{ext}"), ("All files", "*.*")],
            initialfile=f"netscanx_report.{ext}",
        )
        if not path:
            return
        try:
            {"TXT": self._exp_txt, "CSV": self._exp_csv, "JSON": self._exp_json, "HTML": self._exp_html}[fmt](path)
            messagebox.showinfo("Export", f"Saved:\n{path}")
        except Exception as e:
            messagebox.showerror("Export error", str(e))

    def _exp_txt(self, p):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(p, "w", encoding="utf-8") as f:
            f.write(f"NetScanX Export — {ts}\n{'=' * 70}\n\n")
            for r in self.scan_results:
                f.write(f"Port {r.get('port')}/{r.get('proto')}  {r.get('state'):10}  {r.get('service'):18}  {r.get('version'):30}  Risk: {r.get('risk')}\n")

    def _exp_csv(self, p):
        with open(p, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["port", "proto", "state", "service", "version", "risk", "host"])
            w.writeheader()
            w.writerows(self.scan_results)

    def _exp_json(self, p):
        with open(p, "w", encoding="utf-8") as f:
            json.dump(self.scan_results, f, indent=2)

    def _exp_html(self, p):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        rows = ""
        for r in self.scan_results:
            c = RISK_COLOURS.get(r.get("risk"), T["fg"])
            rows += (
                f"<tr><td>{r.get('port')}</td><td>{r.get('proto')}</td><td>{r.get('state')}</td>"
                f"<td>{r.get('service')}</td><td>{r.get('version')}</td>"
                f"<td style='color:{c};font-weight:700'>{r.get('risk')}</td></tr>\n"
            )
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>NetScanX Report</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;background:#050b0f;color:#e6edf3;padding:32px}}
h1{{color:#54f25d}} table{{border-collapse:collapse;width:100%;background:#0c151c;border:1px solid #1d313b}}
th{{background:#101c24;color:#a6b2bd;text-align:left;padding:10px}}
td{{padding:10px;border-bottom:1px solid #1d313b}}
tr:nth-child(even){{background:#0e1921}}
</style>
</head>
<body>
<h1>NetScanX Report</h1>
<p>Generated: {ts}</p>
<table><thead><tr><th>Port</th><th>Proto</th><th>State</th><th>Service</th><th>Version</th><th>Risk</th></tr></thead><tbody>
{rows}
</tbody></table>
</body>
</html>"""
        with open(p, "w", encoding="utf-8") as f:
            f.write(html)

    # ── Utility dialogs ──────────────────────────────────────────────────────

    def _settings_info(self):
        messagebox.showinfo("Settings", "Cyber Dark interface is active.\nAll scan options, export options, history, compare, raw output and recommendations are included.")

    def _about(self):
        messagebox.showinfo(APP_NAME, f"{APP_NAME} v{APP_VERSION}\nAdvanced Network Port Scanner\n\nFor authorised security testing only.")

# ─────────────────────────────────────────────────────────────────────────────
# DPI setup + entry point
# ─────────────────────────────────────────────────────────────────────────────

def setup_windows_dpi():
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            import ctypes
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


if __name__ == "__main__":
    setup_windows_dpi()
    root = tk.Tk()
    try:
        # Do not force tiny scaling. 1.15 keeps text readable on most Windows screens.
        root.tk.call("tk", "scaling", 1.15)
    except Exception:
        pass
    app = NetScanX(root)
    root.mainloop()
