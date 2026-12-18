#!/usr/bin/env python3
"""
wifi_audit_gui.py

Tab-based GUI wrapper around the aircrack-ng suite + Wireshark, following this
workflow (only against networks/devices you own or are authorized to test):

  Tab 1: Monitor Mode   -> ip addr / iwconfig, airmon-ng check kill, airmon-ng start/stop
  Tab 2: Capture         -> airodump-ng (scan, then targeted capture -w -c --bssid)
  Tab 3: Deauth           -> aireplay-ng --deauth
  Tab 4: Inspect (Wireshark) -> open the .cap, filter on eapol
  Tab 5: Crack            -> aircrack-ng <cap> -w <wordlist>

Requirements (install separately): aircrack-ng, wireshark, python3-tk, hashcat (optional).
Run with: sudo python3 wifi_audit_gui.py
"""

import os
import shlex
import signal
import subprocess
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

APP_TITLE = "WiFi Audit GUI (authorized testing only)"


class ProcessRunner:
    """Runs a subprocess in the background and streams output to a callback."""

    def __init__(self, on_line, on_done):
        self.proc = None
        self.on_line = on_line
        self.on_done = on_done
        self.thread = None

    def start(self, cmd_list):
        self.stop()  # ensure nothing else is running under this runner

        def _run():
            try:
                self.proc = subprocess.Popen(
                    cmd_list,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    preexec_fn=os.setsid,  # own process group so Stop can kill cleanly
                )
                for line in self.proc.stdout:
                    self.on_line(line.rstrip("\n"))
                self.proc.wait()
                self.on_done(self.proc.returncode)
            except FileNotFoundError:
                self.on_line(f"[error] command not found: {cmd_list[0]} (is it installed?)")
                self.on_done(-1)
            except Exception as e:
                self.on_line(f"[error] {e}")
                self.on_done(-1)

        self.thread = threading.Thread(target=_run, daemon=True)
        self.thread.start()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except Exception:
                pass
        self.proc = None


class WifiAuditGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("880x640")

        self._build_banner()

        # shared values so you only type BSSID/channel/filenames once
        self.iface = tk.StringVar(value="wlan0")
        self.mon_iface = tk.StringVar(value="wlan0mon")
        self.bssid = tk.StringVar()
        self.channel = tk.StringVar()
        self.capfile = tk.StringVar(value="hack1")
        self.wordlist = tk.StringVar(value="/usr/share/wordlists/rockyou.txt")

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        self.monitor_tab = MonitorTab(nb, self)
        self.capture_tab = CaptureTab(nb, self)
        self.deauth_tab = DeauthTab(nb, self)
        self.wireshark_tab = WiresharkTab(nb, self)
        self.crack_tab = CrackTab(nb, self)
        self.hash_tab = HashCrackTab(nb, self)

        nb.add(self.monitor_tab, text="1. Monitor Mode")
        nb.add(self.capture_tab, text="2. Capture Handshake")
        nb.add(self.deauth_tab, text="3. Deauth")
        nb.add(self.wireshark_tab, text="4. Inspect (Wireshark)")
        nb.add(self.crack_tab, text="5. Crack Handshake")
        nb.add(self.hash_tab, text="General Hash Cracking")

    def _build_banner(self):
        banner = tk.Label(
            self,
            text="Authorized use only: your own network/devices, or written permission.",
            fg="white",
            bg="#8a1f1f",
            wraplength=860,
            justify="left",
            padx=8,
            pady=6,
        )
        banner.pack(fill="x")


class BaseToolTab(ttk.Frame):
    """Common layout: a form area, a run/stop button, and a log box."""

    def __init__(self, parent, app):
        super().__init__(parent)
        self.app = app
        self.runner = ProcessRunner(self._append_log, self._on_done)
        self.form = ttk.Frame(self)
        self.form.pack(fill="x", padx=8, pady=8)

        btns = ttk.Frame(self)
        btns.pack(fill="x", padx=8)
        self.run_btn = ttk.Button(btns, text="Run", command=self.on_run)
        self.run_btn.pack(side="left")
        self.stop_btn = ttk.Button(btns, text="Stop", command=self.on_stop, state="disabled")
        self.stop_btn.pack(side="left", padx=6)

        self.log = scrolledtext.ScrolledText(self, height=20, bg="black", fg="#00ff66", font=("Courier", 10))
        self.log.pack(fill="both", expand=True, padx=8, pady=8)

    def _append_log(self, line):
        def _do():
            self.log.insert("end", line + "\n")
            self.log.see("end")
        self.after(0, _do)

    def _on_done(self, code):
        def _do():
            self._append_log(f"[process exited with code {code}]")
            self.run_btn.config(state="normal")
            self.stop_btn.config(state="disabled")
        self.after(0, _do)

    def run_cmd(self, cmd_list):
        self._append_log("$ " + " ".join(shlex.quote(c) for c in cmd_list))
        self.run_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.runner.start(cmd_list)

    def on_stop(self):
        self.runner.stop()
        self.run_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self._append_log("[stopped by user]")

    def on_run(self):
        raise NotImplementedError


class MonitorTab(BaseToolTab):
    """ip addr / iwconfig -> airmon-ng check kill -> airmon-ng start -> verify."""

    def __init__(self, parent, app):
        super().__init__(parent, app)
        ttk.Label(self.form, text="Interface (e.g. wlan0):").grid(row=0, column=0, sticky="w")
        ttk.Entry(self.form, textvariable=app.iface, width=20).grid(row=0, column=1, sticky="w")

        ttk.Button(self.form, text="1. See interfaces (ip addr / iwconfig)",
                   command=self.see_interfaces).grid(row=1, column=0, columnspan=2, pady=4, sticky="w")
        ttk.Button(self.form, text="2. Kill interfering processes (airmon-ng check kill)",
                   command=self.check_kill).grid(row=2, column=0, columnspan=2, pady=4, sticky="w")
        ttk.Button(self.form, text="3. Start monitor mode (airmon-ng start)",
                   command=self.start_monitor).grid(row=3, column=0, columnspan=2, pady=4, sticky="w")
        ttk.Button(self.form, text="4. Verify monitor mode (airmon-ng / iwconfig)",
                   command=self.verify).grid(row=4, column=0, columnspan=2, pady=4, sticky="w")
        ttk.Button(self.form, text="Stop monitor mode (airmon-ng stop)",
                   command=self.stop_monitor).grid(row=5, column=0, columnspan=2, pady=4, sticky="w")

        ttk.Label(
            self.form,
            text="Run these top to bottom. Step 3 usually renames your interface to something like "
                 "wlan0mon — check step 4's output and update the 'Monitor interface' field on the "
                 "Capture/Deauth tabs if the name differs.",
            wraplength=700, justify="left"
        ).grid(row=6, column=0, columnspan=2, sticky="w", pady=(6, 0))

    def see_interfaces(self):
        self.run_cmd(["bash", "-c", "ip addr; echo '---'; iwconfig"])

    def check_kill(self):
        self.run_cmd(["sudo", "airmon-ng", "check", "kill"])

    def start_monitor(self):
        self.run_cmd(["sudo", "airmon-ng", "start", self.app.iface.get().strip()])

    def verify(self):
        self.run_cmd(["bash", "-c", "sudo airmon-ng; echo '---'; iwconfig"])

    def stop_monitor(self):
        self.run_cmd(["sudo", "airmon-ng", "stop", self.app.mon_iface.get().strip()])

    def on_run(self):
        pass  # buttons call specific actions directly


class CaptureTab(BaseToolTab):
    """airodump-ng: scan for BSSID/channel, then targeted capture to <prefix>-01.cap."""

    def __init__(self, parent, app):
        super().__init__(parent, app)
        ttk.Label(self.form, text="Monitor interface (e.g. wlan0mon):").grid(row=0, column=0, sticky="w")
        ttk.Entry(self.form, textvariable=app.mon_iface, width=20).grid(row=0, column=1, sticky="w")

        ttk.Label(self.form, text="Target BSSID (your router's MAC):").grid(row=1, column=0, sticky="w")
        ttk.Entry(self.form, textvariable=app.bssid, width=20).grid(row=1, column=1, sticky="w")

        ttk.Label(self.form, text="Channel:").grid(row=2, column=0, sticky="w")
        ttk.Entry(self.form, textvariable=app.channel, width=20).grid(row=2, column=1, sticky="w")

        ttk.Label(self.form, text="Output file prefix:").grid(row=3, column=0, sticky="w")
        ttk.Entry(self.form, textvariable=app.capfile, width=20).grid(row=3, column=1, sticky="w")

        ttk.Button(self.form, text="Scan all networks (find your BSSID/channel)",
                   command=self.scan).grid(row=4, column=0, pady=6, sticky="w")
        ttk.Button(self.form, text="Capture handshake on target",
                   command=self.on_run).grid(row=4, column=1, pady=6, sticky="w")

        ttk.Label(
            self.form,
            text="Scan first, find YOUR network, note its BSSID and channel above. Then run the targeted "
                 "capture — leave it running while you trigger Deauth on the next tab. Writes to "
                 "<prefix>-01.cap. A 'WPA handshake: <BSSID>' line in the output means you got it.",
            wraplength=700, justify="left"
        ).grid(row=5, column=0, columnspan=2, sticky="w", pady=(6, 0))

    def scan(self):
        self.run_cmd(["sudo", "airodump-ng", self.app.mon_iface.get().strip()])

    def on_run(self):
        iface = self.app.mon_iface.get().strip()
        bssid = self.app.bssid.get().strip()
        chan = self.app.channel.get().strip()
        prefix = self.app.capfile.get().strip()
        if not (iface and bssid and chan and prefix):
            messagebox.showerror("Missing info", "Fill in monitor interface, BSSID, channel, and file prefix.")
            return
        self.run_cmd(["sudo", "airodump-ng", "-w", prefix, "-c", chan, "--bssid", bssid, iface])


class DeauthTab(BaseToolTab):
    """aireplay-ng --deauth. Only against your own AP/devices."""

    def __init__(self, parent, app):
        super().__init__(parent, app)
        warn = tk.Label(
            self.form,
            text="Deauth forces a connected device to reconnect, so a handshake can be captured.\n"
                 "Only run this against your own router and your own client device.\n"
                 "Run this WHILE the Capture tab is still running (like having two terminal windows).",
            fg="#aa0000", wraplength=700, justify="left",
        )
        warn.grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))

        ttk.Label(self.form, text="Monitor interface:").grid(row=1, column=0, sticky="w")
        ttk.Entry(self.form, textvariable=app.mon_iface, width=20).grid(row=1, column=1, sticky="w")

        ttk.Label(self.form, text="Target BSSID (your router):").grid(row=2, column=0, sticky="w")
        ttk.Entry(self.form, textvariable=app.bssid, width=20).grid(row=2, column=1, sticky="w")

    def on_run(self):
        iface = self.app.mon_iface.get().strip()
        bssid = self.app.bssid.get().strip()
        if not (iface and bssid):
            messagebox.showerror("Missing info", "Fill in monitor interface and target BSSID.")
            return
        if not messagebox.askyesno("Confirm", "Confirm this is YOUR router/device you're testing."):
            return
        # count 0 = send continuously until stopped, matching the reference workflow
        self.run_cmd(["sudo", "aireplay-ng", "--deauth", "0", "-a", bssid, iface])


class WiresharkTab(BaseToolTab):
    """Opens the .cap in Wireshark so you can filter on eapol and confirm the handshake."""

    def __init__(self, parent, app):
        super().__init__(parent, app)
        ttk.Label(self.form, text="Capture file prefix:").grid(row=0, column=0, sticky="w")
        ttk.Entry(self.form, textvariable=app.capfile, width=20).grid(row=0, column=1, sticky="w")
        ttk.Button(self.form, text="Open in Wireshark", command=self.on_run).grid(row=1, column=0, pady=6, sticky="w")

        ttk.Label(
            self.form,
            text="Opens <prefix>-01.cap in Wireshark. Once it's open, type 'eapol' in the filter bar — "
                 "you should see 4 EAPOL frames for your target BSSID if the handshake was captured.",
            wraplength=700, justify="left"
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(6, 0))

    def on_run(self):
        prefix = self.app.capfile.get().strip()
        if not prefix:
            messagebox.showerror("Missing info", "Enter the capture file prefix.")
            return
        self.run_cmd(["wireshark", f"{prefix}-01.cap"])


class CrackTab(BaseToolTab):
    """aircrack-ng <cap> -w <wordlist>."""

    def __init__(self, parent, app):
        super().__init__(parent, app)
        ttk.Label(self.form, text="Capture file (.cap):").grid(row=0, column=0, sticky="w")
        self.capfile_full = tk.StringVar()
        ttk.Entry(self.form, textvariable=self.capfile_full, width=50).grid(row=0, column=1, sticky="w")
        ttk.Button(self.form, text="Browse", command=self.browse_cap).grid(row=0, column=2)
        ttk.Button(self.form, text="Use capture prefix", command=self.fill_from_prefix).grid(row=0, column=3, padx=4)

        ttk.Label(self.form, text="Wordlist (e.g. rockyou.txt):").grid(row=1, column=0, sticky="w")
        ttk.Entry(self.form, textvariable=app.wordlist, width=50).grid(row=1, column=1, sticky="w")
        ttk.Button(self.form, text="Browse", command=self.browse_wordlist).grid(row=1, column=2)

        ttk.Label(self.form, text="Target BSSID (optional, disambiguates):").grid(row=2, column=0, sticky="w")
        ttk.Entry(self.form, textvariable=app.bssid, width=20).grid(row=2, column=1, sticky="w")

    def fill_from_prefix(self):
        prefix = self.app.capfile.get().strip()
        if prefix:
            self.capfile_full.set(f"{prefix}-01.cap")

    def browse_cap(self):
        f = filedialog.askopenfilename(filetypes=[("Capture files", "*.cap *.cap.gz"), ("All files", "*.*")])
        if f:
            self.capfile_full.set(f)

    def browse_wordlist(self):
        f = filedialog.askopenfilename(filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if f:
            self.app.wordlist.set(f)

    def on_run(self):
        cap = self.capfile_full.get().strip()
        wl = self.app.wordlist.get().strip()
        bssid = self.app.bssid.get().strip()
        if not (cap and wl):
            messagebox.showerror("Missing info", "Choose a capture file and a wordlist.")
            return
        cmd = ["aircrack-ng", cap, "-w", wl]
        if bssid:
            cmd += ["-b", bssid]
        self.run_cmd(cmd)


class HashCrackTab(BaseToolTab):
    """General-purpose hash cracking via hashcat, for hashes you're authorized to test."""

    MODES = {
        "MD5 (0)": "0",
        "SHA1 (100)": "100",
        "SHA256 (1400)": "1400",
        "NTLM (1000)": "1000",
        "WPA/WPA2 (22000)": "22000",
        "bcrypt (3200)": "3200",
    }

    def __init__(self, parent, app):
        super().__init__(parent, app)
        ttk.Label(self.form, text="Hash file:").grid(row=0, column=0, sticky="w")
        self.hashfile = tk.StringVar()
        ttk.Entry(self.form, textvariable=self.hashfile, width=50).grid(row=0, column=1, sticky="w")
        ttk.Button(self.form, text="Browse", command=self.browse_hash).grid(row=0, column=2)

        ttk.Label(self.form, text="Wordlist:").grid(row=1, column=0, sticky="w")
        ttk.Entry(self.form, textvariable=app.wordlist, width=50).grid(row=1, column=1, sticky="w")
        ttk.Button(self.form, text="Browse", command=self.browse_wordlist).grid(row=1, column=2)

        ttk.Label(self.form, text="Hash type:").grid(row=2, column=0, sticky="w")
        self.mode = tk.StringVar(value=list(self.MODES.keys())[0])
        ttk.Combobox(self.form, textvariable=self.mode, values=list(self.MODES.keys()),
                     state="readonly", width=20).grid(row=2, column=1, sticky="w")

        ttk.Label(self.form, text="Optional rules file (e.g. best64.rule):").grid(row=3, column=0, sticky="w")
        self.rules = tk.StringVar()
        ttk.Entry(self.form, textvariable=self.rules, width=50).grid(row=3, column=1, sticky="w")
        ttk.Button(self.form, text="Browse", command=self.browse_rules).grid(row=3, column=2)

        ttk.Button(self.form, text="Show cracked results", command=self.show_results).grid(row=4, column=0, pady=6, sticky="w")

    def browse_hash(self):
        f = filedialog.askopenfilename()
        if f:
            self.hashfile.set(f)

    def browse_wordlist(self):
        f = filedialog.askopenfilename(filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if f:
            self.app.wordlist.set(f)

    def browse_rules(self):
        f = filedialog.askopenfilename(filetypes=[("Rule files", "*.rule"), ("All files", "*.*")])
        if f:
            self.rules.set(f)

    def on_run(self):
        hf = self.hashfile.get().strip()
        wl = self.app.wordlist.get().strip()
        mode = self.MODES[self.mode.get()]
        rules = self.rules.get().strip()
        if not (hf and wl):
            messagebox.showerror("Missing info", "Choose a hash file and a wordlist.")
            return
        cmd = ["hashcat", "-m", mode, "-a", "0", hf, wl]
        if rules:
            cmd += ["-r", rules]
        self.run_cmd(cmd)

    def show_results(self):
        hf = self.hashfile.get().strip()
        if not hf:
            messagebox.showerror("Missing info", "Choose a hash file first.")
            return
        self.run_cmd(["hashcat", "-m", self.MODES[self.mode.get()], hf, "--show"])


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("Note: monitor mode / packet capture typically require root. Run with sudo.")
    app = WifiAuditGUI()
    app.mainloop()
