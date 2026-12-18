# WiFi Audit GUI

A Tkinter-based GUI wrapper around the `aircrack-ng` suite, `hcxtools`, Wireshark, and `hashcat` — built to make WiFi security auditing and password-strength testing easier to run and follow, for your own networks.

> ⚠️ **For authorized testing only.** This tool automates standard, publicly available pentesting utilities — it does not implement any attack itself. Only use it against networks and devices you own, or have explicit written authorization to test. Deauthenticating devices or cracking handshakes on networks that aren't yours is illegal in most jurisdictions (unauthorized access / computer misuse laws).

## What it does

Wraps the manual WPA/WPA2 auditing workflow into a tabbed GUI so each step is a button click instead of a remembered command:

| Tab | Wraps | Purpose |
|---|---|---|
| 1. Monitor Mode | `airmon-ng`, `iwconfig` | Enable/disable monitor mode on your wireless adapter |
| 2. Capture Handshake | `airodump-ng` | Scan for your AP, then capture its 4-way handshake |
| 3. Deauth | `aireplay-ng` | Force a reconnect to speed up handshake capture (your devices only) |
| 4. Inspect (Wireshark) | `wireshark` | Open the capture and filter on `eapol` to confirm the handshake |
| 5. Crack Handshake | `aircrack-ng` | Dictionary attack against the captured handshake (e.g. `rockyou.txt`) |
| 6. 8-Digit Brute Force | `hcxpcapngtool`, `hashcat -a 3` | Mask attack for routers with an all-numeric default password |
| General Hash Cracking | `hashcat` | Crack other hash types (MD5, SHA1/256, NTLM, bcrypt) for authorized password-strength testing |

Each tab shows a live command preview, streams the tool's real output into a console pane, and shares key fields (interface, BSSID, channel, capture filename) across tabs so you only enter them once.

## Why

Standard WPA2-PSK security relies entirely on the strength of the passphrase — a captured handshake can be tested offline against a wordlist with no rate limiting, since the attack happens locally rather than against the live AP. Dictionary attacks only catch passwords that are actually in the wordlist, though. A lot of routers — many TP-Link models and other ISP-issued devices — ship with an **all-numeric default password** (commonly 8 digits) that won't appear in a breach-derived list like `rockyou.txt`. For that case, a **mask attack** (try every digit combination directly, no wordlist) is the right tool, and it's small enough a search space (10⁸ for 8 digits) to be practical on a decent GPU.

This project is meant to make that full workflow — dictionary attack *and* numeric brute force — easy to run and explain, e.g. for security coursework, CTF practice, or auditing your own home/lab network's password strength.

## Requirements

- Linux (tested on Kali Linux)
- Python 3 with Tkinter: `sudo apt install python3-tk`
- `aircrack-ng` suite: `sudo apt install aircrack-ng`
- `hcxtools` (for `.cap` → `.hc22000` conversion, needed by the brute-force tab): `sudo apt install hcxtools`
- `wireshark`: `sudo apt install wireshark`
- `hashcat`: `sudo apt install hashcat`
- A wireless adapter that supports **monitor mode** and **packet injection** (most laptop built-ins don't — common picks: Alfa AWUS036ACH/NH, or Atheros AR9271-based adapters)
- A wordlist, e.g. Kali's bundled `rockyou.txt`:
  ```bash
  sudo gunzip /usr/share/wordlists/rockyou.txt.gz
  ```

## Usage

```bash
git clone <your-repo-url>
cd <your-repo>
sudo python3 wifi_audit_gui.py
```

Root is required because monitor mode and packet capture need raw socket access.

### Typical flow — dictionary attack

1. Run `check kill`, then start monitor mode on your adapter (Tab 1).
2. Scan to find your own network's BSSID and channel, then start a targeted capture (Tab 2).
3. Trigger a deauth against your own router/device to speed things up (Tab 3) — runs alongside the still-active capture from Tab 2.
4. Confirm the handshake landed by opening the `.cap` in Wireshark and filtering `eapol` (Tab 4).
5. Stop monitor mode (Tab 1), then run the dictionary attack against the capture (Tab 5).

### Typical flow — numeric default password (e.g. TP-Link)

1. Capture the handshake as above (Tabs 1–4).
2. On Tab 6, convert the `.cap` to `.hc22000` format.
3. (Optional) run the benchmark button to see your actual hash rate for WPA/WPA2 mode before committing to a full run.
4. Pick the digit count (default 8) and run the mask attack.

## Limitations

- A dictionary attack only finds passwords that are in the wordlist (or a close variant a rules file generates) — it can't crack an arbitrary strong password.
- The mask attack in Tab 6 only pays off if the router's default genuinely is numeric-only. If the default mixes in letters, the search space grows from 10⁸ to roughly 62⁸ — a completely different, far less tractable problem for brute force.
- WPA2's key-stretching (PBKDF2, 4096 rounds) makes brute-forcing a long random passphrase computationally infeasible on consumer hardware.
- Capturing/cracking requires physical proximity and a monitor-mode-capable adapter; this isn't a remote attack tool.

## Disclaimer

This project is provided for educational and authorized security-testing purposes only. The author is not responsible for misuse. Always obtain explicit permission before testing any network or system you do not own.

## License

MIT (or update to whatever license you prefer).
