<div align="center">

```

                          ____               _   _     ____            _
                                  |  _ \  ___  __ _  | |_| |__ |  _ \ _ __ ___ | |__   ___
                                   | | | |/ _ \/ _` | | __| '_ \| |_) | '__/ _ \| '_ \ / _ \
                                   | |_| |  __/ (_| | | |_| | | |  __/| | | (_) | |_) |  __/
                                   |____/ \___|\__,_|  \__|_| |_|_|   |_|  \___/|_.__/ \___|
```

# DeathProbe

**One-click GUI reconnaissance for web application penetration testing.**
Enter a target. DeathProbe does the rest.

![Shell](https://img.shields.io/badge/installer-Bash-4EAA25?logo=gnubash&logoColor=white)
![Python](https://img.shields.io/badge/app-Python%203-3776AB?logo=python&logoColor=white)
![GUI](https://img.shields.io/badge/GUI-Tkinter-informational)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey?logo=linux&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue)
![No API keys](https://img.shields.io/badge/API%20keys-not%20required-success)

</div>

---

## Overview

DeathProbe wraps the recon tools a web app tester reaches for first (`whois`, `dig`, `subfinder`, `httpx`, `theHarvester`, `nmap`) into a single desktop GUI. You type a domain, IP or URL, pick a mode, and it runs the whole workflow, then gathers everything into organized tabs and a saved report.

It is designed for people who don't want to juggle a dozen terminals, remember every flag, or sign up for API keys before they can start.

- **One file.** A single `deathprobe.sh` installs every dependency and launches the app.
- **No API keys.** It only uses sources that work without any key.
- **One input.** Domain, IP or URL. Everything else is automatic.
- **Everything in a GUI.** Live log, tables, progress bar, stop button.

> [!WARNING]
> Use DeathProbe only on systems you own or have **explicit written permission** to test. See [Legal disclaimer](#legal-disclaimer).

<!-- Add a screenshot here after your first run:
![DeathProbe screenshot](docs/screenshot.png)
-->

## Features

| Area | What it does |
|------|--------------|
| **Passive recon** | WHOIS, DNS records (A, AAAA, MX, NS, TXT, CNAME, SOA), certificate transparency (crt.sh), subfinder, theHarvester (emails + hosts), Wayback Machine URLs |
| **Active recon** | httpx probing on common web ports, nmap service/version scan, built-in web checks |
| **Web checks** | Missing security headers, cookie flags, server version disclosure, exposed `.git`, `.env`, `phpinfo()`, `server-status`, `robots.txt`, `sitemap.xml`, `security.txt` |
| **Smart merging** | Subdomains from every source are deduplicated and resolved to IPs |
| **Findings tab** | Results color-coded by severity (High / Medium / Low / Info) |
| **Reports** | Auto-saved `report.md` and `results.json` plus raw tool output |
| **Resilient** | If a tool is missing or fails, that stage is skipped and the scan continues |

## Scan modes

| Mode | What runs |
|------|-----------|
| **Passive** | WHOIS, DNS, crt.sh, subfinder, theHarvester, Wayback. Nothing is sent to the target beyond normal DNS lookups. |
| **Active** | httpx, nmap and web checks against the target itself. |
| **Full** | Passive first, then Active against every discovered host. |

If you enter an **IP address**, DeathProbe skips subdomain discovery and runs WHOIS, reverse DNS and the active stages.

## How it works

```
Target (domain / IP / URL)
        |
        v
  +-----------+     +------------------------------------------+
  |  PASSIVE  | --> | WHOIS > DNS > crt.sh > subfinder >       |
  +-----------+     | theHarvester > Wayback > resolve hosts   |
        |           +------------------------------------------+
        v
  +-----------+     +------------------------------------------+
  |  ACTIVE   | --> | httpx probe > nmap > header/path checks  |
  +-----------+     +------------------------------------------+
        |
        v
  GUI tabs + report.md + results.json
```

## Tools used

| Tool | Purpose | Installed by |
|------|---------|--------------|
| `whois` | Domain / IP registration data | package manager |
| `dig` | DNS records | package manager |
| `nmap` | Port and service scan | package manager |
| `subfinder` | Subdomain enumeration | package manager, or built with Go |
| `httpx` (`httpx-toolkit`) | Live host probing, titles, tech detection | package manager, or built with Go |
| `theHarvester` | Emails and hosts from OSINT sources | package manager, or cloned into its own virtualenv |

Built-in (Python standard library, no extra install): crt.sh lookup, Wayback Machine lookup, header/cookie/path checks.

## Installation

**Requirements:** a Linux system with `sudo`, internet access, and one of `apt`, `pacman` or `dnf`.

```bash
git clone https://github.com/deathgun-ssg/DeathProbe.git
cd DeathProbe
chmod +x deathprobe.sh
./deathprobe.sh
```

- The **first run** installs everything and asks for your `sudo` password once, so launch it from a terminal.
- Every run after that opens the GUI straight away.
- To force a reinstall of the dependencies: `./deathprobe.sh --reinstall`

### Supported package managers

| Family | Package manager |
|--------|-----------------|
| Kali, Debian, Ubuntu, Parrot | `apt` |
| Arch, Athena OS, BlackArch | `pacman` |
| Fedora | `dnf` |

## Usage

1. Run `./deathprobe.sh`.
2. Type a **domain**, **IP** or **URL** (for example `example.com`).
3. Choose **Passive**, **Active** or **Full**.
4. Tick the authorization checkbox to confirm you are allowed to test the target.
5. Press **Start** (or hit Enter).

Watch progress in the **Live Log** tab, and browse results in:

| Tab | Contents |
|-----|----------|
| Live Log | Real-time output of every stage |
| Info | WHOIS highlights, DNS records, emails |
| Subdomains | Every host found, its IPs, and which source found it |
| Live Web | URL, status code, title, technologies, server (double-click opens the URL) |
| Ports | Open ports with service and version |
| URLs | Interesting archived URLs and `robots.txt` paths |
| Findings | Issues sorted by severity |

Use **Stop** to cancel a running scan, and **Open results folder** to jump to the saved output.

## Output

Every scan creates its own folder:

```
~/deathprobe-results/<target>_<timestamp>/
├── report.md          # human-readable summary
├── results.json       # machine-readable results
├── whois.txt
├── theharvester.txt
├── wayback_all.txt
├── hosts.txt
├── httpx.jsonl
└── nmap_<ip>.xml
```

## Limitations

- **No API keys means fewer results.** Free sources find fewer subdomains than keyed ones.
- **Nmap scope.** At most 10 unique IPs are scanned per run, because many subdomains sit behind a CDN or shared hosting.
- **Web checks are leads, not proof.** Always confirm findings manually before reporting them.
- **Not a vulnerability scanner.** DeathProbe maps the attack surface. It does not exploit anything.
- Active scans send real traffic and may be logged or blocked by the target.

## Roadmap

Ideas under consideration, not promises:

- [ ] Directory fuzzing stage (`ffuf` / `feroxbuster`)
- [ ] `nuclei` template scan
- [ ] Optional settings tab for API keys
- [ ] Screenshot gallery of live hosts
- [ ] Export to Burp / ZAP scope
- [ ] Table sorting and filtering in the GUI

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `python3 tkinter missing` | `sudo apt install python3-tk` or `sudo pacman -S tk` |
| A tool shows ✘ in the toolbar | Run `./deathprobe.sh --reinstall`, or install that tool manually |
| `subfinder` / `httpx` missing | Make sure Go is installed (`go version`), then reinstall |
| First run doesn't ask for sudo | Run the script from a terminal, not by double-clicking |

## Project structure

```
DeathProbe/
├── deathprobe.sh   # installer + launcher (embeds the Python GUI app)
├── README.md
└── LICENSE
```

The Python GUI is embedded in the script and written to `~/.deathprobe/app.py` on every launch. To customize it, edit the block between `<<'PYEOF'` and `PYEOF`.

## Contributing

Issues and pull requests are welcome. If you add a recon stage, keep these principles:

1. It must work **without an API key**.
2. It must **fail gracefully**: a missing tool skips the stage, never crashes the scan.
3. It must respect the **Stop** button.

## Legal disclaimer

DeathProbe is intended for **authorized security testing and education only**. Running scans against systems without permission may be illegal in your country. The author and contributors accept **no responsibility** for misuse or damage caused by this tool. You are solely responsible for your actions.

## License

Released under the [MIT License](LICENSE).

## Author

**deathgun-ssg**: [github.com/deathgun-ssg](https://github.com/deathgun-ssg)

---

<div align="center">
If DeathProbe helped you, consider giving the repo a ⭐
</div>
