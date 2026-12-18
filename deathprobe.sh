#!/usr/bin/env bash
# =====================================================================
#  DeathProbe  -  one-file installer + launcher (GUI)
#  Run:  chmod +x deathprobe.sh && ./deathprobe.sh
#  First run installs everything (asks sudo password once). After that
#  it just opens the GUI.   Force reinstall:  ./deathprobe.sh --reinstall
#  Only use on targets you own or have written permission to test.
# =====================================================================
set -u
APP_DIR="$HOME/.deathprobe"
BIN_DIR="$APP_DIR/bin"
MARK="$APP_DIR/.installed"
mkdir -p "$APP_DIR" "$BIN_DIR" "$HOME/deathprobe-results"
export PATH="$BIN_DIR:$HOME/go/bin:$HOME/.local/bin:$PATH"

have() { command -v "$1" >/dev/null 2>&1; }
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
say() { printf '\n\033[1;36m[*] %s\033[0m\n' "$*"; }

pd_httpx() { have httpx && httpx -h 2>&1 | grep -qi projectdiscovery; }

install_all() {
  say "Installing system packages (one-time)..."
  if have pacman; then
    $SUDO pacman -S --needed --noconfirm whois nmap bind python tk git go curl \
      || $SUDO pacman -Sy --needed --noconfirm whois nmap bind python tk git go curl
    for p in subfinder httpx-toolkit httpx theharvester; do
      $SUDO pacman -S --needed --noconfirm "$p" >/dev/null 2>&1 || true
    done
  elif have apt-get; then
    $SUDO apt-get update -y
    $SUDO apt-get install -y whois nmap dnsutils python3 python3-tk python3-venv python3-pip git golang-go curl
    for p in subfinder httpx-toolkit theharvester; do
      $SUDO apt-get install -y "$p" >/dev/null 2>&1 || true
    done
  elif have dnf; then
    $SUDO dnf install -y whois nmap bind-utils python3 python3-tkinter git golang curl
  else
    echo "Unsupported package manager. Install manually: whois nmap dig python3-tk git go"
  fi

  if have go; then
    export GOBIN="$BIN_DIR" GOTOOLCHAIN=auto
    if ! have subfinder; then
      say "Building subfinder..."
      go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    fi
    if ! have httpx-toolkit && ! pd_httpx; then
      say "Building httpx..."
      go install github.com/projectdiscovery/httpx/cmd/httpx@latest
    fi
  else
    echo "Go not found - subfinder/httpx may be missing (the GUI falls back where it can)."
  fi

  if ! have theHarvester && ! have theharvester; then
    say "Installing theHarvester..."
    if [ ! -d "$APP_DIR/theHarvester" ]; then
      git clone --depth 1 https://github.com/laramies/theHarvester "$APP_DIR/theHarvester"
    fi
    python3 -m venv "$APP_DIR/th-venv" 2>/dev/null
    REQ="$APP_DIR/theHarvester/requirements/base.txt"
    [ -f "$REQ" ] || REQ="$APP_DIR/theHarvester/requirements.txt"
    "$APP_DIR/th-venv/bin/pip" install -q -r "$REQ" 2>/dev/null \
      || "$APP_DIR/th-venv/bin/pip" install -q "$APP_DIR/theHarvester" 2>/dev/null
    printf '#!/bin/sh\ncd "%s" || exit 1\nexec "%s" theHarvester.py "$@"\n' \
      "$APP_DIR/theHarvester" "$APP_DIR/th-venv/bin/python" > "$BIN_DIR/theHarvester"
    chmod +x "$BIN_DIR/theHarvester"
  fi

  if python3 -c "import tkinter" 2>/dev/null; then
    touch "$MARK"
  else
    echo "ERROR: python3 tkinter missing - install python3-tk (apt) / tk (pacman) and re-run."
    exit 1
  fi
}

if [ ! -f "$MARK" ] || [ "${1:-}" = "--reinstall" ]; then install_all; fi

# ---------------------------------------------------------------------
# GUI application (rewritten on every launch so updates apply)
# ---------------------------------------------------------------------
cat > "$APP_DIR/app.py" <<'PYEOF'
#!/usr/bin/env python3
import os, re, sys, json, ssl, time, shutil, socket, queue, threading, subprocess, datetime
import urllib.request, urllib.parse, urllib.error, webbrowser
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

HOME = os.path.expanduser("~")
os.environ["PATH"] = f"{HOME}/.deathprobe/bin:{HOME}/go/bin:{HOME}/.local/bin:" + os.environ.get("PATH", "")
OUT_ROOT = os.path.join(HOME, "deathprobe-results")
UA = "Mozilla/5.0 (X11; Linux x86_64) DeathProbe"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

RISKY = {21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
         5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
         11211: "Memcached", 27017: "MongoDB"}
SEV_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}


def find_httpx():
    p = shutil.which("httpx-toolkit")
    if p:
        return p
    p = shutil.which("httpx")
    if p:
        try:
            o = subprocess.run([p, "-h"], capture_output=True, text=True, timeout=10)
            if "projectdiscovery" in (o.stdout + o.stderr).lower():
                return p
        except Exception:
            pass
    return None


def find_harvester():
    return shutil.which("theHarvester") or shutil.which("theharvester")


def get(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    return urllib.request.urlopen(req, timeout=timeout, context=CTX)


def fetch(url, timeout=10):
    try:
        r = get(url, timeout)
        return r.status, r.headers, r.read(20000).decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read(20000).decode(errors="replace")
    except Exception:
        return None, None, ""


def parse_target(raw):
    raw = raw.strip()
    if not raw:
        return None, None
    if "://" not in raw:
        raw = "http://" + raw
    host = urllib.parse.urlparse(raw).hostname
    if not host:
        return None, None
    try:
        socket.inet_aton(host)
        return host, "ip"
    except OSError:
        return host.lower(), "domain"


class Recon:
    def __init__(self, raw, mode, q):
        self.q, self.mode = q, mode
        self.host, self.kind = parse_target(raw)
        self.stop = threading.Event()
        self.procs = set()
        self.subs, self.ips = {}, {}
        self.live, self.findings, self.ports = [], [], []
        self.urls, self.emails, self.infos = set(), set(), []
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.out = os.path.join(OUT_ROOT, f"{self.host}_{ts}")

    # ---------- plumbing ----------
    def log(self, m):
        self.q.put(("log", m))

    def row(self, table, values):
        self.q.put(("row", table, values))

    def info(self, src, detail):
        self.infos.append((src, detail))
        self.row("info", (src, detail))

    def finding(self, sev, target, title, detail=""):
        self.findings.append((sev, target, title, detail))
        self.row("find", (sev, target, title, detail))
        self.log(f"  [{sev}] {target}: {title}")

    def save(self, name, text):
        with open(os.path.join(self.out, name), "w", encoding="utf-8") as f:
            f.write(text)

    def run(self, cmd, timeout=600, echo=False):
        self.log("$ " + " ".join(cmd))
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, errors="replace")
        except Exception as e:
            self.log(f"  ! could not run: {e}")
            return ""
        self.procs.add(p)
        timer = threading.Timer(timeout, p.kill)
        timer.start()
        lines = []
        try:
            for line in p.stdout:
                lines.append(line)
                if echo:
                    self.log("  " + line.rstrip())
                if self.stop.is_set():
                    p.kill()
                    break
            p.wait()
        finally:
            timer.cancel()
            self.procs.discard(p)
        return "".join(lines)

    def add_subs(self, names, src):
        new = 0
        for n in names:
            n = n.strip().lower().strip(".")
            if not n or "*" in n or " " in n:
                continue
            if not (n == self.host or n.endswith("." + self.host)):
                continue
            if n not in self.subs:
                self.subs[n] = set()
                new += 1
            self.subs[n].add(src)
        self.log(f"  + {new} new subdomains from {src} (total {len(self.subs)})")

    def ensure_ips(self, hosts):
        todo = [h for h in hosts if h not in self.ips]

        def r(h):
            if self.kind == "ip" and h == self.host:
                return h, [h]
            try:
                return h, sorted(set(socket.gethostbyname_ex(h)[2]))
            except Exception:
                return h, []
        with ThreadPoolExecutor(40) as ex:
            for h, ips in ex.map(r, todo):
                self.ips[h] = ips

    def targets(self):
        return sorted(set(self.subs) | {self.host})

    # ---------- passive ----------
    def whois(self):
        if not shutil.which("whois"):
            return self.log("  whois not installed - skipped")
        out = self.run(["whois", self.host], 60)
        self.save("whois.txt", out)
        pat = r"\s*(Registrar|Registrant (Organization|Name)|Creation Date|Registry Expiry Date|Updated Date|Name Server|OrgName|NetName|CIDR|Country|descr)\b"
        for l in [l.strip() for l in out.splitlines() if re.match(pat, l, re.I)][:25]:
            self.info("WHOIS", l)

    def dns(self):
        for t in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]:
            if shutil.which("dig"):
                o = self.run(["dig", "+short", t, self.host], 20).strip()
                for l in o.splitlines():
                    self.info(f"DNS {t}", l)
            elif t == "A":
                try:
                    for ip in socket.gethostbyname_ex(self.host)[2]:
                        self.info("DNS A", ip)
                except Exception:
                    pass

    def rdns(self):
        try:
            self.info("Reverse DNS", socket.gethostbyaddr(self.host)[0])
        except Exception:
            self.log("  no PTR record")

    def crtsh(self):
        try:
            data = json.load(get(f"https://crt.sh/?q=%25.{self.host}&output=json", 60))
            names = set()
            for r in data:
                for n in r.get("name_value", "").splitlines():
                    names.add(n.strip().lower().lstrip("*."))
            self.add_subs(names, "crt.sh")
        except Exception as e:
            self.log(f"  ! crt.sh failed: {e}")

    def subfinder(self):
        sf = shutil.which("subfinder")
        if not sf:
            return self.log("  subfinder not installed - skipped")
        o = self.run([sf, "-d", self.host, "-silent", "-all", "-max-time", "4"], 360)
        self.add_subs(o.split(), "subfinder")

    def harvester(self):
        hv = find_harvester()
        if not hv:
            return self.log("  theHarvester not installed - skipped")
        src = "anubis,crtsh,hackertarget,otx,rapiddns,threatminer,urlscan,duckduckgo"
        o = self.run([hv, "-d", self.host, "-b", src, "-l", "200"], 600)
        self.save("theharvester.txt", o)
        emails = {e.lower() for e in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", o) if self.host in e.lower()}
        hosts = set(re.findall(r"[a-z0-9._-]+\." + re.escape(self.host), o, re.I))
        self.add_subs(hosts, "theHarvester")
        for e in sorted(emails - self.emails):
            self.info("Email", e)
        self.emails |= emails

    def wayback(self):
        q = urllib.parse.urlencode({"url": f"*.{self.host}/*", "output": "text", "fl": "original",
                                    "collapse": "urlkey", "limit": "5000"})
        try:
            urls = get("https://web.archive.org/cdx/search/cdx?" + q, 90).read().decode(errors="replace").split()
        except Exception as e:
            return self.log(f"  ! Wayback failed: {e}")
        self.save("wayback_all.txt", "\n".join(urls))
        hosts = {urllib.parse.urlparse(u).hostname or "" for u in urls}
        self.add_subs(hosts, "wayback")
        ext = re.compile(r"\.(js|json|xml|bak|sql|zip|old|env|config|conf|log|txt|php|asp|aspx|jsp)(\?|$)", re.I)
        kw = re.compile(r"(admin|login|api|upload|backup|debug|test|dev|internal|token|redirect|callback)", re.I)
        for u in urls:
            if "?" in u or ext.search(u) or kw.search(u):
                self.urls.add(u)
        for u in sorted(self.urls)[:800]:
            self.row("urls", (u,))
        self.log(f"  {len(urls)} archived URLs, {len(self.urls)} look interesting")

    def resolve(self):
        hosts = self.targets()
        self.ensure_ips(hosts)
        self.q.put(("clear", "subs"))
        for h in hosts:
            self.row("subs", (h, ", ".join(self.ips.get(h, [])) or "-", ", ".join(sorted(self.subs.get(h, [])))))
        self.log(f"  {sum(1 for h in hosts if self.ips.get(h))}/{len(hosts)} hosts resolve")

    # ---------- active ----------
    def py_probe(self, h):
        for sch in ("https", "http"):
            st, hd, body = fetch(f"{sch}://{h}")
            if st is None:
                continue
            m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            return [(f"{sch}://{h}", st, m.group(1).strip()[:80] if m else "", "", hd.get("Server", ""))]
        return []

    def probe(self):
        hosts = self.targets()
        self.save("hosts.txt", "\n".join(hosts))
        hx = find_httpx()
        rows = []
        if hx:
            cmd = [hx, "-l", os.path.join(self.out, "hosts.txt"), "-silent", "-json", "-sc", "-title", "-td",
                   "-server", "-fr", "-timeout", "10", "-threads", "50", "-p", "80,443,8080,8443,8000,8888,3000"]
            o = self.run(cmd, 900)
            self.save("httpx.jsonl", o)
            for line in o.splitlines():
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                rows.append((d.get("url", ""), d.get("status_code", ""), (d.get("title") or "")[:80],
                             ",".join(d.get("tech") or []), d.get("webserver", "")))
        else:
            self.log("  httpx not installed - using built-in basic probe")
            with ThreadPoolExecutor(30) as ex:
                for r in ex.map(self.py_probe, hosts):
                    rows += r
        seen = set()
        for r in rows:
            if r[0] and r[0] not in seen:
                seen.add(r[0])
                self.live.append(r[0])
                self.row("web", r)
        self.log(f"  {len(self.live)} live web services")

    def portscan(self):
        if not shutil.which("nmap"):
            return self.log("  nmap not installed - skipped")
        live_hosts = {urllib.parse.urlparse(u).hostname for u in self.live}
        hosts = [h for h in self.targets() if h in live_hosts] or self.targets()
        self.ensure_ips(hosts)
        ip_map = {}
        for h in hosts:
            for ip in self.ips.get(h, []):
                ip_map.setdefault(ip, []).append(h)
        ips = list(ip_map)[:10]
        if len(ip_map) > 10:
            self.log(f"  scanning first 10 of {len(ip_map)} unique IPs (CDN/shared hosting is common)")

        def scan(ip):
            xml = os.path.join(self.out, f"nmap_{ip}.xml")
            self.run(["nmap", "-sV", "-T4", "--top-ports", "1000", "-Pn", "--open", "-oX", xml, ip], 1200)
            try:
                root = ET.parse(xml).getroot()
            except Exception:
                return
            for p in root.iter("port"):
                st = p.find("state")
                if st is None or st.get("state") != "open":
                    continue
                sv = p.find("service")
                name = sv.get("name", "") if sv is not None else ""
                ver = " ".join(x for x in [sv.get("product"), sv.get("version")] if x) if sv is not None else ""
                port = int(p.get("portid"))
                self.ports.append((ip, port, name, ver))
                self.row("ports", (f"{ip} ({', '.join(ip_map[ip][:2])})", port, name, ver))
                if port in RISKY:
                    self.finding("Medium", ip, f"Exposed {RISKY[port]} on port {port}", ver)
        with ThreadPoolExecutor(3) as ex:
            list(ex.map(scan, ips))

    def webchecks(self):
        bases = sorted({"{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(u)) for u in self.live})[:25]
        with ThreadPoolExecutor(8) as ex:
            list(ex.map(self.check_one, bases))

    def check_one(self, base):
        if self.stop.is_set():
            return
        st, hd, _ = fetch(base)
        if st is None:
            return
        miss = []
        if base.startswith("https") and not hd.get("Strict-Transport-Security"):
            miss.append("HSTS")
        csp = hd.get("Content-Security-Policy", "")
        if not csp:
            miss.append("CSP")
        if not hd.get("X-Frame-Options") and "frame-ancestors" not in csp:
            miss.append("X-Frame-Options")
        if not hd.get("X-Content-Type-Options"):
            miss.append("X-Content-Type-Options")
        if not hd.get("Referrer-Policy"):
            miss.append("Referrer-Policy")
        if miss:
            self.finding("Low" if ("CSP" in miss or "HSTS" in miss or "X-Frame-Options" in miss) else "Info",
                         base, "Missing security headers", ", ".join(miss))
        for hname in ("Server", "X-Powered-By", "X-AspNet-Version"):
            v = hd.get(hname, "")
            if v and re.search(r"\d+\.\d+", v):
                self.finding("Info", base, f"Version disclosure ({hname})", v)
        for c in (hd.get_all("Set-Cookie") or []):
            flags = c.lower()
            bad = [f for f, k in (("HttpOnly", "httponly"), ("Secure", "secure"), ("SameSite", "samesite")) if k not in flags]
            if bad:
                self.finding("Low", base, f"Cookie {c.split('=')[0]} missing flags", ", ".join(bad))
        checks = [
            ("/.git/HEAD", "High", "Exposed .git directory", lambda s, b: s == 200 and b.strip().startswith("ref:")),
            ("/.env", "High", "Exposed .env file",
             lambda s, b: s == 200 and re.search(r"^[A-Z][A-Z0-9_]+=", b, re.M) and "<html" not in b.lower()),
            ("/server-status", "Medium", "Apache server-status exposed", lambda s, b: s == 200 and "Apache Server Status" in b),
            ("/phpinfo.php", "Medium", "phpinfo() exposed", lambda s, b: s == 200 and "phpinfo()" in b),
            ("/.well-known/security.txt", "Info", "security.txt present", lambda s, b: s == 200 and "contact" in b.lower()),
            ("/sitemap.xml", "Info", "sitemap.xml present", lambda s, b: s == 200 and ("<urlset" in b or "<sitemapindex" in b)),
        ]
        for path, sev, title, ok in checks:
            s, _, b = fetch(base + path, 8)
            if s is not None and ok(s, b):
                self.finding(sev, base + path, title)
        s, _, b = fetch(base + "/robots.txt", 8)
        if s == 200 and "disallow" in b.lower() and "<html" not in b.lower():
            paths = [l.split(":", 1)[1].strip() for l in b.splitlines() if l.lower().startswith("disallow:") and l.split(":", 1)[1].strip()]
            for p in paths[:50]:
                u = base + p
                if u not in self.urls:
                    self.urls.add(u)
                    self.row("urls", (u + "   [robots.txt]",))
            if paths:
                self.finding("Info", base + "/robots.txt", f"{len(paths)} disallowed paths (added to URLs tab)")

    # ---------- report ----------
    def report(self):
        L = [f"# Recon report: {self.host}", f"Mode: {self.mode}  |  {datetime.datetime.now():%Y-%m-%d %H:%M}", ""]
        L += ["## Findings"] + [f"- **{s}** `{t}` - {ti} {d}" for s, t, ti, d in sorted(self.findings, key=lambda x: SEV_ORDER[x[0]])]
        L += ["", f"## Subdomains ({len(self.subs)})"] + [f"- {h}  {', '.join(self.ips.get(h, []))}" for h in sorted(self.subs)]
        L += ["", f"## Live web ({len(self.live)})"] + [f"- {u}" for u in self.live]
        L += ["", "## Open ports"] + [f"- {i}:{p} {n} {v}" for i, p, n, v in self.ports]
        L += ["", "## Info"] + [f"- {a}: {b}" for a, b in self.infos]
        L += ["", f"## Interesting URLs ({len(self.urls)})"] + [f"- {u}" for u in sorted(self.urls)[:500]]
        self.save("report.md", "\n".join(L))
        self.save("results.json", json.dumps({"target": self.host, "subdomains": {h: self.ips.get(h, []) for h in self.subs},
                                              "live": self.live, "ports": self.ports, "findings": self.findings,
                                              "emails": sorted(self.emails), "urls": sorted(self.urls)}, indent=2))
        self.log(f"Report saved: {self.out}")

    # ---------- orchestration ----------
    def main(self):
        try:
            os.makedirs(self.out, exist_ok=True)
            passive = self.mode in ("Passive", "Full")
            active = self.mode in ("Active", "Full")
            steps = []
            if passive:
                steps.append(("WHOIS", self.whois))
                if self.kind == "domain":
                    steps += [("DNS records", self.dns), ("Certificate transparency", self.crtsh),
                              ("Subfinder", self.subfinder), ("theHarvester", self.harvester),
                              ("Wayback URLs", self.wayback), ("Resolving hosts", self.resolve)]
                else:
                    steps.append(("Reverse DNS", self.rdns))
            if active:
                steps += [("Probing web servers", self.probe), ("Port scan", self.portscan),
                          ("Web checks", self.webchecks)]
            steps.append(("Writing report", self.report))
            for i, (name, fn) in enumerate(steps):
                if self.stop.is_set():
                    self.log("Stopped by user.")
                    break
                self.q.put(("prog", 100 * i / len(steps), f"{name}..."))
                self.log(f"\n=== {name} ===")
                try:
                    fn()
                except Exception as e:
                    self.log(f"  ! {name} failed: {e}")
            if self.stop.is_set():
                try:
                    self.report()
                except Exception:
                    pass
        except Exception as e:
            self.log(f"FATAL: {e}")
        self.q.put(("done", self.out))


class App:
    TABLES = {
        "info": ("Info", (("Source", 150), ("Detail", 850))),
        "subs": ("Subdomains", (("Subdomain", 340), ("IPs", 260), ("Found by", 300))),
        "web": ("Live Web", (("URL", 340), ("Status", 60), ("Title", 240), ("Tech", 240), ("Server", 120))),
        "ports": ("Ports", (("Host / IP", 320), ("Port", 70), ("Service", 140), ("Version", 400))),
        "urls": ("URLs", (("Interesting URL", 1000),)),
        "find": ("Findings", (("Severity", 80), ("Target", 300), ("Finding", 300), ("Detail", 300))),
    }

    def __init__(self, root):
        self.root = root
        root.title("DeathProbe")
        root.geometry("1200x780")
        try:
            ttk.Style().theme_use("clam")
        except Exception:
            pass
        self.q, self.job, self.outdir = queue.Queue(), None, OUT_ROOT

        top = ttk.Frame(root, padding=10)
        top.pack(fill="x")
        ttk.Label(top, text="Target  (domain / IP / URL)").grid(row=0, column=0, sticky="w")
        self.target = tk.StringVar()
        e = ttk.Entry(top, textvariable=self.target, font=("TkDefaultFont", 12))
        e.grid(row=1, column=0, sticky="we", padx=(0, 10))
        e.bind("<Return>", lambda _e: self.start())
        e.focus()
        self.mode = tk.StringVar(value="Full")
        mf = ttk.Frame(top)
        mf.grid(row=1, column=1)
        for m in ("Passive", "Active", "Full"):
            ttk.Radiobutton(mf, text=m, variable=self.mode, value=m).pack(side="left", padx=4)
        self.btn = ttk.Button(top, text="▶ Start", command=self.start)
        self.btn.grid(row=1, column=2, padx=4)
        self.stopb = ttk.Button(top, text="■ Stop", command=self.stop, state="disabled")
        self.stopb.grid(row=1, column=3, padx=4)
        ttk.Button(top, text="Open results folder", command=self.open_dir).grid(row=1, column=4, padx=4)
        self.auth = tk.BooleanVar()
        ttk.Checkbutton(top, text="I own this target or have written permission to test it",
                        variable=self.auth).grid(row=2, column=0, columnspan=5, sticky="w", pady=(6, 0))
        top.columnconfigure(0, weight=1)

        tools = {"whois": shutil.which("whois"), "dig": shutil.which("dig"), "subfinder": shutil.which("subfinder"),
                 "httpx": find_httpx(), "theHarvester": find_harvester(), "nmap": shutil.which("nmap")}
        ttk.Label(root, text="Tools:  " + "   ".join(("✔ " if v else "✘ ") + k for k, v in tools.items()),
                  padding=(10, 0)).pack(anchor="w")

        self.nb = ttk.Notebook(root)
        self.nb.pack(fill="both", expand=True, padx=10, pady=8)
        lf = ttk.Frame(self.nb)
        self.nb.add(lf, text="Live Log")
        self.logw = scrolledtext.ScrolledText(lf, bg="#111", fg="#d6d6d6", insertbackground="white",
                                              font=("monospace", 10), wrap="word")
        self.logw.pack(fill="both", expand=True)
        self.trees = {}
        for key, (title, cols) in self.TABLES.items():
            f = ttk.Frame(self.nb)
            self.nb.add(f, text=title)
            t = ttk.Treeview(f, columns=[c[0] for c in cols], show="headings")
            for n, w in cols:
                t.heading(n, text=n)
                t.column(n, width=w, anchor="w")
            sb = ttk.Scrollbar(f, orient="vertical", command=t.yview)
            t.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            t.pack(fill="both", expand=True)
            self.trees[key] = t
        for sev, col in (("High", "#c0392b"), ("Medium", "#d35400"), ("Low", "#b7950b"), ("Info", "#7f8c8d")):
            self.trees["find"].tag_configure(sev, foreground=col)
        self.trees["web"].bind("<Double-1>", self.open_url)

        bot = ttk.Frame(root, padding=(10, 0, 10, 10))
        bot.pack(fill="x")
        self.pb = ttk.Progressbar(bot, maximum=100)
        self.pb.pack(side="left", fill="x", expand=True)
        self.status = tk.StringVar(value="Idle")
        ttk.Label(bot, textvariable=self.status, width=34).pack(side="left", padx=8)
        self.poll()

    def open_url(self, _e):
        t = self.trees["web"]
        sel = t.selection()
        if sel:
            webbrowser.open(t.item(sel[0])["values"][0])

    def open_dir(self):
        subprocess.Popen(["xdg-open", self.outdir], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def start(self):
        if self.job:
            return
        host, _ = parse_target(self.target.get())
        if not host:
            return messagebox.showwarning("Target", "Enter a domain, IP or URL.")
        if not self.auth.get():
            return messagebox.showwarning("Authorization", "Tick the authorization box first.")
        for t in self.trees.values():
            t.delete(*t.get_children())
        self.logw.delete("1.0", "end")
        self.job = Recon(self.target.get(), self.mode.get(), self.q)
        self.outdir = self.job.out
        self.btn.config(state="disabled")
        self.stopb.config(state="normal")
        self.logw.insert("end", f"Target: {self.job.host} ({self.job.kind})  Mode: {self.mode.get()}\n")
        threading.Thread(target=self.job.main, daemon=True).start()

    def stop(self):
        if self.job:
            self.job.stop.set()
            for p in list(self.job.procs):
                try:
                    p.kill()
                except Exception:
                    pass
            self.status.set("Stopping...")

    def poll(self):
        try:
            while True:
                m = self.q.get_nowait()
                k = m[0]
                if k == "log":
                    self.logw.insert("end", m[1] + "\n")
                    self.logw.see("end")
                elif k == "row":
                    tags = (m[2][0],) if m[1] == "find" else ()
                    self.trees[m[1]].insert("", "end", values=m[2], tags=tags)
                elif k == "clear":
                    self.trees[m[1]].delete(*self.trees[m[1]].get_children())
                elif k == "prog":
                    self.pb["value"] = m[1]
                    self.status.set(m[2])
                elif k == "done":
                    self.pb["value"] = 100
                    self.status.set("Done - saved to " + os.path.basename(m[1]))
                    self.job = None
                    self.btn.config(state="normal")
                    self.stopb.config(state="disabled")
        except queue.Empty:
            pass
        self.root.after(100, self.poll)


if __name__ == "__main__":
    r = tk.Tk()
    App(r)
    r.mainloop()
PYEOF

exec python3 "$APP_DIR/app.py"
