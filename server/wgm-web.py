#!/usr/bin/env python3
"""wgm-web: riscatta un invito wgm dal browser.

Non e' esposto su internet: davanti c'e' un reverse proxy (Caddy) che fa HTTPS
e gli inoltra le richieste. Rotte:

    GET  /, /app.js, /style.css   la pagina (file in WGM_WEB_ROOT)
    POST /redeem                  token=CODICE&format=ios|macos|conf|qr
    GET  /dl/ID                   il file pronto (vedi sotto)

Su una seconda porta (WGM_API_PORT, mai inoltrata dal reverse proxy) c'e'
un'API interna per i programmi fidati, es. il bot Discord:

    POST /api/invite   {"name": "..."}   header Authorization: Bearer SEGRETO
                       -> {"url": "https://.../#CODICE", "minutes": 15}

Il segreto sta in WGM_API_SECRET_FILE; se il file manca l'API resta spenta.

Dopo il riscatto il file non viene restituito subito: si risponde con un
redirect a /dl/ID, con ID casuale. Serve all'iPhone: quando l'utente tocca
"Consenti", iOS riscarica il profilo con una GET, senza codice. Il file resta
in memoria al massimo DL_TTL secondi e per DL_MAX scaricamenti, poi sparisce.

Il codice arriva nel corpo della richiesta (nel link sta dopo il #, che il
browser non invia mai al server), quindi non finisce in nessun log. Il servizio
gira come utente senza privilegi e puo' eseguire solo 'sudo wgm redeem'.
Ogni codice vale una volta sola: lo garantisce wgm.
"""

import base64
import hmac
import html
import io
import json
import os
import re
import secrets
import subprocess
import syslog
import threading
import time
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

BIN = os.environ.get("WGM_BIN", "/usr/local/bin/wgm")
LISTEN = os.environ.get("WGM_WEB_LISTEN", "127.0.0.1")
PORT = int(os.environ.get("WGM_WEB_PORT", "8099"))
ROOT = os.environ.get("WGM_WEB_ROOT", "/var/www/wgm")
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
TUNNEL = os.environ.get("WGM_TUNNEL_NAME", "NetServer")
FULL_TUNNEL = os.environ.get("WGM_FULL_NAME", TUNNEL + " Germania")
FILE_NAME = re.sub(r"[^A-Za-z0-9_-]", "", TUNNEL).lower() or "wireguard"
FULL_FILE = FILE_NAME + "-" + os.environ.get("WGM_FULL_SUFFIX", "de")
FULL_MARK = "### wgm: variante full tunnel ###"
TOKEN_RE = re.compile(r"[A-Z2-9]{26}")
FORMATS = ("ios", "macos", "conf", "qr")
MAX_BODY = 2048
API_PORT = int(os.environ.get("WGM_API_PORT", "8098"))
API_SECRET_FILE = os.environ.get("WGM_API_SECRET_FILE", "/etc/wgm/api.secret")
API_INVITE_MINUTES = 15
NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")
DL_TTL = 300
DL_MAX = 3

_downloads = {}  # id -> [scadenza, content-type, dati, header extra, scaricamenti rimasti]
_dl_lock = threading.Lock()


def dl_put(ctype, data, headers):
    did = secrets.token_urlsafe(24)
    with _dl_lock:
        now = time.time()
        for k in [k for k, v in _downloads.items() if v[0] < now]:
            del _downloads[k]
        _downloads[did] = [now + DL_TTL, ctype, data, headers, DL_MAX]
    return did


def dl_get(did, consume):
    with _dl_lock:
        item = _downloads.get(did)
        if not item or item[0] < time.time():
            _downloads.pop(did, None)
            return None
        if consume:
            item[4] -= 1
            if item[4] <= 0:
                del _downloads[did]
        return item[1], item[2], item[3]


def esc(s):
    return html.escape(s, quote=True)


def page(title, body):
    return f"""<!doctype html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{esc(title)}</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<main>
{body}
</main>
</body>
</html>
"""


def tunnel_payload(name, conf, sub, ident):
    m = re.search(r"^Endpoint\s*=\s*(\S+)", conf, re.M)
    remote = m.group(1) if m else name
    return f"""		<dict>
			<key>PayloadDisplayName</key>
			<string>VPN</string>
			<key>PayloadType</key>
			<string>com.apple.vpn.managed</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>PayloadIdentifier</key>
			<string>{ident}</string>
			<key>PayloadUUID</key>
			<string>{str(uuid.uuid4()).upper()}</string>
			<key>UserDefinedName</key>
			<string>{esc(name)}</string>
			<key>VPNType</key>
			<string>VPN</string>
			<key>VPNSubType</key>
			<string>{sub}</string>
			<key>VendorConfig</key>
			<dict>
				<key>WgQuickConfig</key>
				<string>{esc(conf)}</string>
			</dict>
			<key>VPN</key>
			<dict>
				<key>RemoteAddress</key>
				<string>{esc(remote)}</string>
				<key>AuthenticationMethod</key>
				<string>Password</string>
			</dict>
		</dict>
"""


def mobileconfig(tunnels, platform):
    """Profilo di configurazione Apple: un tunnel nell'app WireGuard per ogni
    elemento di tunnels [(nome, conf)]. Formato: MOBILECONFIG.md di wireguard-apple.
    """
    sub = "com.wireguard.ios" if platform == "ios" else "com.wireguard.macos"
    ident = "it.wgm." + FILE_NAME
    payloads = "".join(
        tunnel_payload(name, conf, sub, f"{ident}.tunnel{i}")
        for i, (name, conf) in enumerate(tunnels)
    )
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadDisplayName</key>
	<string>{esc(TUNNEL)} (WireGuard)</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
	<key>PayloadIdentifier</key>
	<string>{ident}</string>
	<key>PayloadUUID</key>
	<string>{str(uuid.uuid4()).upper()}</string>
	<key>PayloadContent</key>
	<array>
{payloads}	</array>
</dict>
</plist>
"""


def zip_confs(files):
    """Archivio .zip con piu' file .conf: le app WireGuard (Android, Windows,
    macOS) lo importano in un colpo solo."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for fname, conf in files:
            z.writestr(fname, conf)
    return buf.getvalue()


# Installatore per Windows, messo nello .zip accanto ai .conf (le app WireGuard
# ignorano i file che non finiscono in .conf). E' un .bat perche' basta un doppio
# clic; dentro c'e' PowerShell. Usa il meccanismo documentato in
# wireguard-windows/docs/enterprise.md: un .conf copiato in
# %ProgramFiles%\WireGuard\Data\Configurations viene cifrato e aggiunto all'app;
# il tunnel si attiva con 'wireguard /installtunnelservice <file>.conf.dpapi'.
BAT_HEAD = r"""@echo off
rem Installa nell'app WireGuard i tunnel della VPN (generato dalla pagina degli inviti).
rem Contiene la chiave privata di questo dispositivo: a fine installazione si cancella da solo.
fltmc >nul 2>&1 || (
  echo Serve l'autorizzazione di amministratore: conferma nella finestra che si apre.
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "$s = [IO.File]::ReadAllText('%~f0'); iex $s.Substring($s.IndexOf('#' + 'POWERSHELL'))"
echo.
pause
(goto) 2>nul & del "%~f0"
"""

PS_BODY = r"""#POWERSHELL (letto dalla riga powershell qui sopra: il .bat non arriva mai fin qui)
$ErrorActionPreference = 'Continue'
$Host.UI.RawUI.WindowTitle = 'Installazione VPN __TITLE__'
$wg = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
$dir = Join-Path $env:ProgramFiles 'WireGuard\Data\Configurations'
$tunnels = @(
__TUNNELS__
)
$main = $tunnels[0].Name

Write-Host "Installazione dei tunnel VPN __TITLE__`n"
if (-not (Test-Path $wg)) {
  $r = Read-Host "WireGuard non e' installato. Lo installo con winget? [S/n]"
  if ($r -notmatch '^(n|no)$' -and (Get-Command winget -ErrorAction SilentlyContinue)) {
    winget install --id WireGuard.WireGuard -e
  }
  if (-not (Test-Path $wg)) {
    Write-Host "Installa WireGuard da https://www.wireguard.com/install/ e poi rilancia questo file."
    Start-Process 'https://www.wireguard.com/install/'
    exit 1
  }
}

# Il servizio manager di WireGuard e' quello che importa i file nella cartella
$svc = Get-Service WireGuardManager -ErrorAction SilentlyContinue
if (-not $svc) { & $wg /installmanagerservice; Start-Sleep -Seconds 3 }
elseif ($svc.Status -ne 'Running') { Start-Service WireGuardManager; Start-Sleep -Seconds 2 }
for ($i = 0; $i -lt 20 -and -not (Test-Path $dir); $i++) { Start-Sleep -Seconds 1 }
if (-not (Test-Path $dir)) {
  Write-Host "Non trovo la cartella delle configurazioni di WireGuard: importa a mano i file .conf dello zip."
  exit 1
}

$old = @($tunnels | Where-Object { Test-Path (Join-Path $dir ($_.Name + '.conf.dpapi')) })
if ($old.Count) {
  $names = ($old | ForEach-Object { $_.Name }) -join ', '
  $r = Read-Host "In WireGuard esistono gia' i tunnel $names. Li sostituisco con quelli nuovi? [S/n]"
  if ($r -match '^(n|no)$') { Write-Host 'Nessuna modifica.'; exit 1 }
  foreach ($t in $old) {
    if (Get-Service ('WireGuardTunnel$' + $t.Name) -ErrorAction SilentlyContinue) {
      & $wg /uninstalltunnelservice $t.Name
      Start-Sleep -Seconds 2
    }
    Remove-Item -Force (Join-Path $dir ($t.Name + '.conf.dpapi'))
  }
}

Write-Host '==> Aggiungo i tunnel a WireGuard'
$utf8 = New-Object Text.UTF8Encoding $false
foreach ($t in $tunnels) {
  [IO.File]::WriteAllText((Join-Path $dir ($t.Name + '.conf')), ($t.Conf -replace "`r?`n", "`r`n"), $utf8)
}
$enc = Join-Path $dir ($main + '.conf.dpapi')
for ($i = 0; $i -lt 30 -and -not (Test-Path $enc); $i++) { Start-Sleep -Seconds 1 }
if (-not (Test-Path $enc)) {
  foreach ($t in $tunnels) { Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $dir ($t.Name + '.conf')) }
  Write-Host "WireGuard non ha preso le configurazioni: apri l'app WireGuard e importa a mano i file .conf dello zip."
  exit 1
}
Start-Sleep -Seconds 2

Write-Host "==> Attivo il tunnel $main"
& $wg /installtunnelservice $enc
Start-Sleep -Seconds 4
__PING__
Write-Host ''
Write-Host "Fatto. Nell'app WireGuard trovi:"
foreach ($t in $tunnels) { Write-Host ('  ' + $t.Name + ': ' + $t.Desc) }
Write-Host 'Se ne attivi uno, disattiva l''altro. Cancella anche lo .zip scaricato: contiene la tua chiave privata.'
Start-Process $wg
"""


def windows_installer(tunnels):
    """tunnels: [(nome_file_senza_estensione, conf, descrizione)] -> .bat (CRLF, ASCII)"""
    items = []
    for name, conf, desc in tunnels:
        # Here-string PowerShell: il testo non puo' contenere una riga che inizia con '@
        assert "\n'@" not in conf
        items.append(
            f"  @{{ Name = '{name}'; Desc = '{desc.replace(chr(39), chr(39) * 2)}'; Conf = @'\n{conf.rstrip()}\n'@ }}"
        )
    m = re.search(r"^AllowedIPs\s*=\s*([0-9.]+)/32", tunnels[0][1], re.M)
    ping = (
        f"if (Test-Connection -ComputerName {m.group(1)} -Count 3 -Quiet) "
        f"{{ Write-Host '    OK: il server {m.group(1)} risponde attraverso la VPN.' }} "
        f"else {{ Write-Host '    {m.group(1)} non risponde: controlla nell''app WireGuard che il tunnel sia attivo.' }}"
        if m else ""
    )
    body = (PS_BODY.replace("__TITLE__", TUNNEL)
            .replace("__TUNNELS__", ",\n".join(items))
            .replace("__PING__", ping))
    text = BAT_HEAD + "\n" + body
    return text.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii", "replace")


def qr_img(conf):
    svg = subprocess.run(
        ["qrencode", "-t", "SVG", "-m", "2", "-o", "-"],
        input=conf.encode(), capture_output=True, check=True, timeout=10,
    ).stdout
    return "data:image/svg+xml;base64," + base64.b64encode(svg).decode()


def qr_page(tunnels):
    blocks = []
    for i, (name, conf, fname, desc) in enumerate(tunnels, 1):
        dl = "data:application/octet-stream;base64," + base64.b64encode(conf.encode()).decode()
        num = f"{i}. " if len(tunnels) > 1 else ""
        blocks.append(f"""
<h2>{num}{esc(name)}</h2>
<p class="small">{esc(desc)}</p>
<p class="qr"><img src="{qr_img(conf)}" alt="QR code del tunnel {esc(name)}"></p>
<p class="small"><a href="{dl}" download="{fname}">Scarica invece il file {fname}</a></p>
""")
    many = len(tunnels) > 1
    return page("QR code WireGuard", f"""
<h1>Inquadra con il telefono</h1>
<p>Nell'app WireGuard: <b>+</b> &gt; <b>Crea da codice QR</b> (iPhone) oppure
<b>Scansiona da codice QR</b> (Android){" per ogni QR qui sotto, dando al tunnel il nome indicato" if many else ", e chiama il tunnel come indicato"}.</p>
{"".join(blocks)}
<p class="warn">Questi QR contengono la chiave privata del dispositivo: chiudi la
pagina appena hai finito. Il link non funziona piu', quindi ricaricare non serve.</p>
""")


NOT_FOUND_PAGE = page("Pagina non trovata", """
<h1>Pagina non trovata</h1>
<p>Se stavi installando la VPN, il file non e' piu' disponibile (resta pronto
solo per pochi minuti): chiedi un nuovo invito.</p>
""")

ERROR_PAGE = page("Link non valido", """
<h1>Link non valido o scaduto</h1>
<p>Ogni link funziona <b>una volta sola</b> e scade dopo pochi minuti.
Se l'hai gia' usato o e' passato troppo tempo, chiedi un nuovo invito.</p>
""")


class Handler(BaseHTTPRequestHandler):
    server_version = "wgm-web"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass  # nessun log delle richieste

    def client_ip(self):
        # Caddy aggiunge l'IP vero del client in fondo a X-Forwarded-For
        xff = self.headers.get("X-Forwarded-For", "")
        return xff.split(",")[-1].strip() or self.client_address[0]

    head_only = False

    def send(self, code, ctype, body, headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if not self.head_only:
            self.wfile.write(data)

    def do_HEAD(self):
        self.head_only = True
        self.do_GET()

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path.startswith("/dl/"):
            got = dl_get(path[4:], consume=not self.head_only)
            if not got:
                return self.send(404, "text/html; charset=utf-8", NOT_FOUND_PAGE)
            return self.send(200, got[0], got[1], got[2])
        item = STATIC.get(path)
        if not item:
            return self.send(404, "text/html; charset=utf-8", NOT_FOUND_PAGE)
        try:
            with open(os.path.join(ROOT, item[0]), "rb") as f:
                data = f.read()
        except OSError:
            return self.send(500, "text/plain; charset=utf-8", "error\n")
        self.send(200, item[1], data)

    def do_POST(self):
        if self.path != "/redeem":
            return self.send(404, "text/plain; charset=utf-8", "not found\n")
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if not 0 < n <= MAX_BODY:
            return self.send(400, "text/plain; charset=utf-8", "bad request\n")
        form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        token = re.sub(r"[\s-]", "", (form.get("token") or [""])[0]).upper()
        fmt = (form.get("format") or [""])[0]
        if fmt not in FORMATS:
            return self.send(400, "text/plain; charset=utf-8", "bad request\n")

        conf = None
        if TOKEN_RE.fullmatch(token):
            try:
                r = subprocess.run(
                    ["sudo", "-n", BIN, "redeem", token, "both"],
                    capture_output=True, text=True, timeout=60,
                )
                if r.returncode == 0 and "[Interface]" in r.stdout and "PrivateKey" in r.stdout:
                    conf = r.stdout
            except subprocess.TimeoutExpired:
                pass

        ip = self.client_ip()
        if conf is None:
            # Riga letta dalla jail fail2ban wgm-web
            syslog.syslog(syslog.LOG_WARNING, f"codice non valido da {ip}")
            time.sleep(2)
            return self.send(403, "text/html; charset=utf-8", ERROR_PAGE)

        syslog.syslog(syslog.LOG_INFO, f"invito riscattato da {ip} (formato {fmt})")
        # wgm redeem ... both: conf normale, poi (se attivo) la variante full tunnel
        split, _, full = conf.partition(FULL_MARK + "\n")
        split, full = split.strip() + "\n", full.strip()
        tunnels = [(TUNNEL, split, FILE_NAME + ".conf",
                    "Solo il traffico verso il server passa dalla VPN.")]
        if full:
            tunnels.append((FULL_TUNNEL, full + "\n", FULL_FILE + ".conf",
                            "Tutto il traffico passa dal server: navighi con il suo IP."))
        win = [(t[2][:-5], t[1], "solo il traffico verso il server" if i == 0 else "tutto il traffico, con l'IP del server")
               for i, t in enumerate(tunnels)]

        if fmt == "qr":
            return self.send(200, "text/html; charset=utf-8", qr_page(tunnels))
        if fmt in ("ios", "macos"):
            did = dl_put(
                "application/x-apple-aspen-config",
                mobileconfig([(t[0], t[1]) for t in tunnels], fmt).encode(),
                [("Content-Disposition", f'attachment; filename="{TUNNEL}.mobileconfig"')],
            )
        else:
            # .zip con i .conf (Android, Windows, Linux) e l'installatore per Windows
            files = [(t[2], t[1]) for t in tunnels]
            files.append(("installa-wireguard.bat", windows_installer(win)))
            did = dl_put(
                "application/zip", zip_confs(files),
                [("Content-Disposition", f'attachment; filename="{FILE_NAME}.zip"')],
            )
        # 303: il browser segue il redirect con una GET (il codice resta nel POST)
        return self.send(303, "text/plain; charset=utf-8", "", [("Location", f"/dl/{did}")])


class ApiHandler(BaseHTTPRequestHandler):
    """API interna: crea inviti per conto di programmi fidati (bot Discord)."""
    server_version = "wgm-api"
    sys_version = ""
    secret = b""

    def log_message(self, fmt, *args):
        pass

    def reply(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/api/invite":
            return self.reply(404, {"error": "not found"})
        auth = self.headers.get("Authorization", "")
        given = auth[7:].strip().encode() if auth.startswith("Bearer ") else b""
        if not self.secret or not hmac.compare_digest(given, self.secret):
            syslog.syslog(syslog.LOG_WARNING, f"api: autorizzazione rifiutata da {self.client_address[0]}")
            time.sleep(1)
            return self.reply(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if not 0 < n <= 512:
            return self.reply(400, {"error": "bad request"})
        try:
            name = json.loads(self.rfile.read(n)).get("name", "")
        except (ValueError, AttributeError):
            name = ""
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            return self.reply(400, {"error": "nome non valido"})
        try:
            r = subprocess.run(
                ["sudo", "-n", BIN, "invite-link", name, str(API_INVITE_MINUTES)],
                capture_output=True, text=True, timeout=30,
            )
        except subprocess.TimeoutExpired:
            return self.reply(502, {"error": "timeout"})
        url = r.stdout.strip()
        if r.returncode != 0 or not url.startswith("https://"):
            err = (r.stderr.strip().splitlines() or ["errore"])[-1].removeprefix("Errore: ")
            return self.reply(502, {"error": err[:200]})
        syslog.syslog(syslog.LOG_INFO, f"api: invito creato per {name}")
        return self.reply(200, {"url": url, "minutes": API_INVITE_MINUTES})


def start_api():
    try:
        with open(API_SECRET_FILE, "rb") as f:
            secret = f.read().strip()
    except OSError:
        return  # niente segreto: API spenta
    if len(secret) < 32:
        syslog.syslog(syslog.LOG_ERR, "api: segreto troppo corto (min 32 caratteri), API spenta")
        return
    ApiHandler.secret = secret
    api = ThreadingHTTPServer((LISTEN, API_PORT), ApiHandler)
    threading.Thread(target=api.serve_forever, daemon=True).start()


def main():
    syslog.openlog("wgm-web", 0, syslog.LOG_AUTH)
    ThreadingHTTPServer.daemon_threads = True
    start_api()
    srv = ThreadingHTTPServer((LISTEN, PORT), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
