#!/usr/bin/env python3
"""wgm-web: riscatta un invito wgm dal browser.

Non e' esposto su internet: davanti c'e' un reverse proxy (Caddy) che fa HTTPS
e gli inoltra le richieste. Rotte:

    GET  /, /app.js, /style.css   la pagina (file in WGM_WEB_ROOT)
    POST /redeem                  token=CODICE&format=ios|macos|conf|qr
    GET  /dl/ID                   il file pronto (vedi sotto)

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
import html
import os
import re
import secrets
import subprocess
import syslog
import threading
import time
import uuid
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
FILE_NAME = re.sub(r"[^A-Za-z0-9_-]", "", TUNNEL).lower() or "wireguard"
TOKEN_RE = re.compile(r"[A-Z2-9]{26}")
FORMATS = ("ios", "macos", "conf", "qr")
MAX_BODY = 2048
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


def mobileconfig(conf, platform):
    """Profilo di configurazione Apple che installa il tunnel nell'app WireGuard.

    Formato: MOBILECONFIG.md del progetto wireguard-apple.
    """
    m = re.search(r"^Endpoint\s*=\s*(\S+)", conf, re.M)
    remote = m.group(1) if m else TUNNEL
    sub = "com.wireguard.ios" if platform == "ios" else "com.wireguard.macos"
    ident = "it.wgm." + FILE_NAME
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
		<dict>
			<key>PayloadDisplayName</key>
			<string>VPN</string>
			<key>PayloadType</key>
			<string>com.apple.vpn.managed</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>PayloadIdentifier</key>
			<string>{ident}.tunnel</string>
			<key>PayloadUUID</key>
			<string>{str(uuid.uuid4()).upper()}</string>
			<key>UserDefinedName</key>
			<string>{esc(TUNNEL)}</string>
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
	</array>
</dict>
</plist>
"""


def qr_page(conf):
    svg = subprocess.run(
        ["qrencode", "-t", "SVG", "-m", "2", "-o", "-"],
        input=conf.encode(), capture_output=True, check=True, timeout=10,
    ).stdout
    img = "data:image/svg+xml;base64," + base64.b64encode(svg).decode()
    dl = "data:application/octet-stream;base64," + base64.b64encode(conf.encode()).decode()
    return page("QR code WireGuard", f"""
<h1>Inquadra con il telefono</h1>
<p>Nell'app WireGuard: <b>+</b> &gt; <b>Crea da codice QR</b> (iPhone) oppure
<b>Scansiona da codice QR</b> (Android), e chiama il tunnel <b>{esc(TUNNEL)}</b>.</p>
<p class="qr"><img src="{img}" alt="QR code della configurazione"></p>
<p class="warn">Questo QR contiene la chiave privata del dispositivo: chiudi la
pagina appena hai finito. Il link non funziona piu', quindi ricaricare non serve.</p>
<p class="small"><a href="{dl}" download="{FILE_NAME}.conf">Scarica invece il file {FILE_NAME}.conf</a></p>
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
                    ["sudo", "-n", BIN, "redeem", token],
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
        if fmt == "qr":
            return self.send(200, "text/html; charset=utf-8", qr_page(conf))
        if fmt in ("ios", "macos"):
            did = dl_put(
                "application/x-apple-aspen-config", mobileconfig(conf, fmt).encode(),
                [("Content-Disposition", f'attachment; filename="{TUNNEL}.mobileconfig"')],
            )
        else:
            did = dl_put(
                "application/octet-stream", conf.encode(),
                [("Content-Disposition", f'attachment; filename="{FILE_NAME}.conf"')],
            )
        # 303: il browser segue il redirect con una GET (il codice resta nel POST)
        return self.send(303, "text/plain; charset=utf-8", "", [("Location", f"/dl/{did}")])


def main():
    syslog.openlog("wgm-web", 0, syslog.LOG_AUTH)
    ThreadingHTTPServer.daemon_threads = True
    srv = ThreadingHTTPServer((LISTEN, PORT), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
