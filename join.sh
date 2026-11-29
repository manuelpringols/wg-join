#!/usr/bin/env bash
# join.sh - entra in una VPN WireGuard gestita con wgm, usando un codice di invito.
#
# Il comando completo te lo da' chi ti invita ('sudo wgm invite NOME' sul server):
#
#   curl -fsSL https://raw.githubusercontent.com/manuelpringols/wg-join/main/join.sh \
#     | bash -s -- SERVER CODICE IMPRONTA [--nome NOME] [--qr]
#
#   SERVER     indirizzo del server
#   CODICE     codice monouso dell'invito (es. 7KQ3...)
#   IMPRONTA   impronta SSH ed25519 del server (SHA256:...): garantisce di
#              parlare col server giusto prima di inviargli la password
#   --nome     nome del tunnel su questo dispositivo (default: netserver)
#   --qr       non importa niente qui: mostra la configurazione come QR code
#              da inquadrare con l'app WireGuard del telefono
#
# macOS: installa un profilo di configurazione per l'app WireGuard. Linux: NetworkManager se c'e', altrimenti
# wg-quick. Windows: usa join.ps1.
#
# Lo script non contiene segreti: il server rilascia la configurazione solo con
# un codice valido e la password dell'utente wg. Tutti i controlli vengono fatti
# PRIMA di usare il codice, cosi' un problema locale non lo brucia.

set -euo pipefail
umask 077

die()  { echo "Errore: $*" >&2; exit 1; }
info() { echo "==> $*"; }

usage() {
  echo "Uso: bash join.sh SERVER CODICE IMPRONTA [--nome NOME] [--qr]" >&2
  exit 1
}

SERVER="" CODE="" FP="" NAME="netserver" QR=0 n=0
while (( $# )); do
  case $1 in
    --qr)      QR=1 ;;
    --nome)    shift; NAME=${1:-} ;;
    -h|--help) usage ;;
    -*)        die "opzione sconosciuta: $1" ;;
    *)
      n=$((n + 1))
      case $n in
        1) SERVER=$1 ;;
        2) CODE=$1 ;;
        3) FP=$1 ;;
        *) die "troppi argomenti" ;;
      esac ;;
  esac
  shift
done

[[ -n $SERVER && -n $CODE && -n $FP ]] || usage
[[ $SERVER =~ ^[A-Za-z0-9.-]+$ ]]               || die "indirizzo del server non valido: $SERVER"
[[ $CODE =~ ^[A-Za-z0-9-]{8,40}$ ]] || die "codice non valido: $CODE"
[[ $FP =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]]         || die "impronta del server non valida: $FP"
[[ $NAME =~ ^[A-Za-z0-9_-]{1,15}$ ]]            || die "nome del tunnel non valido (max 15 tra lettere, numeri, - e _)"

for c in ssh ssh-keyscan ssh-keygen; do
  command -v "$c" >/dev/null || die "manca il comando $c (client OpenSSH)"
done

# ------------------------------------------------ controlli prima del riscatto

MODE=""
OS=$(uname -s)
if (( QR )); then
  command -v qrencode >/dev/null ||
    die "serve qrencode (macOS: brew install qrencode; Debian/Ubuntu: sudo apt install qrencode)"
  MODE=qr
elif [[ $OS == Darwin ]]; then
  if ! open -Ra WireGuard 2>/dev/null; then
    echo "L'app WireGuard non e' installata: la apro nell'App Store." >&2
    echo "Installala, aprila una volta e poi rilancia questo comando (il codice non e' stato usato)." >&2
    open "macappstore://apps.apple.com/app/id1451685025" 2>/dev/null || true
    exit 1
  fi
  MODE=macos
elif [[ $OS == Linux ]]; then
  nm_state=$(nmcli -t -f RUNNING general 2>/dev/null || true)
  if command -v nmcli >/dev/null && [[ $nm_state == running ]]; then
    conns=$(nmcli -t -f NAME connection show 2>/dev/null || true)
    if grep -qxF "$NAME" <<<"$conns"; then
      die "esiste gia' una connessione chiamata '$NAME': scegli un altro nome con --nome"
    fi
    MODE=nm
  elif command -v wg-quick >/dev/null; then
    info "Per installare il tunnel serve sudo"
    sudo -v || die "sudo non disponibile"
    if sudo test -e "/etc/wireguard/$NAME.conf"; then
      die "esiste gia' /etc/wireguard/$NAME.conf: scegli un altro nome con --nome"
    fi
    MODE=wgquick
  else
    die "installa WireGuard (Debian/Ubuntu: sudo apt install wireguard-tools) e rilancia il comando"
  fi
else
  die "sistema non supportato: $OS (su Windows usa join.ps1)"
fi

# ------------------------------------------------ identita' del server

TMP=$(mktemp -d "${TMPDIR:-/tmp}/wgjoin.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
KH="$TMP/known_hosts"
CONF="$TMP/$NAME.conf"

info "Verifico l'identita' del server $SERVER"
ssh-keyscan -T 10 -t ed25519 "$SERVER" >"$KH" 2>/dev/null || true
[[ -s $KH ]] || die "non riesco a contattare $SERVER sulla porta 22"
got=$(ssh-keygen -lf "$KH" | awk 'NR == 1 { print $2 }')
if [[ $got != "$FP" ]]; then
  die "l'impronta del server ($got) non corrisponde a quella dell'invito: mi fermo, potrebbe essere un impostore"
fi
echo "    impronta corretta"

# ------------------------------------------------ riscatto dell'invito

echo
echo "Ora ti viene chiesta la password dell'utente wg (te la da' chi ti ha invitato)."
if ! ssh -T -F /dev/null \
      -o UserKnownHostsFile="$KH" -o GlobalKnownHostsFile=/dev/null \
      -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 \
      -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive \
      -o LogLevel=ERROR \
      "wg@$SERVER" "$CODE" </dev/null >"$CONF"; then
  die "il server ha rifiutato l'invito: codice sbagliato, scaduto o gia' usato, oppure password errata"
fi
grep -q '^\[Interface\]' "$CONF" && grep -q '^PrivateKey *=' "$CONF" ||
  die "il server non ha restituito una configurazione valida"
info "Configurazione ricevuta"

# Indirizzo del server dentro la VPN, per il test finale
VPN_IP=$(awk -F' *= *' '/^AllowedIPs/ { split($2, a, "[/,]"); print a[1]; exit }' "$CONF")

# Il codice ormai e' usato: se l'importazione fallisce, la configurazione va salvata
save_fallback() {
  local dest="$HOME/$NAME.conf"
  [[ -e $dest ]] && dest="$HOME/$NAME-$(date +%Y%m%d%H%M%S).conf"
  cp "$CONF" "$dest" && chmod 600 "$dest"
  echo >&2
  echo "Non sono riuscito a importarla da solo. La configurazione e' in:" >&2
  echo "    $dest" >&2
  echo "Importala a mano nell'app WireGuard e poi cancella il file (contiene la tua chiave privata)." >&2
  exit 1
}

ask_tty() {  # ask_tty "domanda" -> risposta (vuota se non c'e' un terminale)
  local r=""
  read -r -p "$1" r </dev/tty 2>/dev/null || true
  printf '%s' "$r"
}

test_vpn() {
  [[ -n $VPN_IP ]] || return 0
  info "Provo a raggiungere $VPN_IP attraverso la VPN"
  if ping -c 3 "$VPN_IP" >/dev/null 2>&1; then
    echo "    OK: sei dentro la VPN."
  else
    echo "    $VPN_IP non risponde: controlla che il tunnel '$NAME' sia attivo."
  fi
}

# ------------------------------------------------ importazione

case $MODE in
  qr)
    echo
    qrencode -t ansiutf8 <"$CONF"
    echo
    echo "Nell'app WireGuard del telefono: + > Crea da codice QR, inquadra e dai al tunnel il nome '$NAME'."
    ask_tty "Premi Invio quando hai finito (cancello il QR dallo schermo)... " >/dev/null
    printf '\033[3J\033[H\033[2J'
    echo "Fatto. La configurazione esiste ora solo sul telefono."
    ;;

  macos)
    # L'app WireGuard per macOS non apre i file .conf: si installa un profilo
    # di configurazione (formato MOBILECONFIG.md di wireguard-apple).
    PROFILE="$TMP/$NAME.mobileconfig"
    remote=$(awk -F' *= *' '/^Endpoint/ { print $2; exit }' "$CONF")
    xml_conf=$(sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' "$CONF")
    u1=$(uuidgen) u2=$(uuidgen)
    cat >"$PROFILE" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadDisplayName</key><string>$NAME (WireGuard)</string>
	<key>PayloadType</key><string>Configuration</string>
	<key>PayloadVersion</key><integer>1</integer>
	<key>PayloadIdentifier</key><string>it.wgm.$NAME</string>
	<key>PayloadUUID</key><string>$u1</string>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadDisplayName</key><string>VPN</string>
			<key>PayloadType</key><string>com.apple.vpn.managed</string>
			<key>PayloadVersion</key><integer>1</integer>
			<key>PayloadIdentifier</key><string>it.wgm.$NAME.tunnel</string>
			<key>PayloadUUID</key><string>$u2</string>
			<key>UserDefinedName</key><string>$NAME</string>
			<key>VPNType</key><string>VPN</string>
			<key>VPNSubType</key><string>com.wireguard.macos</string>
			<key>VendorConfig</key>
			<dict><key>WgQuickConfig</key><string>$xml_conf</string></dict>
			<key>VPN</key>
			<dict>
				<key>RemoteAddress</key><string>${remote:-$SERVER}</string>
				<key>AuthenticationMethod</key><string>Password</string>
			</dict>
		</dict>
	</array>
</dict>
</plist>
EOF
    info "Apro il profilo di configurazione"
    open "$PROFILE" || save_fallback
    echo
    echo "Ora vai in Impostazioni di Sistema > Generali > Gestione dispositivi (sui macOS"
    echo "meno recenti: Privacy e sicurezza > Profili), seleziona '$NAME (WireGuard)' e premi"
    echo "Installa. Poi apri l'app WireGuard e attiva il tunnel '$NAME'."
    r=$(ask_tty "Il tunnel '$NAME' compare in WireGuard? [S/n] ")
    case $r in n|N|no|NO) save_fallback ;; esac
    ask_tty "Attivalo e premi Invio per provarlo... " >/dev/null
    test_vpn
    ;;

  nm)
    info "Importo il tunnel in NetworkManager"
    if nmcli connection import type wireguard file "$CONF" >/dev/null 2>&1 ||
       sudo nmcli connection import type wireguard file "$CONF" >/dev/null; then
      nmcli connection up "$NAME" >/dev/null 2>&1 || sudo nmcli connection up "$NAME" >/dev/null || true
      echo "    connessione '$NAME' creata (si attiva/disattiva dalle impostazioni di rete)"
      test_vpn
    else
      save_fallback
    fi
    ;;

  wgquick)
    info "Installo /etc/wireguard/$NAME.conf"
    sudo install -m 600 -o root -g root "$CONF" "/etc/wireguard/$NAME.conf" || save_fallback
    if command -v systemctl >/dev/null; then
      sudo systemctl enable --now "wg-quick@$NAME" ||
        echo "Tunnel installato ma non avviato: prova con 'sudo wg-quick up $NAME'"
      echo "    tunnel attivo e avviato a ogni accensione (sudo systemctl disable --now wg-quick@$NAME per toglierlo)"
    else
      sudo wg-quick up "$NAME" || echo "Tunnel installato ma non avviato: prova con 'sudo wg-quick up $NAME'"
    fi
    test_vpn
    ;;
esac
