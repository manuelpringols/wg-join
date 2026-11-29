# wg-join

Script per entrare in una VPN WireGuard gestita con `wgm`, usando un invito monouso.

Chi gestisce il server lancia `sudo wgm invite NOME` e ti manda un **link**
(`https://.../#CODICE`): aprilo dal browser del dispositivo che deve entrare nella VPN
e segui la pagina. Funziona una volta sola e scade dopo pochi minuti.

- **iPhone / iPad / Mac**: la pagina scarica un profilo di configurazione che aggiunge il tunnel all'app WireGuard.
- **Android / Windows / Linux**: scarica `netserver.zip` con i due tunnel (`netserver.conf`, `netserver-de.conf`)
  da importare nell'app. Su Windows dentro lo zip c'e' anche `installa-wireguard.bat`: con un doppio clic
  (e l'autorizzazione di amministratore) aggiunge i tunnel a WireGuard e attiva `netserver`, poi si cancella.
- **QR code**: per aggiungere un telefono inquadrando lo schermo di un computer.

La pagina e il servizio che la fa funzionare stanno in `server/` e si installano sul
server con `sudo wgm web-setup NOME.DOMINIO`.

## Da terminale (alternativa al link)

Serve anche la **password dell'utente `wg`**, oltre al comando stampato da `wgm invite`.

### macOS / Linux

Nel Terminale:

```bash
curl -fsSL https://raw.githubusercontent.com/manuelpringols/wg-join/main/join.sh | bash -s -- SERVER CODICE IMPRONTA
```

- **macOS**: serve l'app WireGuard dell'App Store; lo script apre un profilo di configurazione, tu lo installi da Impostazioni di Sistema.
- **Linux**: importa in NetworkManager se c'e', altrimenti installa un tunnel `wg-quick` (serve sudo).

### Windows

In PowerShell **aperto come amministratore**:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/manuelpringols/wg-join/main/join.ps1))) SERVER CODICE IMPRONTA
```

Se WireGuard manca, propone di installarlo con winget.

### Telefono (iPhone / Android)

Sul telefono non c'e' ssh: lancia il comando macOS/Linux da un computer aggiungendo `--qr`
(serve `qrencode`), poi inquadra il QR con l'app WireGuard (+ > Crea da codice QR).

## Sicurezza

- Niente segreti nel repo: indirizzo del server e codice arrivano dall'invito.
- Nel link il codice sta dopo il `#`, che il browser non invia mai al server: non finisce nei log.
  La pagina lo spedisce solo nel corpo della richiesta HTTPS quando premi il pulsante.
- Il codice e' casuale a ~128 bit, monouso e con scadenza; fail2ban banna chi prova codici a caso.
- L'impronta SSH del server viene verificata prima di inviare la password, quindi un
  server impostore non riceve ne' password ne' codice.
- Tutti i controlli locali avvengono prima di usare il codice: se manca qualcosa il codice resta valido.
- La chiave privata del dispositivo esiste solo sul dispositivo: il server ne cancella la copia
  appena l'invito e' riscattato.
