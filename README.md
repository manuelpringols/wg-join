# wg-join

Script per entrare in una VPN WireGuard gestita con `wgm`, usando un invito monouso.

Chi gestisce il server lancia `sudo wgm invite NOME` e ti manda:

- il **comando** da incollare (contiene indirizzo del server, codice e impronta del server);
- la **password dell'utente `wg`**, meglio su un canale diverso dal comando.

## macOS / Linux

Nel Terminale:

```bash
curl -fsSL https://raw.githubusercontent.com/manuelpringols/wg-join/main/join.sh | bash -s -- SERVER CODICE IMPRONTA
```

- **macOS**: serve l'app WireGuard dell'App Store; lo script apre la configurazione nell'app, tu confermi.
- **Linux**: importa in NetworkManager se c'e', altrimenti installa un tunnel `wg-quick` (serve sudo).

## Windows

In PowerShell **aperto come amministratore**:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/manuelpringols/wg-join/main/join.ps1))) SERVER CODICE IMPRONTA
```

Se WireGuard manca, propone di installarlo con winget.

## Telefono (iPhone / Android)

Sul telefono non c'e' ssh: lancia il comando macOS/Linux da un computer aggiungendo `--qr`
(serve `qrencode`), poi inquadra il QR con l'app WireGuard (+ > Crea da codice QR).

## Sicurezza

- Gli script non contengono segreti ne' l'indirizzo del server: arriva tutto dall'invito.
- L'impronta SSH del server viene verificata prima di inviare la password, quindi un
  server impostore non riceve ne' password ne' codice.
- Tutti i controlli locali avvengono prima di usare il codice: se manca qualcosa il codice resta valido.
- La chiave privata del dispositivo esiste solo sul dispositivo: il server ne cancella la copia
  appena l'invito e' riscattato.
