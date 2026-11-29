# join.ps1 - entra in una VPN WireGuard gestita con wgm, usando un codice di invito (Windows).
#
# Il comando completo te lo da' chi ti invita ('sudo wgm invite NOME' sul server).
# Va eseguito in PowerShell aperto come amministratore:
#
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/manuelpringols/wg-join/main/join.ps1))) SERVER CODICE IMPRONTA
#
#   SERVER     indirizzo del server
#   CODICE     codice monouso dell'invito (es. ABCD-EFGH)
#   IMPRONTA   impronta SSH ed25519 del server (SHA256:...): garantisce di
#              parlare col server giusto prima di inviargli la password
#   -Name      nome del tunnel su questo PC (default: netserver)
#
# Lo script non contiene segreti. Tutti i controlli vengono fatti PRIMA di usare
# il codice, cosi' un problema locale non lo brucia.

param(
  [Parameter(Mandatory = $true, Position = 0)][string]$Server,
  [Parameter(Mandatory = $true, Position = 1)][string]$Code,
  [Parameter(Mandatory = $true, Position = 2)][string]$Fingerprint,
  [string]$Name = 'netserver'
)

# 'Continue' e non 'Stop': in Windows PowerShell 5.1 con 'Stop' qualsiasi riga
# scritta su stderr da ssh/ssh-keyscan diventerebbe un errore fatale.
$ErrorActionPreference = 'Continue'

function Info($msg) { Write-Host "==> $msg" }

if ($Server -notmatch '^[A-Za-z0-9.-]+$')                { throw "indirizzo del server non valido: $Server" }
if ($Code -notmatch '^[A-Za-z0-9]{4}-?[A-Za-z0-9]{4}$')  { throw "codice non valido: $Code" }
if ($Fingerprint -cnotmatch '^SHA256:[A-Za-z0-9+/]{43}$') { throw "impronta del server non valida: $Fingerprint" }
if ($Name -notmatch '^[A-Za-z0-9_-]{1,32}$')             { throw "nome del tunnel non valido (lettere, numeri, - e _)" }

# ------------------------------------------------ controlli prima del riscatto

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "apri PowerShell come amministratore (tasto destro > Esegui come amministratore) e rilancia il comando"
}

foreach ($c in 'ssh', 'ssh-keyscan', 'ssh-keygen') {
  if (-not (Get-Command $c -ErrorAction SilentlyContinue)) {
    throw "manca ${c}: installa 'Client OpenSSH' da Impostazioni > App > Funzionalita' facoltative"
  }
}

$wg = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
if (-not (Test-Path $wg)) {
  $r = Read-Host "WireGuard non e' installato. Lo installo con winget? [S/n]"
  if ($r -match '^(n|no)$') { throw "installa WireGuard da https://www.wireguard.com/install/ e rilancia il comando" }
  & winget install --id WireGuard.WireGuard -e
  if (-not (Test-Path $wg)) { throw "installazione di WireGuard non riuscita: installalo a mano e rilancia il comando" }
}

if (Get-Service -Name "WireGuardTunnel`$$Name" -ErrorAction SilentlyContinue) {
  throw "esiste gia' un tunnel chiamato '$Name': scegli un altro nome con -Name"
}

# Cartella temporanea leggibile solo da amministratori e SYSTEM, in un percorso
# senza spazi (ssh tratta gli spazi in UserKnownHostsFile come separatori).
$tmp = Join-Path $env:ProgramData ("wgjoin-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
& icacls $tmp /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null

try {
  # ---------------------------------------------- identita' del server
  Info "Verifico l'identita' del server $Server"
  $kh = Join-Path $tmp 'known_hosts'
  $scan = @(& ssh-keyscan -T 10 -t ed25519 $Server 2>$null) | Where-Object { $_ -and -not $_.StartsWith('#') }
  if (-not $scan) { throw "non riesco a contattare $Server sulla porta 22" }
  [IO.File]::WriteAllLines($kh, [string[]]$scan)
  $got = ((& ssh-keygen -lf $kh) | Select-Object -First 1).Split(' ')[1]
  if ($got -cne $Fingerprint) {
    throw "l'impronta del server ($got) non corrisponde a quella dell'invito: mi fermo, potrebbe essere un impostore"
  }
  Write-Host "    impronta corretta"

  # ---------------------------------------------- riscatto dell'invito
  Write-Host ""
  Write-Host "Ora ti viene chiesta la password dell'utente wg (te la da' chi ti ha invitato)."
  $khSsh = $kh -replace '\\', '/'
  $out = @(& ssh -T `
      -o "UserKnownHostsFile=$khSsh" -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 `
      -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive `
      -o LogLevel=ERROR "wg@$Server" $Code)
  $ok = ($LASTEXITCODE -eq 0)
  $text = ($out -join "`n") + "`n"
  if (-not $ok -or $text -notmatch '(?m)^\[Interface\]' -or $text -notmatch '(?m)^PrivateKey *=') {
    throw "il server ha rifiutato l'invito: codice sbagliato, scaduto o gia' usato, oppure password errata"
  }
  Info "Configurazione ricevuta"

  $vpnIp = $null
  if ($text -match '(?m)^AllowedIPs *= *([0-9.]+)') { $vpnIp = $Matches[1] }

  # ---------------------------------------------- importazione
  # I tunnel dell'app stanno in Data\Configurations: WireGuard cifra da solo i
  # file .conf messi li' e li mostra nella sua finestra.
  $cfgDir = Join-Path $env:ProgramFiles 'WireGuard\Data\Configurations'
  if (-not (Test-Path $cfgDir)) { New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null }
  $conf = Join-Path $cfgDir "$Name.conf"
  [IO.File]::WriteAllText($conf, $text.Replace("`n", "`r`n"), (New-Object Text.UTF8Encoding($false)))

  Info "Installo e avvio il tunnel '$Name'"
  & $wg /installtunnelservice $conf
  Start-Sleep -Seconds 3
  $svc = Get-Service -Name "WireGuardTunnel`$$Name" -ErrorAction SilentlyContinue
  if (-not $svc -or $svc.Status -ne 'Running') {
    $desk = Join-Path ([Environment]::GetFolderPath('Desktop')) "$Name.conf"
    # Dal testo e non dal file: WireGuard potrebbe averlo gia' cifrato e rinominato
    [IO.File]::WriteAllText($desk, $text.Replace("`n", "`r`n"), (New-Object Text.UTF8Encoding($false)))
    Write-Host ""
    Write-Host "Non sono riuscito ad avviare il tunnel da solo. La configurazione e' in:" -ForegroundColor Yellow
    Write-Host "    $desk"
    Write-Host "Importala dall'app WireGuard (Importa tunnel da file) e poi cancella il file: contiene la tua chiave privata."
    return
  }
  Write-Host "    tunnel attivo (lo trovi nell'app WireGuard)"

  if ($vpnIp) {
    Info "Provo a raggiungere $vpnIp attraverso la VPN"
    if (Test-Connection -ComputerName $vpnIp -Count 3 -Quiet) {
      Write-Host "    OK: sei dentro la VPN."
    } else {
      Write-Host "    $vpnIp non risponde: controlla che il tunnel '$Name' sia attivo nell'app WireGuard."
    }
  }
}
finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
