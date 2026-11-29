// Pagina degli inviti wgm: legge il codice dal # del link (che il browser non
// invia mai al server), riconosce il dispositivo e propone il formato giusto.
(function () {
  "use strict";

  var token = decodeURIComponent(location.hash.slice(1)).replace(/[\s-]/g, "").toUpperCase();
  if (!/^[A-Z2-9]{26}$/.test(token)) {
    document.getElementById("missing").hidden = false;
    return;
  }
  document.getElementById("invite").hidden = false;
  document.getElementById("token").value = token;

  var ua = navigator.userAgent;
  var ios = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1);
  var mac = !ios && /Macintosh/.test(ua);
  var android = /Android/.test(ua);
  var windows = /Windows/.test(ua);

  var P = {
    ios: {
      store: "https://apps.apple.com/app/wireguard/id1441195209",
      button: "Aggiungi a WireGuard (iPhone / iPad)",
      hint: "Safari scarica un profilo di configurazione.",
      after: "Tocca Consenti quando Safari chiede di scaricare il profilo. Poi apri " +
        "Impostazioni > Profilo scaricato > Installa. Infine apri una volta l'app WireGuard: " +
        "trovi i tunnel NetServer e NetServer Germania."
    },
    macos: {
      store: "https://apps.apple.com/app/wireguard/id1451685025",
      button: "Aggiungi a WireGuard (Mac)",
      hint: "Viene scaricato il file NetServer.mobileconfig.",
      after: "Apri il file NetServer.mobileconfig appena scaricato (doppio clic). Poi vai in " +
        "Impostazioni di Sistema > Generali > Gestione dispositivi (sui macOS meno recenti: " +
        "Privacy e sicurezza > Profili), seleziona il profilo e premi Installa. Apri l'app " +
        "WireGuard: trovi i tunnel NetServer e NetServer Germania. Alla fine cancella il file " +
        "scaricato: contiene la tua chiave privata."
    },
    android: {
      store: "https://play.google.com/store/apps/details?id=com.wireguard.android",
      button: "Scarica la configurazione (Android)",
      hint: "Viene scaricato il file netserver.zip.",
      after: "Apri l'app WireGuard, tocca + > Importa da file o archivio e scegli netserver.zip " +
        "dalla cartella Download: compaiono i tunnel netserver e netserver-de. Poi cancella il file scaricato."
    },
    windows: {
      store: "https://www.wireguard.com/install/",
      button: "Scarica la configurazione (Windows)",
      hint: "Viene scaricato il file netserver.zip.",
      after: "Due modi, scegli tu. Automatico: apri netserver.zip e fai doppio clic su " +
        "installa-wireguard.bat, poi conferma le richieste di Windows (e' normale che chieda " +
        "l'autorizzazione di amministratore): installa i tunnel e attiva netserver da solo. " +
        "A mano: in WireGuard premi Importa tunnel da file e scegli netserver.zip. " +
        "In entrambi i casi alla fine cancella netserver.zip: contiene la tua chiave privata."
    },
    conf: {
      store: "https://www.wireguard.com/install/",
      button: "Scarica la configurazione (.zip)",
      hint: "Viene scaricato il file netserver.zip con i due tunnel.",
      after: "Estrai netserver.zip e importa i file: con NetworkManager 'nmcli connection import " +
        "type wireguard file netserver.conf' (e netserver-de.conf), altrimenti copiali in " +
        "/etc/wireguard/ e usa 'wg-quick up netserver'. Poi cancella i file."
    },
    qr: {
      after: "Inquadra i QR code con l'app WireGuard del telefono, poi chiudi la pagina."
    }
  };

  var mine = ios ? "ios" : mac ? "macos" : android ? "android" : windows ? "windows" : "conf";
  var main = document.getElementById("main");
  main.value = (mine === "android" || mine === "windows") ? "conf" : mine;
  main.textContent = P[mine].button;
  document.getElementById("hint").textContent = P[mine].hint;
  document.getElementById("store").href = P[mine].store;

  // Il codice vale una volta: dopo l'invio blocca il modulo e spiega come finire.
  var form = document.getElementById("form");
  var sent = false;
  form.addEventListener("submit", function (ev) {
    if (sent) { ev.preventDefault(); return; }
    sent = true;
    var fmt = ev.submitter ? ev.submitter.value : main.value;
    var key = fmt;
    if (fmt === "conf") key = (mine === "android" || mine === "windows") ? mine : "conf";
    setTimeout(function () {
      var buttons = form.querySelectorAll("button");
      for (var i = 0; i < buttons.length; i++) buttons[i].disabled = true;
      document.getElementById("other").open = false;
      document.getElementById("after-text").textContent = P[key].after;
      document.getElementById("after").hidden = false;
    }, 0);
  });
})();
