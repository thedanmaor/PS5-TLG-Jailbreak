"use strict";
window.L = (function () {
  var text = {
    en: {
      "launcher.checking": "Checking...",
      "launcher.experimental": "Experimental",
      "launcher.firmware": "Firmware {v}",
      "launcher.jailbreak": "Jailbreak",
      "launcher.jailbreaking": "Jailbreaking...",
      "launcher.jailbroken": "Jailbroken. TLG's Jailbreak is not running.",
      "launcher.jb_failed": "Jailbreak failed. Restart the PS5 and try again.",
      "launcher.method": "Method",
      "launcher.not_jailbroken": "Not jailbroken.",
      "launcher.not_saved": "Not saved for offline use. Add the home screen app again from TLG's Jailbreak.",
      "launcher.open": "Open",
      "launcher.running": "Jailbroken. TLG's Jailbreak is running.",
      "launcher.save_failed": "Could not save for offline use.",
      "launcher.saved": "Saved. The TLG's Jailbreak app now works after a restart. You can close the browser.",
      "launcher.saving": "Saving for offline use... {p}%",
      "launcher.start_failed": "TLG's Jailbreak did not start.",
      "launcher.starting": "Starting TLG's Jailbreak...",
      "launcher.unsupported": "No bundled jailbreak supports firmware {v}."
    },
    de: {
      "launcher.checking": "Prüfe...",
      "launcher.experimental": "Experimentell",
      "launcher.firmware": "Firmware {v}",
      "launcher.jailbreak": "Jailbreak",
      "launcher.jailbreaking": "Jailbreak läuft...",
      "launcher.jailbroken": "Jailbreak aktiv. TLG's Jailbreak läuft nicht.",
      "launcher.jb_failed": "Jailbreak fehlgeschlagen. PS5 neu starten und erneut versuchen.",
      "launcher.method": "Methode",
      "launcher.not_jailbroken": "Kein Jailbreak aktiv.",
      "launcher.not_saved": "Nicht offline gespeichert. Startbildschirm-App in TLG's Jailbreak erneut hinzufügen.",
      "launcher.open": "Öffnen",
      "launcher.running": "Jailbreak aktiv. TLG's Jailbreak läuft.",
      "launcher.save_failed": "Offline-Speicherung fehlgeschlagen.",
      "launcher.saved": "Gespeichert. Die TLG's Jailbreak-App funktioniert nach einem Neustart. Der Browser kann geschlossen werden.",
      "launcher.saving": "Offline-Speicherung... {p} %",
      "launcher.start_failed": "TLG's Jailbreak wurde nicht gestartet.",
      "launcher.starting": "TLG's Jailbreak wird gestartet...",
      "launcher.unsupported": "Kein mitgeliefertes Jailbreak unterstützt Firmware {v}."
    },
    es: {
      "launcher.checking": "Comprobando...",
      "launcher.experimental": "Experimental",
      "launcher.firmware": "Firmware {v}",
      "launcher.jailbreak": "Jailbreak",
      "launcher.jailbreaking": "Aplicando jailbreak...",
      "launcher.jailbroken": "Con jailbreak. TLG's Jailbreak no está en ejecución.",
      "launcher.jb_failed": "El jailbreak falló. Reinicia la PS5 e inténtalo de nuevo.",
      "launcher.method": "Método",
      "launcher.not_jailbroken": "Sin jailbreak.",
      "launcher.not_saved": "No guardado para uso sin conexión. Vuelve a añadir la app de inicio desde TLG's Jailbreak.",
      "launcher.open": "Abrir",
      "launcher.running": "Con jailbreak. TLG's Jailbreak está en ejecución.",
      "launcher.save_failed": "No se pudo guardar para uso sin conexión.",
      "launcher.saved": "Guardado. La app TLG's Jailbreak funciona tras reiniciar. Puedes cerrar el navegador.",
      "launcher.saving": "Guardando para uso sin conexión... {p} %",
      "launcher.start_failed": "TLG's Jailbreak no se inició.",
      "launcher.starting": "Iniciando TLG's Jailbreak...",
      "launcher.unsupported": "Ningún jailbreak incluido admite el firmware {v}."
    },
    fr: {
      "launcher.checking": "Vérification...",
      "launcher.experimental": "Expérimental",
      "launcher.firmware": "Firmware {v}",
      "launcher.jailbreak": "Jailbreak",
      "launcher.jailbreaking": "Jailbreak en cours...",
      "launcher.jailbroken": "Jailbreak actif. TLG's Jailbreak n'est pas en cours d'exécution.",
      "launcher.jb_failed": "Le jailbreak a échoué. Redémarrez la PS5 et réessayez.",
      "launcher.method": "Méthode",
      "launcher.not_jailbroken": "Aucun jailbreak actif.",
      "launcher.not_saved": "Non enregistré hors ligne. Ajoutez de nouveau l'application d'accueil depuis TLG's Jailbreak.",
      "launcher.open": "Ouvrir",
      "launcher.running": "Jailbreak actif. TLG's Jailbreak est en cours d'exécution.",
      "launcher.save_failed": "Échec de l'enregistrement hors ligne.",
      "launcher.saved": "Enregistré. L'application TLG's Jailbreak fonctionne après un redémarrage. Vous pouvez fermer le navigateur.",
      "launcher.saving": "Enregistrement hors ligne... {p} %",
      "launcher.start_failed": "TLG's Jailbreak n'a pas démarré.",
      "launcher.starting": "Démarrage de TLG's Jailbreak...",
      "launcher.unsupported": "Aucun jailbreak fourni ne prend en charge le firmware {v}."
    },
    ja: {
      "launcher.checking": "確認中...",
      "launcher.experimental": "試験運用",
      "launcher.firmware": "ファームウェア {v}",
      "launcher.jailbreak": "脱獄",
      "launcher.jailbreaking": "脱獄中...",
      "launcher.jailbroken": "脱獄済みです。TLG's Jailbreak は実行されていません。",
      "launcher.jb_failed": "脱獄に失敗しました。PS5 を再起動して再試行してください。",
      "launcher.method": "方式",
      "launcher.not_jailbroken": "脱獄されていません。",
      "launcher.not_saved": "オフライン用に保存されていません。TLG's Jailbreak からホーム画面アプリを追加し直してください。",
      "launcher.open": "開く",
      "launcher.running": "脱獄済みです。TLG's Jailbreak は実行中です。",
      "launcher.save_failed": "オフライン用に保存できませんでした。",
      "launcher.saved": "保存しました。再起動後も TLG's Jailbreak アプリが使えます。ブラウザーを閉じてください。",
      "launcher.saving": "オフライン用に保存中... {p}%",
      "launcher.start_failed": "TLG's Jailbreak を開始できませんでした。",
      "launcher.starting": "TLG's Jailbreak を開始中...",
      "launcher.unsupported": "同梱の脱獄はファームウェア {v} に対応していません。"
    }
  };

  var lang = String(navigator.language || "en").slice(0, 2).toLowerCase();
  var strings = text[lang] || text.en;

  return {
    base: "/app/1.1.0/",
    elfldr: "elfldr-ps5-v0.26.elf",
    methods: [
      { id: "relapse", name: "Relapse", min: 3.0, max: 13.6, payload: "payloads/relapse.js" },
      { id: "galberik", name: "Galberik", min: 14.0, max: 14.1, experimental: true, page: "m14/index.html" }
    ],
    self: "/data/homebrew/TLG-Tile/bootstrapper.elf",
    version: "1.1.0",
    t: function (key, vars) {
      var value = strings[key] || text.en[key] || key;
      return value.replace(/\{(\w+)\}/g, function (whole, name) {
        if (vars && vars[name] !== undefined && vars[name] !== null)
          return String(vars[name]);
        return whole;
      });
    }
  };
})();
