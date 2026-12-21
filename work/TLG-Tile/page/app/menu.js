"use strict";

(function () {
  function byId(id) {
    return document.getElementById(id);
  }

  function detectFirmware() {
    var ua = navigator.userAgent || "";
    var hit = /PlayStation 5\/([0-9]+\.[0-9]+)/.exec(ua);
    if (hit)
      return hit[1];
    var params = new URLSearchParams(location.search);
    return params.get("fw") || "";
  }

  var fwLabel = detectFirmware();
  var fwValue = fwLabel ? parseFloat(fwLabel) : 0;
  var allMethods = L.methods || [];
  var available = allMethods.filter(function (method) {
    if (!fwValue)
      return true;
    return fwValue >= method.min && fwValue <= method.max;
  });

  var jbButton = byId("jb");
  var openButton = byId("open");
  var methodSelect = byId("method");
  var statusLine = byId("status");
  var fwLine = byId("fw");
  var pickBox = byId("pick");
  var pickLabel = byId("pick-label");

  function showStatus(key, vars) {
    statusLine.textContent = key ? L.t(key, vars) : "";
  }

  function setBusy(flag) {
    var busy = !!flag;
    jbButton.disabled = busy;
    openButton.disabled = busy;
    methodSelect.disabled = busy;
  }

  function checkCached() {
    return fetch(L.base + "__complete__", { cache: "no-store" }).then(function (response) {
      if (!response.ok)
        throw new Error("marker status " + response.status);
      return response.text();
    }).then(function (marker) {
      return marker.trim() === L.version;
    }, function () {
      return false;
    });
  }

  function populateMethods() {
    for (var i = 0; i < available.length; i++) {
      var method = available[i];
      var option = document.createElement("option");
      option.value = method.id;
      var caption = method.name + " \u00b7 " + method.min.toFixed(2) +
                    "\u2013" + method.max.toFixed(2);
      if (method.experimental)
        caption += " \u00b7 " + L.t("launcher.experimental");
      option.textContent = caption;
      methodSelect.appendChild(option);
    }
    pickLabel.textContent = L.t("launcher.method");
    pickBox.hidden = available.length < 2;
    if (available.length === 1 && available[0].experimental)
      fwLine.textContent += " \u00b7 " + L.t("launcher.experimental");
  }

  function pickMethod() {
    var wanted = methodSelect.value || (available[0] && available[0].id);
    for (var i = 0; i < available.length; i++) {
      if (available[i].id === wanted)
        return available[i];
    }
    return available[0];
  }

  jbButton.textContent = L.t("launcher.jailbreak");
  openButton.textContent = L.t("launcher.open");
  fwLine.textContent = fwLabel ? L.t("launcher.firmware", { v: fwLabel }) : "";
  showStatus("launcher.checking");
  setBusy(true);

  jbButton.addEventListener("click", function () {
    setBusy(true);
    var method = pickMethod();
    if (!method) {
      showStatus("launcher.unsupported", { v: fwLabel });
      return;
    }
    location.href = L.base + (method.page || "jailbreak.html#" + encodeURIComponent(method.id));
  });

  openButton.addEventListener("click", function () {
    setBusy(true);
    showStatus("launcher.starting");
    Net.startApp(false).then(function (running) {
      if (running) {
        Net.openApp(false);
        return;
      }
      showStatus("launcher.start_failed");
      setBusy(false);
    });
  });

  Net.appUp().then(function (appRunning) {
    if (appRunning) {
      location.replace(Net.APP);
      return null;
    }
    return Promise.all([Net.loaderUp(), checkCached()]);
  }).then(function (state) {
    if (!state)
      return;

    var loaderRunning = state[0];
    var pageCached = state[1];

    jbButton.hidden = false;
    openButton.hidden = false;

    if (loaderRunning) {
      jbButton.hidden = true;
      openButton.className = "primary";
      showStatus("launcher.jailbroken");
      setBusy(false);
      openButton.focus();
      return;
    }

    openButton.disabled = true;

    if (!available.length) {
      jbButton.hidden = true;
      showStatus("launcher.unsupported", { v: fwLabel });
      return;
    }

    if (!pageCached) {
      jbButton.hidden = true;
      showStatus("launcher.not_saved");
      return;
    }

    populateMethods();
    showStatus("launcher.not_jailbroken");
    jbButton.disabled = false;
    methodSelect.disabled = false;
    jbButton.focus();
  });
})();
