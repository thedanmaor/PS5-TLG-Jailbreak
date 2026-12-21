"use strict";

window.Net = (function () {
  var APP = "http://127.0.0.1:8090/";
  var LOADER = "http://127.0.0.1:9021";

  function sleep(ms) {
    return new Promise(function (resolve) {
      setTimeout(resolve, ms);
    });
  }

  function probe(url, timeoutMs) {
    return new Promise(function (resolve) {
      var done = false;
      var timer = setTimeout(function () {
        if (done) return;
        done = true;
        resolve(false);
      }, timeoutMs);

      fetch(url, { mode: "no-cors", cache: "no-store" }).then(function () {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(true);
      }, function () {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(false);
      });
    });
  }

  function appUp() {
    return probe(APP + "api/status", 1500);
  }

  function loaderUp() {
    return probe(LOADER + "/", 1500);
  }

  function poll(check, limitMs, stepMs) {
    var end = Date.now() + limitMs;

    function retry() {
      return check().then(function (ok) {
        if (ok || Date.now() >= end)
          return ok;
        return sleep(stepMs).then(retry);
      });
    }

    return retry();
  }

  function startApp(autoload) {
    var url = LOADER + L.self + "?pipe=0" + (autoload ? "&args=--autoload" : "");
    return probe(url, 5000).then(function () {
      return poll(appUp, 20000, 700);
    });
  }

  function openApp(fresh) {
    location.replace(APP + (fresh ? "?jb=1" : ""));
  }

  return {
    APP: APP,
    wait: sleep,
    appUp: appUp,
    loaderUp: loaderUp,
    poll: poll,
    startApp: startApp,
    openApp: openApp
  };
})();
