//#region Errors
window.onerror = function (message, source, line, column, error) {
  let msg = message;

  if (error && error.stack) {
    msg += `\n${error.stack}`;
  } else {
    msg += `\n@${source}:${line}:${column}`;
  }

  logger.error(msg);
  return true;
};

window.onunhandledrejection = function (event) {
  const err = event.reason;

  let msg = err && err.message ? err.message : String(err);

  if (err && err.stack) {
    msg += `\n${err.stack}`;
  }

  logger.error(msg);
};

// Research fork 2026-12-07: teardown witness. host.log only shows what was
// flushed, so a chain that stopped at some stage looked the same whether the
// WebContent process crashed or the page was simply reloaded underneath it.
// These events fire only on navigation / reload / close — a killed or
// crashed process never runs them — and sendBeacon is delivered during
// teardown. stage_phase is a `let` in boot.js: touching it before that
// script has run is a ReferenceError even for typeof, hence the guards.
['pagehide', 'unload'].forEach(function (name) {
  window.addEventListener(
    name,
    function () {
      let phase = '?';
      let done = '?';
      try {
        if (typeof stage_phase === 'string') phase = stage_phase;
      } catch (tdz) {}
      try {
        done = terminal ? 1 : 0;
      } catch (tdz2) {}
      try {
        if (typeof beacon === 'function' && typeof flush_beacons === 'function') {
          beacon('TEARDOWN', 'ev=' + name + '|phase=' + phase + '|terminal=' + done);
          flush_beacons();
        }
      } catch (ignore) {}
      // Research fork 2026-12-07: process rotation. On unload — the reload
      // is already under way and the teardown beacons have been sent — end
      // the WebContent process so the next load gets a fresh one. Batch #4:
      // 6/6 fresh-process loads passed the trigger, 6 of 15 reloads into a
      // used process died before the second step. arw.js: rotate_process.
      if (name === 'unload') {
        try {
          if (typeof rotate_process === 'function') rotate_process();
        } catch (ignore_rotate) {}
      }
    },
    false,
  );
});
//#endregion

//#region Loader
const LOAD_TIMEOUT_MS = 15000;
const CACHE_TAG = String(Date.now());

function load_script(src) {
  return new Promise((resolve, reject) => {
    const script = document.createElement('script');
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Timeout loading script: ${src}`));
    }, LOAD_TIMEOUT_MS);

    function cleanup() {
      clearTimeout(timer);
      script.onload = null;
      script.onerror = null;
      script.remove();
    }

    script.src = src;
    script.onload = () => {
      cleanup();
      resolve();
    };
    script.onerror = () => {
      cleanup();
      reject(new Error(`Failed to load script: ${src}`));
    };

    document.head.appendChild(script);
  });
}
//#endregion

//#region Bootstrap
async function main() {
  await load_script('src/core.js');
  logger.init();

  // Research fork 2026-12-07 (v9): what the host already has — the results
  // the chains reported from inside the kernel chain (host.py generates
  // src/seen.js). Not awaited and not part of the load order: on a host
  // without it the request just fails and payload.js plans without it.
  try {
    const seen = document.createElement('script');
    seen.src = 'src/seen.js';
    document.head.appendChild(seen);
  } catch (ignore_seen) {}

  version.init();

  if (version.console !== 5) throw new Error(`Unsupported console ${version.console}`);

  await load_script(`src/firmware/offsets/${FW_VERSION}.js`);
  if (typeof OFFSETS === 'undefined' || OFFSETS.firmware !== FW_VERSION) {
    throw new Error(`Offsets do not match firmware ${FW_VERSION}`);
  }
  if (OFFSETS.calibrated === false) {
    logger.info(`offsets: placeholder values for ${FW_VERSION}`);
  }
  await load_script(`src/firmware/calibration/${FW_VERSION}.js`);
  if (typeof GEOMETRY === 'undefined' || GEOMETRY.firmware !== FW_VERSION) {
    throw new Error(`Calibration does not match firmware ${FW_VERSION}`);
  }
  if (!GEOMETRY.calibrated) {
    logger.info(`geometry: placeholder values for ${FW_VERSION}`);
  }
  await load_script('src/firmware/impl.js');
  await load_script('src/webkit/arw.js');
  await load_script('src/native/boot.js');
  await load_script('src/native/rop.js');
  await load_script('src/native/call.js');
  await load_script('src/native/arena.js');
  await load_script('src/userland.js');
  // Research fork 2026-12-06: preload the POC payload at page load (low
  // memory). boot.js:293's fetch ran at the chain's sustained peak and
  // OOM-aborted (PACKED_SELF_READ ✓ then "Failed to load payload.js");
  // payload.js is function declarations only — poc_run is called later
  // (boot.js:405 guards on typeof poc_run).
  await load_script('src/poc/payload.js');

  globalThis.poc_run = function () {
    setTimeout(function () {
      var s = document.createElement('script');
      s.src = 'src/poc/offline.js';
      s.onload = function () { if (typeof tlgOfflineStart === 'function') tlgOfflineStart(); };
      s.onerror = function () { logger.error('offline chain script failed to load'); };
      document.head.appendChild(s);
    }, 0);
    return [];
  };
  globalThis.poc_post = function () {};

  const result = await arw_main();

  if (!result.ok) {
    logger.error(`verdict: ${result.verdict}`);
    return;
  }

  logger.info(`pid = ${result.verdict}`);
}
//#endregion

main().catch((error) => logger.error((error && error.stack) || error));
