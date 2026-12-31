/*
 * 新月理财 · MMStore
 * Persistent key/value + backup storage for the UI.
 *  - Inside the Tauri app: every `personal_inc_*` key and every backup snapshot is stored in
 *    Rust SQLite (monthlymoney.sqlite3), so there is no 5MB localStorage ceiling.
 *    Legacy localStorage data (older builds / earlier shim) is migrated on first launch.
 *  - In a plain browser: falls back to localStorage with the same API.
 * The UI must `await MMStore.ready` before reading; reads are synchronous from an in-memory cache.
 */
(function () {
  'use strict';
  var PREFIX = 'personal_inc_';
  var BACKUPS_KEY = 'personal_inc_backups_v1';
  var MIGRATED_FLAG = 'personal_inc__sqlite_migrated_v1';
  var WRITE_DEBOUNCE_MS = 40;

  var core = window.__TAURI__ && window.__TAURI__.core;
  var native = !!(core && typeof core.invoke === 'function');
  var cache = new Map();
  var backupIndex = new Map(); // id -> serialized record (for diffing)
  var dirty = new Map(); // key -> latest value awaiting flush
  var flushTimer = null;
  var chain = Promise.resolve();
  var errorListeners = [];

  function invoke(cmd, args) {
    return core.invoke(cmd, args || {});
  }

  function reportError(err) {
    console.error('[MMStore]', err);
    errorListeners.forEach(function (fn) {
      try { fn(err); } catch (e) { /* ignore */ }
    });
  }

  function enqueue(task) {
    chain = chain.then(task).catch(reportError);
    return chain;
  }

  function legacyEntries() {
    var out = {};
    try {
      for (var i = 0; i < localStorage.length; i++) {
        var k = localStorage.key(i);
        if (k && k.indexOf(PREFIX) === 0 && k !== MIGRATED_FLAG) out[k] = localStorage.getItem(k);
      }
    } catch (e) { /* storage may be unavailable */ }
    return out;
  }

  function parseBackups(raw) {
    if (!raw) return [];
    try {
      var arr = JSON.parse(raw);
      return Array.isArray(arr) ? arr.filter(function (b) { return b && b.id; }) : [];
    } catch (e) {
      return [];
    }
  }

  function indexBackups(list) {
    backupIndex = new Map();
    list.forEach(function (b) { backupIndex.set(b.id, JSON.stringify(b)); });
  }

  async function hydrateNative() {
    var stored = await invoke('db_load_all_kv', { prefix: PREFIX });
    var backups = await invoke('db_list_backups');
    var alreadyMigrated = Object.prototype.hasOwnProperty.call(stored, MIGRATED_FLAG);

    if (!alreadyMigrated) {
      var legacy = legacyEntries();
      var toWrite = {};
      Object.keys(legacy).forEach(function (k) {
        if (k === BACKUPS_KEY) return;
        if (!Object.prototype.hasOwnProperty.call(stored, k) && legacy[k] != null) toWrite[k] = legacy[k];
      });
      // Backups: legacy localStorage array or a kv copy written by the earlier bridge shim.
      if (!backups.length) {
        var legacyBackups = parseBackups(stored[BACKUPS_KEY]).concat(parseBackups(legacy[BACKUPS_KEY]));
        var seen = new Set();
        legacyBackups = legacyBackups.filter(function (b) {
          if (seen.has(b.id)) return false;
          seen.add(b.id);
          return true;
        });
        if (legacyBackups.length) {
          await invoke('db_save_backups', { records: legacyBackups });
          backups = await invoke('db_list_backups');
        }
      }
      toWrite[MIGRATED_FLAG] = String(Date.now());
      await invoke('db_set_kv_many', { entries: toWrite });
      Object.keys(toWrite).forEach(function (k) { stored[k] = toWrite[k]; });
    }
    if (Object.prototype.hasOwnProperty.call(stored, BACKUPS_KEY)) {
      delete stored[BACKUPS_KEY];
      await invoke('db_delete_kv', { key: BACKUPS_KEY });
    }

    Object.keys(stored).forEach(function (k) { cache.set(k, stored[k]); });
    backups.sort(function (a, b) { return (b.createdAt || 0) - (a.createdAt || 0); });
    cache.set(BACKUPS_KEY, JSON.stringify(backups));
    indexBackups(backups);
  }

  function syncBackups(raw) {
    var list = parseBackups(raw);
    var next = new Map();
    var upserts = [];
    list.forEach(function (b) {
      var s = JSON.stringify(b);
      next.set(b.id, s);
      if (backupIndex.get(b.id) !== s) upserts.push(b);
    });
    var removed = [];
    backupIndex.forEach(function (_, id) { if (!next.has(id)) removed.push(id); });
    backupIndex = next;
    if (!upserts.length && !removed.length) return;
    enqueue(async function () {
      if (upserts.length) await invoke('db_save_backups', { records: upserts });
      for (var i = 0; i < removed.length; i++) await invoke('db_delete_backup', { id: removed[i] });
    });
  }

  function flush() {
    if (flushTimer) { clearTimeout(flushTimer); flushTimer = null; }
    if (!dirty.size) return chain;
    var batch = {};
    dirty.forEach(function (v, k) { batch[k] = v; });
    dirty.clear();
    return enqueue(function () {
      return invoke('db_set_kv_many', { entries: batch });
    });
  }

  function scheduleFlush() {
    if (flushTimer) return;
    flushTimer = setTimeout(flush, WRITE_DEBOUNCE_MS);
  }

  var MMStore = {
    native: native,
    getItem: function (key) {
      if (!native) {
        return localStorage.getItem(key);
      }
      return cache.has(key) ? cache.get(key) : null;
    },
    setItem: function (key, value) {
      value = String(value);
      if (!native) {
        localStorage.setItem(key, value); // may throw QuotaExceededError, callers already handle it
        return;
      }
      cache.set(key, value);
      if (key === BACKUPS_KEY) {
        syncBackups(value);
        return;
      }
      dirty.set(key, value);
      scheduleFlush();
    },
    removeItem: function (key) {
      if (!native) { localStorage.removeItem(key); return; }
      cache.delete(key);
      dirty.delete(key);
      if (key === BACKUPS_KEY) { syncBackups('[]'); return; }
      enqueue(function () { return invoke('db_delete_kv', { key: key }); });
    },
    flush: flush,
    onError: function (fn) { errorListeners.push(fn); },
    info: function () {
      return native ? invoke('db_info') : Promise.resolve(null);
    },
    ready: null
  };

  MMStore.ready = native
    ? hydrateNative().catch(function (e) {
      reportError(e);
      // SQLite unavailable: keep the app usable on top of localStorage.
      MMStore.native = native = false;
    })
    : Promise.resolve();

  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'hidden') flush();
  });
  window.addEventListener('pagehide', function () { flush(); });

  window.MMStore = MMStore;
})();
