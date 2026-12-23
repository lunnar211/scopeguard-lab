// ScopeGuard All Modules (section 10): search, group filter, progress, report copy.
// Authorized-scope defensive checklists only. This file never scans or attacks anything.
(function () {
  'use strict';
  var grid = document.getElementById('modGrid');
  if (!grid) return;
  var search = document.getElementById('modSearch');
  var progress = document.getElementById('modProgress');
  var filterWrap = document.getElementById('modFilters');
  var resetBtn = document.getElementById('modReset');
  var cards = Array.prototype.slice.call(grid.querySelectorAll('.mod-card'));
  var group = 'All';
  var KEY = 'scopeguard-modules-done';

  function loadDone() {
    try { return JSON.parse(localStorage.getItem(KEY) || '[]'); } catch (e) { return []; }
  }
  function saveDone() {
    var done = cards.filter(function (c) {
      var box = c.querySelector('.mod-done');
      return box && box.checked;
    }).map(function (c) { return c.dataset.name; });
    try { localStorage.setItem(KEY, JSON.stringify(done)); } catch (e) { /* private mode: progress just won't persist */ }
  }
  var saved = loadDone();
  cards.forEach(function (c) {
    var box = c.querySelector('.mod-done');
    if (box && saved.indexOf(c.dataset.name) !== -1) box.checked = true;
  });

  function apply() {
    var q = (search.value || '').trim().toLowerCase();
    var shown = 0;
    cards.forEach(function (c) {
      var ok = (group === 'All' || c.dataset.group === group) &&
        (!q || (c.dataset.search || c.dataset.name).indexOf(q) !== -1);
      c.style.display = ok ? '' : 'none';
      if (ok) shown++;
    });
    var done = cards.filter(function (c) {
      var box = c.querySelector('.mod-done');
      return box && box.checked;
    }).length;
    progress.textContent = shown + ' of ' + cards.length + ' modules shown · ' +
      done + ' safe checks done' + (done === cards.length ? ' — all 40 complete 🎉' : '');
  }

  search.addEventListener('input', apply);
  filterWrap.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-filter]');
    if (!btn) return;
    group = btn.dataset.filter;
    filterWrap.querySelectorAll('[data-filter]').forEach(function (b) {
      b.classList.toggle('primary', b === btn);
    });
    apply();
  });
  grid.addEventListener('change', function (e) {
    if (e.target.classList.contains('mod-done')) { saveDone(); apply(); }
  });
  resetBtn.addEventListener('click', function () {
    cards.forEach(function (c) {
      var box = c.querySelector('.mod-done');
      if (box) box.checked = false;
    });
    saveDone();
    apply();
  });

  function copyText(text, btn) {
    function done(ok) {
      btn.textContent = ok ? 'Copied ✓' : 'Copy failed — select manually';
      setTimeout(function () { btn.textContent = 'Copy bug-report template'; }, 1800);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); });
    } else {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      ta.remove();
      done(ok);
    }
  }

  grid.addEventListener('click', function (e) {
    var btn = e.target.closest('.mod-report');
    if (!btn) return;
    var card = btn.closest('.mod-card');
    var name = card.querySelector('h3').textContent;
    var check = card.querySelector('.mod-check').textContent;
    var fix = card.querySelector('.mod-fix').textContent;
    var t = '# Bug Report — ' + name + '\n' +
      'Scope/authorization: [your site / written permission / bounty program]\n' +
      'Where: [page or feature]\n' +
      'What I checked (authorized only): ' + check + '\n' +
      'Evidence: [screenshot/log, redacted, no other users\' data]\n' +
      'Impact: [proven impact only]\n' +
      'Suggested fix: ' + fix + '\n' +
      'Severity: Low / Medium / High';
    copyText(t, btn);
  });

  apply();
})();
