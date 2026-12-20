/* 8 West IT RMM — dashboard interactivity (vanilla JS, no build step). */
(function () {
  'use strict';

  // Mobile navigation: hamburger toggle. Keyboard-operable (it is a real <button>, so Enter
  // and Space come free), closes on Escape / link click, and resets when the viewport grows
  // back to desktop. Null-safe: pages that render no topbar (login.php, setup.php) simply
  // skip the whole block. No innerHTML, no inline handlers, no server data touches the DOM.
  var navToggle = document.getElementById('nav-toggle');
  var topnav = document.getElementById('topnav');
  if (navToggle && topnav) {
    var mqNav = window.matchMedia('(max-width: 780px)');

    function isNavOpen() { return navToggle.getAttribute('aria-expanded') === 'true'; }

    function closeNav(refocus) {
      navToggle.setAttribute('aria-expanded', 'false');
      navToggle.setAttribute('aria-label', 'Open menu');
      topnav.classList.remove('is-open');
      // Escape must not strand focus inside a menu that is now hidden.
      if (refocus) navToggle.focus();
    }

    function openNav() {
      navToggle.setAttribute('aria-expanded', 'true');
      navToggle.setAttribute('aria-label', 'Close menu');
      topnav.classList.add('is-open');
    }

    navToggle.addEventListener('click', function () {
      if (isNavOpen()) closeNav(false);
      else openNav();
    });

    topnav.addEventListener('click', function (ev) {
      var t = ev.target;
      // Guard: a click target is not guaranteed to be an Element with .closest().
      if (t && typeof t.closest === 'function' && t.closest('a')) closeNav(false);
    });

    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape' && isNavOpen()) closeNav(true);
    });

    // Back at desktop the nav is always visible and the toggle is hidden, so the open state
    // must be cleared — otherwise aria-expanded stays "true" on a control nobody can see.
    function syncToViewport() { if (!mqNav.matches && isNavOpen()) closeNav(false); }
    if (mqNav.addEventListener) mqNav.addEventListener('change', syncToViewport);
    else if (mqNav.addListener) mqNav.addListener(syncToViewport); // Safari < 14
  }

  // The floating Westy helper is drawn after the page content; tell the stylesheet it is here so the
  // content column can keep clear of it (experience.css). No helper, no reserved room.
  if (document.getElementById('westy-root')) document.body.classList.add('has-westy-helper');

  // Page head. A head with a title, a line under it and controls has two shapes:
  //   - in a row, when the controls fit beside the title: a small line above the title (if the page has
  //     one), then title and controls level with each other, then the line under the title at the full
  //     width of the head;
  //   - stacked, when they do not fit, and always on a phone: title, the line under it, the controls.
  // Controls are never between the title and its line, and never level with a small line above the
  // title. Many pages write the summary line after the head; it is moved in under the title. Several
  // controls are grouped so they sit beside the title as one thing. Whether the controls fit is measured,
  // not guessed from the screen width. (This script runs at the end of the body, before first paint.)
  var mpHeads = [];
  Array.prototype.forEach.call(document.querySelectorAll('main .page-head'), function (head) {
    var title = head.querySelector('h1, h2');
    if (!title) return;
    var line = head.nextElementSibling;
    if (line && !line.classList.contains('page-sub')) line = null;
    var copy = title.parentNode;
    if (copy === head) {
      if (!line) return;                       // a bare title with nothing under it keeps the plain head
      copy = document.createElement('div');
      head.insertBefore(copy, title);
      copy.appendChild(title);
    } else if (copy.parentNode !== head) {
      return;                                  // a title nested deeper is that page's own layout
    }
    copy.classList.add('page-head-copy');
    if (line) copy.appendChild(line);
    var rest = Array.prototype.filter.call(head.children, function (el) { return el !== copy; });
    var actions = rest.length === 1 ? rest[0] : null;
    if (rest.length > 1) {
      actions = document.createElement('div');
      actions.className = 'page-head-actions';
      rest.forEach(function (el) { actions.appendChild(el); });
      head.appendChild(actions);
    }
    head.classList.add('page-head-set');
    mpHeads.push({ head: head, title: title, actions: actions });
  });
  var mpHeadWide = window.matchMedia('(min-width: 781px)');
  var mpHeadFitOne = function (h) {
    h.head.classList.remove('is-row');                   // measured in the stacked shape
    h.width = h.head.clientWidth;
    if (!h.actions || !mpHeadWide.matches) return;
    var text = document.createRange();
    text.selectNodeContents(h.title);
    var need = text.getBoundingClientRect().width + 24 + h.actions.getBoundingClientRect().width;
    if (need <= h.width) h.head.classList.add('is-row');
  };
  var mpHeadFit = function () { mpHeads.forEach(mpHeadFitOne); };
  if (mpHeads.length) {
    mpHeadFit();
    window.addEventListener('load', mpHeadFit);          // fonts and images can change what fits
    if (typeof window.ResizeObserver === 'function') {
      // The head is measured again whenever its own width changes: a window resize, the rail being
      // dragged wider or narrower, a panel opening beside the page. The browser tells us; nothing polls.
      // Only a change of width counts: changing shape changes the head's height, and reacting to that
      // would measure in a circle.
      var mpHeadWatch = new window.ResizeObserver(function (entries) {
        entries.forEach(function (entry) {
          for (var i = 0; i < mpHeads.length; i++) {
            if (mpHeads[i].head !== entry.target) continue;
            if (Math.abs(mpHeads[i].head.clientWidth - mpHeads[i].width) >= 1) mpHeadFitOne(mpHeads[i]);
          }
        });
      });
      mpHeads.forEach(function (h) { mpHeadWatch.observe(h.head); });
    } else {
      var mpHeadTimer = null;
      window.addEventListener('resize', function () { clearTimeout(mpHeadTimer); mpHeadTimer = setTimeout(mpHeadFit, 120); });
    }
  }

  // The Westy helper floats over the bottom corner of a phone screen. Whenever it would rest on a
  // control (a link, a button, a box), it steps aside: it becomes a small mark at the screen edge, in the
  // strip where a card keeps its controls away from the edge, and it moves up along that edge until it
  // rests on no control. It comes back when the control has scrolled away. The mark is a 40px square,
  // because Westy's picture fills only four fifths of its square's height: at 40px the drawn figure is
  // 38px by 32px, so what a person sees and taps is never under 32px. (A 32px square drew it 26px tall.)
  var westyRoot = document.getElementById('westy-root');
  if (westyRoot && typeof document.elementsFromPoint === 'function' && window.matchMedia) {
    var westyPhone = window.matchMedia('(max-width: 780px)');
    var westyControl = 'a[href],button,input,select,textarea,summary,label,[role="button"]';
    var WESTY_SMALL = 40;
    // how many of nine points inside a box lie directly on a control (the helper itself does not count)
    var westyHits = function (left, top, size) {
      var hits = 0;
      for (var ix = 0; ix < 3; ix++) {
        for (var iy = 0; iy < 3; iy++) {
          var under = document.elementsFromPoint(left + 3 + (size - 6) * ix / 2, top + 3 + (size - 6) * iy / 2);
          for (var k = 0; k < under.length; k++) {
            if (westyRoot.contains(under[k])) continue;
            if (typeof under[k].closest === 'function' && under[k].closest(westyControl)) hits++;
            break;   // only what is directly under the helper counts
          }
        }
      }
      return hits;
    };
    var westyAside = function () {
      var bubble = document.getElementById('westy-bubble');
      var open = !bubble || bubble.getAttribute('aria-expanded') === 'true';
      var box = westyRoot.getBoundingClientRect();   // where the helper rests (stepping aside moves the bubble, not this box)
      var covers = westyPhone.matches && !open && box.width > 0 && westyHits(box.left, box.top, box.width) > 0;
      if (covers) {
        var toRight = box.left + box.width / 2 >= window.innerWidth / 2;
        var left = toRight ? window.innerWidth - WESTY_SMALL : 0;
        // the first resting place along the edge with no control under it; if every one has, the least bad
        var best = 0, bestHits = Infinity;
        for (var step = 0; step <= 4 && bestHits > 0; step++) {
          var up = step * 52;
          var top = box.bottom - WESTY_SMALL - up;
          if (top < 60) break;                               // not up into the header
          var found = westyHits(left, top, WESTY_SMALL);
          if (found < bestHits) { bestHits = found; best = up; }
        }
        westyRoot.style.setProperty('--mp-westy-dx', Math.round(toRight ? window.innerWidth - box.right : -box.left) + 'px');
        westyRoot.style.setProperty('--mp-westy-dy', (-best) + 'px');
        // from the mark's own width, not its holder's, so it is the same size on every page
        westyRoot.style.setProperty('--mp-westy-scale', String(Math.round(WESTY_SMALL / (bubble.offsetWidth || box.width) * 1000) / 1000));
        westyRoot.style.setProperty('--mp-westy-origin', toRight ? 'right' : 'left');
      }
      westyRoot.classList.toggle('mp-aside', covers);
    };
    var westyTick = false;
    var westyLater = function () {
      if (westyTick) return;
      westyTick = true;
      window.setTimeout(function () { westyTick = false; westyAside(); }, 60);   // a timer, not a frame: it also runs while the tab is not being drawn
    };
    window.addEventListener('scroll', westyLater, { passive: true });
    window.addEventListener('resize', westyLater);
    window.addEventListener('load', westyLater);
    westyRoot.addEventListener('click', function () { setTimeout(westyAside, 0); });
    if (westyPhone.addEventListener) westyPhone.addEventListener('change', westyLater);
    else if (westyPhone.addListener) westyPhone.addListener(westyLater); // Safari < 14
    westyAside();
  }

  // Tables on a phone (app.css, "Tables on a phone"). Two jobs, both harmless on a wide screen, where
  // the stylesheet ignores what they set:
  //  1. a table marked data-phone="stack" gets its column names copied onto its cells, so each cell
  //     can show its own label when the row is drawn as a card;
  //  2. any other table that is cut off inside a sideways-scrolling box gets a visible hint.
  var mpMain = document.querySelector('main');
  if (mpMain) {
    Array.prototype.forEach.call(mpMain.querySelectorAll('table[data-phone="stack"]'), function (table) {
      var heads = [];
      Array.prototype.forEach.call(table.querySelectorAll('thead tr:first-child > *'), function (th) {
        var name = th.textContent.replace(/\s+/g, ' ').trim();
        for (var i = 0; i < (th.colSpan || 1); i++) heads.push(name);
      });
      Array.prototype.forEach.call(table.tBodies, function (body) {
        Array.prototype.forEach.call(body.rows, function (row) {
          var col = 0;
          Array.prototype.forEach.call(row.cells, function (cell) {
            var span = cell.colSpan || 1;
            var label = cell.getAttribute('data-label') || (col > 0 && span === 1 ? heads[col] : '') || '';
            var text = cell.textContent.replace(/\s+/g, ' ').trim();
            if (label && cell.tagName === 'TD') cell.setAttribute('data-label', label);
            if (!text && !cell.firstElementChild) cell.setAttribute('data-blank', '');
            else if (!label || text.length > 18 || cell.querySelector('form,input,select,textarea,button,.row-actions,.btn-sm,code')) cell.setAttribute('data-wide', '');
            col += span;
          });
        });
      });
    });

    // A value too wide for half a card (a long code in a tag) gets the card's full width. This can only
    // be measured once the table is drawn as cards, so it runs while the phone breakpoint matches.
    var mpStackFit = function () {
      Array.prototype.forEach.call(mpMain.querySelectorAll('table[data-phone="stack"] td:not([data-wide]):not([data-blank])'), function (cell) {
        if (cell.scrollWidth > cell.clientWidth + 1) cell.setAttribute('data-wide', '');
      });
    };

    var mpScrollBoxes = [];
    var mpScrollStacks = [];   // per box: every table in it turns into a stack of rows on a phone
    // The hint is drawn at every width, wherever a table really is cut off: on a desktop screen the
    // scrollbar alone does not say that more columns exist. Where nothing is cut the line is not merely
    // hidden: it is not in the page, so no page's :last-child spacing can shift because of it.
    var mpPhone = window.matchMedia('(max-width: 780px)');   // stacked tables are still a phone thing
    var mpScrollBoxOf = function (table) {
      for (var el = table; el && el !== mpMain; el = el.parentElement) {
        var ox = window.getComputedStyle(el).overflowX;
        if (ox === 'auto' || ox === 'scroll') return el;
      }
      return null;
    };
    var mpScrollState = function (box, at) {
      // a table that is a stack of rows on a phone does not scroll there; on a wider screen it is an
      // ordinary table and can be cut off like any other
      var stacked = mpPhone.matches && mpScrollStacks[typeof at === 'number' ? at : mpScrollBoxes.indexOf(box)];
      var cut = !stacked && box.scrollWidth - box.clientWidth > 4;
      // the hint goes above the table, where the person first meets it: a long table's foot can be
      // thousands of pixels below its first row
      var hint = box.previousElementSibling;
      if (!hint || !hint.classList.contains('mp-scroll-hint')) hint = null;
      if (cut && !hint) {
        hint = document.createElement('p');
        hint.className = 'mp-scroll-hint';
        hint.setAttribute('aria-hidden', 'true'); // a screen reader reads the whole table already
        hint.textContent = 'Scroll sideways to see more \u2192';
        box.insertAdjacentElement('beforebegin', hint);
      }
      if (!cut && hint) hint.parentNode.removeChild(hint);
      box.classList.toggle('mp-scrolls', cut);
    };
    var mpScrollScan = function () {
      Array.prototype.forEach.call(mpMain.querySelectorAll('table'), function (table) {
        var box = mpScrollBoxOf(table);
        if (!box) return;
        var stack = table.getAttribute('data-phone') === 'stack';
        var at = mpScrollBoxes.indexOf(box);
        if (at >= 0) { if (!stack) mpScrollStacks[at] = false; return; }
        mpScrollBoxes.push(box);
        mpScrollStacks.push(stack);
        box.addEventListener('scroll', function () { mpScrollState(box); }, { passive: true });
      });
      mpScrollBoxes.forEach(mpScrollState);
      if (mpPhone.matches) mpStackFit();
    };
    mpScrollScan();
    var mpScrollTimer = null;
    var mpScrollLater = function () { clearTimeout(mpScrollTimer); mpScrollTimer = setTimeout(mpScrollScan, 120); };
    window.addEventListener('resize', mpScrollLater);
    window.addEventListener('load', mpScrollLater);
    if (mpPhone.addEventListener) mpPhone.addEventListener('change', mpScrollLater);
    else if (mpPhone.addListener) mpPhone.addListener(mpScrollLater); // Safari < 14
    // a table inside a closed <details> has no width until it is opened
    mpMain.addEventListener('toggle', mpScrollLater, true);
  }

  // Rail groups (Technician tools, MSP Admin) stay open once a person opens them. The server opens a
  // group whenever the current page is inside it; this stores only what the person chose by clicking
  // the group's name, in this browser. The small script after the nav in render.php reads it back
  // before the page paints, so the rail does not jump.
  if (topnav) {
    // A rail label is one line and ends in "…" when the rail is too narrow for it (dragged narrow, or
    // a wide font). When the pointer or the keyboard reaches a link whose label is cut, the link gets
    // its full name as a tooltip; a label that fits gets none, so nothing is said twice.
    var navFullName = function (ev) {
      var t = ev.target;
      var link = t && typeof t.closest === 'function' ? t.closest('a') : null;
      var label = link ? link.querySelector('.nav-txt') : null;
      if (!label) return;
      if (label.scrollWidth > label.clientWidth + 1) link.title = label.textContent.replace(/\s+/g, ' ').trim();
      else link.removeAttribute('title');
    };
    topnav.addEventListener('mouseover', navFullName);
    topnav.addEventListener('focusin', navFullName);

    // On a short screen the current page's link can sit below the fold of the rail: bring it into
    // view (the rail scrolls on its own; the page does not move).
    var navCurrent = topnav.querySelector('a[aria-current="page"]');
    if (navCurrent && topnav.scrollHeight > topnav.clientHeight) {
      var navBox = topnav.getBoundingClientRect(), curBox = navCurrent.getBoundingClientRect();
      if (curBox.bottom > navBox.bottom || curBox.top < navBox.top) {
        topnav.scrollTop += curBox.top - navBox.top - (navBox.height - curBox.height) / 2;
      }
    }
    topnav.addEventListener('click', function (ev) {
      var t = ev.target;
      var sum = t && typeof t.closest === 'function' ? t.closest('details[data-nav-group] > summary') : null;
      if (!sum) return;
      var group = sum.parentNode;
      // This handler runs before the browser toggles the group, so the new state is the opposite.
      try { localStorage.setItem('mp-nav-' + group.getAttribute('data-nav-group'), group.open ? 'closed' : 'open'); } catch (e) {}
    });
  }

  // Appearance: authenticated pages are governed by 8 West ID. Public setup/login
  // pages may use the last central value cached for pre-paint fallback.
  var root = document.documentElement;
  var centralPreferences = root.getAttribute('data-preferences-source') === '8west-id';
  function curTheme() {
    if (centralPreferences) return root.getAttribute('data-theme') || 'system';
    try { return localStorage.getItem('mp-theme') || 'system'; } catch (e) { return 'system'; }
  }
  function applyTheme(t) {
    root.setAttribute('data-theme', t);
    var btns = document.querySelectorAll('[data-theme-set]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle('active', btns[i].getAttribute('data-theme-set') === t);
    }
  }
  applyTheme(curTheme());
  document.addEventListener('click', function (ev) {
    var b = ev.target.closest('[data-theme-set]');
    if (!b) return;
    if (centralPreferences) {
      window.location.href = 'https://id.8westit.com/settings.php';
      return;
    }
    var t = b.getAttribute('data-theme-set');
    try { localStorage.setItem('mp-theme', t); } catch (e) {}
    applyTheme(t);
  });
  if (window.matchMedia) {
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function () {
      if (curTheme() === 'system') applyTheme('system'); // re-evaluate the media query
    });
  }

  // Copy-to-clipboard buttons.
  document.addEventListener('click', function (ev) {
    var btn = ev.target.closest('[data-copy]');
    if (!btn) return;
    var el = document.getElementById(btn.getAttribute('data-copy'));
    if (!el) return;
    var copyText = el.textContent.trim();
    var copy = navigator.clipboard && navigator.clipboard.writeText
      ? navigator.clipboard.writeText(copyText) : Promise.reject(new Error('Clipboard unavailable'));
    copy.then(function () {
      var t = btn.textContent; btn.textContent = 'Copied';
      setTimeout(function () { btn.textContent = t; }, 1200);
    }).catch(function () {
      // Keep the exact value available when browser clipboard permission is denied.
      for (var ancestor = el.parentElement; ancestor; ancestor = ancestor.parentElement) {
        if (ancestor.tagName === 'DETAILS') ancestor.open = true;
      }
      el.scrollIntoView({ block: 'center', behavior: 'instant' });
      var selection = window.getSelection();
      if (selection) {
        var range = document.createRange(); range.selectNodeContents(el);
        selection.removeAllRanges(); selection.addRange(range);
      }
      var old = btn.textContent; btn.textContent = 'Select & copy';
      setTimeout(function () { btn.textContent = old; }, 2500);
    });
  });

  // Contextual help opens only the existing authorized Westy bubble, with no new permission.
  document.addEventListener('click', function (ev) {
    var trigger = ev.target.closest('[data-mp-ask-westy]');
    if (!trigger) return;
    var bubble = document.getElementById('westy-bubble');
    var panel = document.getElementById('westy-panel');
    if (!bubble || !panel) return;
    if (panel.hidden) bubble.click();
    var field = panel.querySelector('textarea, input:not([type="hidden"])');
    if (field) field.focus();
  });

  // Show/hide the command textarea when "Restart" is chosen.
  var jobType = document.getElementById('job_type');
  var payloadWrap = document.getElementById('payload_wrap');
  if (jobType && payloadWrap) {
    var sync = function () { payloadWrap.style.display = jobType.value === 'restart' ? 'none' : ''; };
    jobType.addEventListener('change', sync); sync();
  }

  // Live status refresh on the dashboard (works across client/site folders).
  // A list that reads status itself (All computers marks its table data-status-poll="page") is left to it.
  if (document.querySelector('.agents-grid') && !document.querySelector('.agents-grid[data-status-poll="page"]')) {
    setInterval(function () {
      fetch('status.php', { credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          if (!d.ok) return;
          d.agents.forEach(function (a) {
            var link = document.querySelector('.agents-grid a[href="agent.php?id=' + a.id + '"]');
            if (!link) return;
            var tr = link.closest('tr');
            var dot = tr.querySelector('.dot');
            if (dot) dot.className = 'dot ' + (a.online ? 'dot-on' : 'dot-off');
            // Where the dot is followed by the word (the client page), the word follows the dot.
            var word = dot ? dot.nextSibling : null;
            if (word && word.nodeType === 3 && /^\s*(Online|Offline)\s*$/.test(word.textContent)) word.textContent = a.online ? ' Online' : ' Offline';
            var ls = tr.querySelector('.cell-lastseen');
            if (ls) ls.textContent = a.last_seen;
          });
        }).catch(function () {});
    }, 20000);
  }

  // Live job status on the agent detail page. Reconciles rows IN PLACE from agent_jobs.php (status,
  // exit code, and output cell) and prepends genuinely new rows — replacing the old full-page
  // location.reload() on job-finish. The reload used to reset the Technician Workspace tab state and
  // blank the job/output panel; in-place updates avoid both, and the flicker, in classic mode too.
  var jobsTable = document.querySelector('.jobs-table');
  if (jobsTable) {
    var jobsAgentId = jobsTable.getAttribute('data-agent');
    var jobsBody = jobsTable.querySelector('tbody');
    // Plain-language labels (display only — data attributes, classes, and payloads keep raw values).
    // Mirrors mp_job_type_label() in portal/lib/render.php: change both together.
    var JOB_LABELS = { patch_scan: 'Windows Update scan', patch_install: 'Install updates',
      winget_upgrade: 'App upgrades', winget_install: 'Install app', winget_scan: 'App inventory scan',
      rustdesk_refresh: 'Remote-access repair', agent_update: 'Milepost agent update',
      powershell: 'PowerShell command', cmd: 'Command Prompt command', restart: 'Restart computer',
      file_push: 'Send a file', file_pull: 'Get a file',
      message: 'Message to user', script: 'Saved script' };
    // The words agent.php's Recent commands table uses for a job's state and result: change both together.
    var STATUS_LABELS = { queued: 'Waiting', running: 'Running', done: 'Finished', error: 'Failed', expired: 'Did not finish in time' };
    var jobLabel = function (t) {
      if (JOB_LABELS[t]) return JOB_LABELS[t];
      return String(t || '').replace(/_/g, ' ');
    };
    var statusLabel = function (s, j) {
      if (s === 'expired' && j && j.picked_at === null && j.prior_claim) return 'Expired';
      if (s === 'expired' && j && j.picked_at === null) return 'Not sent';
      if (j && j.saved_run) {
        if (s === 'running') return 'Sent, waiting for result';
        if (s === 'expired') return 'Result unknown';
        if ((s === 'done' || s === 'error') && j.exit_code === null) return 'Finished; outcome unknown';
      }
      return STATUS_LABELS[s] || String(s || '');
    };
    // What came back, in words. Mirrors agent.php's server render.
    var resultWords = function (j) {
      if (j.status === 'expired' && j.picked_at === null && j.prior_claim) return "Can't confirm whether it ran";
      if (j.status === 'expired' && j.picked_at === null) return 'Nothing was run';
      var code = j.exit_code;
      if (code === null || code === undefined) {
        if (j.saved_run && (j.status === 'done' || j.status === 'error')) return 'Outcome unknown: no exit code';
        if (j.status === 'queued' || j.status === 'running') return 'Not finished yet';
        if (j.status === 'expired') return 'No result came back';
        return j.status === 'error' ? 'Failed' : 'No error';
      }
      return Number(code) === 0 ? 'No error' : 'Failed (exit code ' + String(Number(code)) + ')';
    };
    // What ran: the tool's own name when the job came from a tool, else the kind of job.
    var jobName = function (j) { return j.action_name ? String(j.action_name) : jobLabel(j.job_type); };
    // When it was started, on the person's own clock when the page offers that (the computer page does),
    // else as an age.
    var jobWhen = function (createdAt) {
      var at = createdAt ? new Date(createdAt.replace(' ', 'T') + 'Z') : null;
      if (!at || isNaN(at.getTime())) return { text: '', iso: '' };
      var text = typeof window.mpComputerWhen === 'function' ? window.mpComputerWhen(at)
        : humanAge(Math.floor(Date.now() / 1000) - Math.floor(at.getTime() / 1000));
      return { text: text, iso: at.toISOString() };
    };
    // Set a cell's text only when it differs, so the 6s reconcile never churns a correct cell.
    var setText = function (node, text) { if (node && node.textContent !== text) node.textContent = text; };
    // Columns: 0 what ran, 1 status, 2 result, 3 when, 4 "View result". The result itself opens in the
    // page's result panel (the button carries the job id; the page's own script listens for it), so the
    // table holds no output and a poll can never replace what someone is reading.
    var makeJobRow = function (j) {
      var tr = document.createElement('tr'); tr.setAttribute('data-job', j.id);
      var name = document.createElement('td'); name.textContent = jobName(j); tr.appendChild(name);
      if (j.script_run_id) {
        var runLink = document.createElement('a'); runLink.setAttribute('data-script-run-history', '');
        runLink.href = 'script_run.php?id=' + encodeURIComponent(j.script_run_id); runLink.textContent = 'View script run';
        name.appendChild(document.createTextNode(' ')); name.appendChild(runLink);
      }
      var state = document.createElement('td');
      var tag = document.createElement('span'); tag.className = 'tag tag-' + j.status; tag.textContent = statusLabel(j.status, j);
      state.appendChild(tag); tr.appendChild(state);
      var result = document.createElement('td'); result.textContent = resultWords(j); tr.appendChild(result);
      var when = document.createElement('td'); when.className = 'muted';
      var started = jobWhen(j.created_at);
      var time = document.createElement('time'); time.textContent = started.text; if (started.iso) time.dateTime = started.iso;
      when.appendChild(time); tr.appendChild(when);
      var open = document.createElement('td');
      var view = document.createElement('button'); view.type = 'button'; view.className = 'btn-sm btn-ghost';
      view.setAttribute('data-job-result', String(j.id)); view.textContent = 'View result';
      open.appendChild(view); tr.appendChild(open);
      return tr;
    };
    var reconcileJobs = function () {
      fetch('agent_jobs.php?id=' + jobsAgentId, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          if (!d.ok || !d.jobs) return;
          for (var i = d.jobs.length - 1; i >= 0; i--) {   // oldest-first so prepends end newest-on-top
            var j = d.jobs[i];
            var tr = jobsTable.querySelector('tr[data-job="' + j.id + '"]');
            if (!tr) { if (jobsBody) jobsBody.insertBefore(makeJobRow(j), jobsBody.firstChild); continue; }
            var tag = tr.querySelector('.tag');
            if (tag) { tag.className = 'tag tag-' + j.status; setText(tag, statusLabel(j.status, j)); }
            // the server names a row by its kind of job; a tool's own name comes with this read
            if (j.action_name) setText(tr.children[0], jobName(j));
            setText(tr.children[2], resultWords(j));
          }
        }).catch(function () {});
    };
    reconcileJobs();
    setInterval(reconcileJobs, 6000);
  }

  // Visible live metrics over the existing WSS backend, with an honest HTTP fallback.
  function fmtPct(v) { return String(Math.round(v * 10) / 10); }
  function humanUptime(secs) {
    var s = Math.max(0, Math.floor(secs));
    var d = Math.floor(s / 86400);
    var h = Math.floor((s % 86400) / 3600);
    var m = Math.floor((s % 3600) / 60);
    if (d > 0) return d + 'd ' + h + 'h';
    if (h > 0) return h + 'h ' + m + 'm';
    if (m > 0) return m + 'm';
    return '<1m';
  }
  function humanAge(s) { // mirrors $fmtAge() in agent.php
    s = Math.max(0, Math.floor(s));
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago';
    return Math.floor(s / 86400) + 'd ago';
  }
  function renderVolumes(box, d) {
    var list = box.querySelector('[data-volumes]');
    if (!list || !Array.isArray(d.volumes)) return;
    function add(parent, tag, cls, text) {
      var el = document.createElement(tag);
      el.className = cls;
      if (text) el.textContent = text;
      parent.appendChild(el);
      return el;
    }
    function gb(value) { return Math.round(value * 10) / 10 + ' GB'; }
    list.textContent = d.volumes.length ? '' : 'No disk information yet.';
    d.volumes.forEach(function (v) {
      var row = add(list, 'div', 'mp-vol');
      add(row, 'strong', '', (v.drive + ' ' + (v.label || '')).trim());
      if (Number.isFinite(v.used_pct)) {
        var pct = Math.max(0, Math.min(100, v.used_pct));
        var bar = add(row, 'div', 'mp-bar');
        bar.setAttribute('role', 'img');
        bar.setAttribute('aria-label', Math.round(pct * 10) / 10 + '% used');
        var fill = add(bar, 'span', 'mp-bar-fill' + (pct >= 90 ? ' is-full' : pct >= 75 ? ' is-high' : ''));
        fill.setAttribute('data-bar', 'volume');
        fill.style.width = pct + '%';
      }
      var details = [];
      if (Number.isFinite(v.free_gb)) {
        details.push(gb(v.free_gb) + ' free' + (Number.isFinite(v.size_gb) ? ' of ' + gb(v.size_gb) : ''));
      } else if (Number.isFinite(v.size_gb)) details.push(gb(v.size_gb));
      if (v.filesystem) details.push(v.filesystem);
      if (!v.live && v.as_of) details.push('as of ' + v.as_of + ' UTC');
      add(row, 'div', 'muted', details.join(' · '));
    });
    if (d.volumes_more > 0) add(list, 'div', '', 'and ' + d.volumes_more + ' more');
  }
  function renderLive(box, d) {
    // The tile grid is always present; just toggle the "no metrics yet" hint so a fresh
    // agent's card becomes live in place (no reload) once data starts flowing.
    var hint = box.querySelector('[data-live-empty]');
    if (hint) hint.hidden = (d.source !== 'none');
    ['cpu', 'mem', 'disk_c'].forEach(function (key) {
      var v = d[key];
      var has = (v !== null && v !== undefined);
      var span = box.querySelector('[data-metric="' + key + '"]');
      var unit = box.querySelector('[data-unit="' + key + '"]');
      var bar = box.querySelector('[data-bar="' + key + '"]');
      if (span) span.textContent = has ? fmtPct(v) : 'Not reported';
      if (unit) unit.hidden = !has; // keep the "%" in sync with the value (no "— %" drift)
      if (bar) {
        var pct = has ? Math.max(0, Math.min(100, v)) : 0;
        bar.style.width = pct + '%';
        // The bar's colour says how full it is: calm below 75%, amber from 75%, red from 90%.
        bar.classList.toggle('is-high', has && pct >= 75 && pct < 90);
        bar.classList.toggle('is-full', has && pct >= 90);
      }
    });
    // Uptime and the signed-in person are shown with the facts under the computer's name, outside this card.
    var u = box.querySelector('[data-metric="uptime"]') || document.querySelector('[data-metric="uptime"]');
    if (u) u.textContent = (d.uptime_secs === null || d.uptime_secs === undefined) ? 'Not reported' : humanUptime(d.uptime_secs);
    var us = box.querySelector('[data-metric="user"]') || document.querySelector('[data-metric="user"]');
    if (us) us.textContent = d.logged_user ? d.logged_user : 'Not reported';
    var dot = box.querySelector('[data-live-dot]');
    if (dot) dot.className = 'dot ' + (d.online ? 'dot-on' : 'dot-off');
    var f = box.querySelector('[data-live-fresh]');
    if (f) {
      var hb = parseInt(box.getAttribute('data-heartbeat'), 10) || 60;
      var stale = false;
      if (d.source === 'realtime') {
        stale = d.stale || d.sampled_age_secs == null;
        f.textContent = !d.online ? 'Offline — last reading' : stale ? 'Stale — last reading' :
          'Live · ' + humanAge(d.sampled_age_secs) + ' · ' + (d.metrics_interval || 60) + 's sampling';
      }
      else if (d.source === 'snapshot' && d.sampled_age_secs != null) {
        stale = d.sampled_age_secs > Math.max(60, hb) * 2.5;
        f.textContent = (!d.online ? 'Offline · ' : stale ? 'Stale · ' : 'Last report · ') + humanAge(d.sampled_age_secs);
      } else f.textContent = '—';
      f.classList.toggle('mp-stale', stale);
    }
    Object.keys(d.rates || {}).forEach(function (key) {
      var target = box.querySelector('[data-rate="' + key + '"]');
      // No reading reads "Not reported", the words every other tile and the Mac and Linux page use.
      var rate = d.rates[key];
      if (target) target.textContent = (typeof rate === 'number' && isFinite(rate))
        ? metricValue(rate, key.indexOf('disk_') === 0 ? 'B/s' : 'kbps') : 'Not reported';
    });
    var times = box.querySelector('[data-live-time]');
    if (times) times.textContent = 'Reading: ' + (d.sampled_at ? new Date(d.sampled_at * 1000).toLocaleString() : 'not reported') +
      ' · Report received: ' + (d.received_at ? new Date(d.received_at * 1000).toLocaleString() : 'not reported');
    var companionBox = document.querySelector('[data-companion-inventory]');
    if (companionBox) {
      var report = d.companion_inventory;
      var installed = companionBox.querySelector('[data-companion-installed]');
      var running = companionBox.querySelector('[data-companion-running]');
      var reported = companionBox.querySelector('[data-companion-time]');
      if (installed && report) installed.textContent = report.installed_version || 'Unavailable';
      var versions = report && Array.isArray(report.running) ? report.running.map(function (r) { return r.version; }).filter(function (v) { return typeof v === 'string' && /^[0-9.]{1,24}$/.test(v); }) : [];
      if (running) running.textContent = !d.stale && d.online && versions.length ? versions.filter(function (v, i) { return versions.indexOf(v) === i; }).join(', ') : 'Unknown — no fresh process report';
      if (reported && report) {
        var processTimes = (report.running || []).map(function (r) { return new Date(r.reported_at * 1000).toLocaleString(); });
        reported.textContent = 'Installed checked: ' + (report.installed_checked_at ? new Date(report.installed_checked_at * 1000).toLocaleString() : 'unavailable') +
          ' · Process report: ' + (processTimes.length ? processTimes.join(', ') : 'unavailable') +
          ' · Received: ' + (d.received_at ? new Date(d.received_at * 1000).toLocaleString() : 'unavailable');
      }
    }
  }
  function metricValue(value, unit) {
    if (typeof value !== 'number' || !isFinite(value)) return 'Unavailable';
    if (unit === '%') return fmtPct(value) + '%';
    if (unit === 'B/s') return value >= 1048576 ? (value / 1048576).toFixed(1) + ' MiB/s' :
      value >= 1024 ? (value / 1024).toFixed(1) + ' KiB/s' : Math.round(value) + ' B/s';
    if (unit === 'kbps') return value >= 1000 ? (value / 1000).toFixed(1) + ' Mbps' : value.toFixed(1) + ' kbps';
    return String(value);
  }
  var liveBox = document.querySelector('[data-agent-live]');
  if (liveBox) {
    var liveId = liveBox.getAttribute('data-agent-live');
    var random = new Uint8Array(16); window.crypto.getRandomValues(random);
    var viewer = Array.prototype.map.call(random, function (x) { return ('0' + x.toString(16)).slice(-2); }).join('');
    var liveTimer = null, liveSocket = null, liveAbort = null, liveGeneration = 0;
    var liveVisible = true, versionVisible = false, pageLeaving = false, lastLive = null, lastAt = 0, sparkPoints = {};
    var versionBox = document.querySelector('[data-companion-inventory]');
    function visibleLive() { return !pageLeaving && !document.hidden &&
      ((liveVisible && liveBox.getClientRects().length > 0) || (versionVisible && versionBox && versionBox.getClientRects().length > 0)); }
    function showReading(d) {
      lastLive = d; lastAt = Date.now(); renderLive(liveBox, d);
      renderVolumes(liveBox, d);
      if (d.stale || d.source !== 'realtime' || !d.received_at) return;
      var values = Object.assign({ cpu: d.cpu, mem: d.mem }, d.rates || {});
      Object.keys(values).forEach(function (key) {
        var value = values[key], svg = liveBox.querySelector('[data-spark="' + key + '"]');
        if (!svg || typeof value !== 'number' || !isFinite(value)) return;
        var points = sparkPoints[key] = sparkPoints[key] || [];
        if (points.length && points[points.length - 1][0] >= d.received_at) return;
        points.push([d.received_at, value]);
        while (points.length > 90 || (points.length && d.received_at - points[0][0] > 180)) points.shift();
        var max = key === 'cpu' || key === 'mem' ? 100 : Math.max(1, Math.max.apply(null, points.map(function (p) { return p[1]; })));
        var from = d.received_at - 180, lines = [], line = [];
        points.forEach(function (p, i) {
          if (i && p[0] - points[i - 1][0] > Math.max(10, (d.metrics_interval || 60) * 2.5)) { if (line.length) lines.push(line); line = []; }
          line.push(((p[0] - from) / 180 * 160).toFixed(1) + ',' + (31 - p[1] / max * 30).toFixed(1));
        });
        if (line.length) lines.push(line);
        svg.innerHTML = lines.map(function (l) { return '<polyline points="' + l.join(' ') + '"/>'; }).join('');
      });
    }
    function releaseLive() {
      ++liveGeneration; clearTimeout(liveTimer);
      if (liveAbort) { liveAbort.abort(); liveAbort = null; }
      if (liveSocket) { var old = liveSocket; liveSocket = null; old.close(); }
      fetch('agent_live.php?id=' + liveId + '&viewer=' + viewer + '&watch=0',
        { credentials: 'same-origin', cache: 'no-store', keepalive: true }).catch(function () {});
    }
    function pullLive() {
      if (!visibleLive() || liveSocket || liveAbort) return;
      clearTimeout(liveTimer); liveTimer = null;
      var generation = liveGeneration;
      liveAbort = new AbortController();
      fetch('agent_live.php?id=' + liveId + '&viewer=' + viewer + '&watch=1&stream=1',
        { credentials: 'same-origin', cache: 'no-store', signal: liveAbort.signal })
        .then(function (r) { if (r.status === 401 || r.status === 404) { releaseLive(); pageLeaving = true; throw new Error('view unavailable'); } return r.json(); })
        .then(function (d) {
          if (generation !== liveGeneration || !visibleLive() || !d.ok) return;
          showReading(d);
          if (!d.stream || !window.WebSocket) return;
          var ws = liveSocket = new WebSocket(d.stream.url, 'milepost.v1');
          ws.onopen = function () { if (generation === liveGeneration && visibleLive()) ws.send(JSON.stringify({ t: 'metrics_view', id: null, ts: Math.floor(Date.now() / 1000), ref: null, d: { ticket: d.stream.ticket } })); else ws.close(); };
          ws.onmessage = function (event) {
            if (generation !== liveGeneration || !visibleLive()) return;
            var frame; try { frame = JSON.parse(event.data); } catch (error) { return; }
            if (frame.t !== 'metrics_view') return;
            var p = frame.d;
            if (!p || !p.online) { if (lastLive) { lastLive.online = false; lastLive.stale = true; renderLive(liveBox, lastLive); } ws.close(); return; }
            var received = p.received_at || p.last_metrics_ts, age = received ? Math.max(0, (p.server_time || Date.now() / 1000) - received) + Math.max(0, p.sample_duration_ms || 0) / 1000 : null;
            var rates = { disk_read_bps: null, disk_write_bps: null, net_down_kbps: null, net_up_kbps: null };
            (p.series || []).forEach(function (s) { if (s && Object.prototype.hasOwnProperty.call(rates, s.k) && s.i === '' && typeof s.v === 'number' && isFinite(s.v) && s.v >= 0) rates[s.k] = s.v; });
            showReading({ source: 'realtime', online: true, cpu: p.cpu, mem: p.mem, disk_c: p.disk_c,
              uptime_secs: p.uptime_secs, logged_user: p.logged_user || d.logged_user, rates: rates,
              companion_inventory: p.companion_inventory,
              received_at: received, sampled_at: p.sampled_at, sampled_age_secs: age,
              metrics_interval: p.metrics_interval, stale: age === null || age > Math.max(10, (p.metrics_interval || 60) * 2.5) });
          };
          ws.onclose = function (event) {
            if (liveSocket === ws) liveSocket = null;
            if (generation === liveGeneration && visibleLive()) { clearTimeout(liveTimer); liveTimer = setTimeout(pullLive, event.code === 1000 && event.reason === 'renew portal authorization' ? 0 : 7000); }
          };
          ws.onerror = function () { ws.close(); };
        }).catch(function () { if (generation === liveGeneration && visibleLive() && lastLive) { lastLive.stale = true; renderLive(liveBox, lastLive); } })
        .finally(function () {
          if (generation !== liveGeneration) return;
          liveAbort = null;
          if (!liveSocket && visibleLive()) { clearTimeout(liveTimer); liveTimer = setTimeout(pullLive, 7000); }
        });
    }
    document.addEventListener('visibilitychange', function () { if (visibleLive()) pullLive(); else releaseLive(); });
    window.addEventListener('pagehide', function () { pageLeaving = true; releaseLive(); });
    window.addEventListener('pageshow', function () { pageLeaving = false; pullLive(); });
    if (window.IntersectionObserver) {
      var metricObserver = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) { if (entry.target === liveBox) liveVisible = entry.isIntersecting; else versionVisible = entry.isIntersecting; });
      if (visibleLive()) pullLive(); else releaseLive();
      });
      metricObserver.observe(liveBox); if (versionBox) metricObserver.observe(versionBox);
    }
    setInterval(function () {
      if (!lastLive || !visibleLive()) return;
      var d = Object.assign({}, lastLive);
      d.sampled_age_secs = lastLive.sampled_age_secs == null ? null : lastLive.sampled_age_secs + (Date.now() - lastAt) / 1000;
      d.stale = lastLive.stale || d.sampled_age_secs == null || d.sampled_age_secs > Math.max(10, (d.metrics_interval || 60) * 2.5);
      renderLive(liveBox, d); // Age the reading only; never invent a metric sample.
    }, 1000);
    pullLive();
  }

  // Performance history chart on the agent detail page (dependency-free SVG line chart).
  // Reads metrics_history.php: a dynamic % family (CPU/Memory + every disk volume) is charted,
  // and the non-% gauges (network / SMART health / temperature) show as a latest-value readout.
  var chartCard = document.querySelector('[data-metric-history]');
  if (chartCard) {
    var histId    = chartCard.getAttribute('data-metric-history');
    // Optional source override (same response shape): the NOC page points this at its
    // fleet-average endpoint so the identical chart/legend/empty handling is reused.
    var histSrc   = chartCard.getAttribute('data-metric-history-src') || '';
    var canvas    = chartCard.querySelector('[data-chart-canvas]');
    var legendEl  = chartCard.querySelector('[data-chart-legend]');
    var extrasEl  = chartCard.querySelector('[data-chart-extras]');
    var emptyEl   = chartCard.querySelector('[data-chart-empty]');
    var rangeBtns = chartCard.querySelectorAll('[data-range]');
    var familyBtns = chartCard.querySelectorAll('[data-family]');
    var curFamily = 'usage', hiddenSeries = {}, chartData = null;
    var curRange  = '24h';
    var reqSeq    = 0; // drop out-of-order responses when the range is switched quickly
    var DISK_PALETTE = ['var(--green)', 'var(--blue-light)', 'var(--red)', 'var(--slate)', 'var(--amber)'];

    var pad2 = function (n) { return (n < 10 ? '0' : '') + n; };
    function timeLabel(ts, range) {
      var d = new Date(ts * 1000);
      if (range === '7d') return (d.getMonth() + 1) + '/' + d.getDate();
      return pad2(d.getHours()) + ':' + pad2(d.getMinutes());
    }
    // Stable color per series: CPU/Memory fixed (match the live tiles), disks cycle a palette.
    function colorize(pct) {
      var di = 0;
      return (pct || []).map(function (s) {
        var c = s.key === 'cpu' ? 'var(--blue)'
              : s.key === 'mem' ? 'var(--amber)'
              : DISK_PALETTE[(di++) % DISK_PALETTE.length];
        return { s: s, color: c };
      });
    }
    function hasPct(series) { return series.some(function (it) { return it.s.points && it.s.points.length; }); }

    function buildSvg(d, series) {
      var W = 720, H = 220, padL = 76, padR = 10, padT = 10, padB = 22;
      var plotW = W - padL - padR, plotH = H - padT - padB;
      var from = d.from, now = d.server_time || Math.floor(Date.now() / 1000);
      var maximum = d.unit && d.unit !== '%' ? Math.max(1, Math.max.apply(null, series.reduce(function (all, it) { return all.concat((it.s.points || []).map(function (pt) { return pt[1]; })); }, []))) : 100;
      var span = Math.max(1, now - from);
      function x(ts) { return padL + ((ts - from) / span) * plotW; }
      function y(v) { return padT + (1 - Math.max(0, Math.min(maximum, v)) / maximum) * plotH; }
      var p = ['<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Performance history">'];
      [0, .25, .5, .75, 1].map(function (fraction) { return maximum * fraction; }).forEach(function (g) {
        var yy = y(g).toFixed(1);
        p.push('<line class="mp-grid" x1="' + padL + '" y1="' + yy + '" x2="' + (W - padR) + '" y2="' + yy + '"/>');
        p.push('<text class="mp-axis" x="' + (padL - 4) + '" y="' + (y(g) + 3).toFixed(1) + '" text-anchor="end">' + metricValue(g, d.unit || '%') + '</text>');
      });
      var ticks = 4;
      for (var i = 0; i <= ticks; i++) {
        var ts = from + (span * i / ticks), xx = x(ts).toFixed(1);
        var anchor = i === 0 ? 'start' : (i === ticks ? 'end' : 'middle');
        p.push('<text class="mp-axis" x="' + xx + '" y="' + (H - 6) + '" text-anchor="' + anchor + '">' + timeLabel(ts, d.range) + '</text>');
      }
      // Colors come from a fixed client-side palette (never server strings) so this innerHTML is safe.
      series.forEach(function (it) {
        if (hiddenSeries[it.s.key + '|' + it.s.instance]) return;
        var pts = it.s.points || [];
        if (!pts.length) return;
        if (pts.length === 1) {
          // A lone sample renders invisibly as a polyline — draw a dot so it is visible.
          p.push('<circle cx="' + x(pts[0][0]).toFixed(1) + '" cy="' + y(pts[0][1]).toFixed(1) + '" r="2.6" fill="' + it.color + '"/>');
          return;
        }
        var line = pts.map(function (pt) { return x(pt[0]).toFixed(1) + ',' + y(pt[1]).toFixed(1); }).join(' ');
        p.push('<polyline class="mp-line" style="stroke:' + it.color + '" points="' + line + '"/>');
      });
      p.push('</svg>');
      return p.join('');
    }

    // Legend + extras are built as DOM nodes (textContent) so server-derived labels/instances can
    // never inject markup, even though the portal already sanitizes metric keys/instances on ingest.
    function renderLegend(series) {
      legendEl.textContent = '';
      series.forEach(function (it) {
        var pts = it.s.points || [];
        var last = pts.length ? pts[pts.length - 1][1] : null;
        var span = document.createElement('button'); span.className = 'mp-leg'; span.type = 'button';
        var identity = it.s.key + '|' + it.s.instance;
        span.setAttribute('aria-pressed', hiddenSeries[identity] ? 'false' : 'true');
        span.onclick = function () { hiddenSeries[identity] = !hiddenSeries[identity]; renderLegend(series); canvas.innerHTML = buildSvg(chartData, series); };
        var dot = document.createElement('span'); dot.className = 'dot'; dot.style.background = it.color;
        var b = document.createElement('b'); b.textContent = metricValue(last, it.s.unit || '%');
        span.appendChild(dot);
        span.appendChild(document.createTextNode(' ' + it.s.label + ' '));
        span.appendChild(b);
        legendEl.appendChild(span);
      });
    }
    function fmtRate(kbps) {
      if (kbps >= 1000) return (kbps / 1000).toFixed(1) + ' Mbps';
      return Math.round(kbps) + ' kbps';
    }
    function fmtGb(g) { return (g >= 100 ? Math.round(g) : Math.round(g * 10) / 10) + ' GB'; }
    function chip(label, value) {
      var el = document.createElement('span'); el.className = 'mp-extra';
      var k = document.createElement('span'); k.className = 'mp-extra-k'; k.textContent = label;
      var b = document.createElement('b'); b.textContent = value;
      el.appendChild(k); el.appendChild(b); return el;
    }
    function renderExtras(latest) {
      if (!extrasEl) return;
      extrasEl.textContent = '';
      if (!latest || !latest.length) { extrasEl.hidden = true; return; }
      var by = {};
      latest.forEach(function (l) { (by[l.key] = by[l.key] || []).push(l); });
      var chips = [];
      if (by.net_down_kbps || by.net_up_kbps) {
        var down = by.net_down_kbps ? by.net_down_kbps[0].value : null;
        var up = by.net_up_kbps ? by.net_up_kbps[0].value : null;
        chips.push(chip('Network', '↓ ' + metricValue(down, 'kbps') + '   ↑ ' + metricValue(up, 'kbps')));
      }
      (by.disk_free_gb || []).forEach(function (d) {
        chips.push(chip('Disk ' + d.instance + ' free', fmtGb(d.value)));
      });
      (by.disk_health || []).forEach(function (h) {
        var multi = (by.disk_health || []).length > 1;
        chips.push(chip('Disk health' + (multi ? ' ' + h.instance : ''), h.value >= 1 ? 'OK' : 'At risk'));
      });
      (by.temp_c || []).forEach(function (t) {
        var multi = (by.temp_c || []).length > 1;
        chips.push(chip('Temp' + (multi ? ' ' + t.instance : ''), Math.round(t.value) + '°C'));
      });
      if (!chips.length) { extrasEl.hidden = true; return; }
      chips.forEach(function (c) { extrasEl.appendChild(c); });
      extrasEl.hidden = false;
    }

    function loadChart() {
      if (document.hidden || !chartCard.getClientRects().length) return;
      var myReq = ++reqSeq;
      fetch((histSrc !== '' ? histSrc + '?range=' + curRange
                            : 'metrics_history.php?id=' + histId + '&range=' + curRange + '&metric=' + curFamily),
            { credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          if (myReq !== reqSeq || !d || !d.ok) return; // ignore stale/out-of-order responses
          chartData = d;
          var series = colorize(d.pct);
          var anyPct = hasPct(series);
          var anyLatest = d.latest && d.latest.length;
          if (!anyPct && !anyLatest) {
            canvas.innerHTML = ''; legendEl.textContent = '';
            if (extrasEl) { extrasEl.hidden = true; extrasEl.textContent = ''; }
            if (emptyEl) emptyEl.hidden = false;
            return;
          }
          if (emptyEl) emptyEl.hidden = true;
          renderLegend(series);
          canvas.innerHTML = anyPct ? buildSvg(d, series) : '';
          renderExtras(d.latest);
          var caption = chartCard.querySelector('[data-chart-caption]');
          if (caption) caption.textContent = 'Historical averages · ' + d.bucket_secs + 's per point · ' + (d.unit || '%') + '. Select a legend line to show or hide it.';
        }).catch(function () {});
    }
    familyBtns.forEach(function (button) { button.addEventListener('click', function () {
      curFamily = button.getAttribute('data-family');
      familyBtns.forEach(function (b) { b.classList.toggle('active', b === button); b.setAttribute('aria-pressed', b === button ? 'true' : 'false'); });
      loadChart();
    }); });
    document.addEventListener('visibilitychange', function () { if (!document.hidden) loadChart(); else ++reqSeq; });
    for (var bi = 0; bi < rangeBtns.length; bi++) {
      rangeBtns[bi].addEventListener('click', function (ev) {
        var b = ev.currentTarget;
        curRange = b.getAttribute('data-range');
        for (var j = 0; j < rangeBtns.length; j++) {
          var on = rangeBtns[j] === b;
          rangeBtns[j].classList.toggle('active', on);
          rangeBtns[j].setAttribute('aria-pressed', on ? 'true' : 'false');
        }
        loadChart();
      });
    }
    loadChart();
    setInterval(loadChart, 60000);
  }

  // ── Phase 5.3 UI redesign — shared clarity helpers ──────────────────────────────────────────
  // Toast confirmation: one reusable element, text set via textContent only. Pages call
  // window.mpToast('Saved') after a successful action instead of relying on silent re-renders.
  var toastEl = null, toastTimer = null;
  window.mpToast = function (msg) {
    if (!toastEl) {
      toastEl = document.createElement('div');
      toastEl.className = 'mp-toast';
      toastEl.setAttribute('role', 'status');
      document.body.appendChild(toastEl);
    }
    toastEl.textContent = String(msg || '');
    toastEl.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { toastEl.classList.remove('show'); }, 2600);
  };

  // Masked secrets: <span class="mp-secret" data-hidden="1"><code id="x" data-secret="...">••••</code>
  // <button data-reveal="x">Reveal</button></span>. The real value lives in data-secret and is only
  // put on screen after an explicit click; clicking again re-masks. textContent only — never HTML.
  document.addEventListener('click', function (ev) {
    var btn = ev.target && ev.target.closest ? ev.target.closest('[data-reveal]') : null;
    if (!btn) return;
    var code = document.getElementById(btn.getAttribute('data-reveal'));
    if (!code) return;
    var wrap = code.closest('.mp-secret');
    var hidden = wrap && wrap.getAttribute('data-hidden') === '1';
    if (hidden) {
      code.textContent = code.getAttribute('data-secret') || '';
      if (wrap) wrap.setAttribute('data-hidden', '0');
      btn.textContent = 'Hide';
    } else {
      code.textContent = '••••••••';
      if (wrap) wrap.setAttribute('data-hidden', '1');
      btn.textContent = 'Reveal';
    }
  });

  // ── Phase 5.4: global command palette (Ctrl/Cmd-K) ─────────────────────────────────────────
  // Search: find a computer, a person or a client, or go to a page. Opened by the field in the top
  // bar ([data-mp-palette-open]), Ctrl/Cmd-K or "/". Data comes from palette_data.php (session-authed,
  // labels only) fetched lazily on first open and cached for the page's lifetime. All rows are
  // built with createElement/textContent — server strings never reach innerHTML. The palette only
  // navigates: every row is a link to a page that keeps its own checks, and nothing here sends a change.
  //
  // Its second version (audit D, D10):
  //  - Before anything is typed it shows what this person opened lately: the computers and clients they
  //    opened through search (kept in this browser, by id only, apart for each person), then Home's
  //    recently connected computers. Then the pages.
  //  - A computer or a client has a second level (the right arrow, or the › at the end of its row): a
  //    computer's Connect and the parts of its page, a client's tabs and "Add computer for" it. Typing a
  //    name and a part ("frontdesk run", "harbor alerts") finds that row from the top.
  //  - "/" opens search, "g" then a letter goes to a rail item, "?" lists the keys (as does the rail's
  //    "Keyboard shortcuts"). Those single keys can be turned off in that list.
  //  - A page with no search field (one that holds a secret) has none of this: no palette, no keys.
  var PAL_TITLE = 'Find a computer, person or client';
  var PAL_MAX = { computer: 8, client: 5, part: 6, page: 6, recent: 5 };
  // More words a person may type for the two parts that are not tabs (never shown).
  var PAL_CONNECT_WORDS = 'connect remote screen control';
  var PAL_ADD_WORDS = 'add computer install setup deploy new';
  var palEl = null, palInput = null, palList = null, palNote = null, palChip = null, palMore = null;
  var palData = null, palLoading = false;
  var palSel = 0, palItems = [], palRows = [], palOpener = null, palScope = null;

  function palNode(tag, cls, text) {
    var el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text) el.textContent = text;
    return el;
  }
  // An id from the server, as the digits of a whole number, so a link is never built from anything else.
  function palId(v) { return String(Math.max(0, parseInt(v, 10) || 0)); }
  // Search exists only where the page offers its field. A page that holds a secret offers none.
  function palOffered() { return !!document.querySelector('[data-mp-palette-open]'); }

  function palBuild() {
    palEl = palNode('div', 'mp-palette');
    palEl.setAttribute('role', 'dialog');
    palEl.setAttribute('aria-modal', 'true');
    palEl.setAttribute('aria-label', 'Search Milepost');
    var box = palNode('div', 'mp-palette-box');
    var field = palNode('div', 'mp-palette-field');
    var ns = 'http://www.w3.org/2000/svg';
    var ico = document.createElementNS(ns, 'svg');
    ico.setAttribute('viewBox', '0 0 24 24');
    ico.setAttribute('aria-hidden', 'true');
    var ring = document.createElementNS(ns, 'circle');
    ring.setAttribute('cx', '11'); ring.setAttribute('cy', '11'); ring.setAttribute('r', '6');
    var handle = document.createElementNS(ns, 'path');
    handle.setAttribute('d', 'm16 16 4 4');
    ico.appendChild(ring); ico.appendChild(handle);
    // While a computer's or a client's parts are listed, its name sits in front of the field.
    palChip = palNode('span', 'mp-palette-chip');
    palChip.hidden = true;
    palInput = document.createElement('input');
    palInput.type = 'text';
    palInput.id = 'mp-palette-input';
    palInput.placeholder = PAL_TITLE;
    palInput.autocomplete = 'off';
    palInput.spellcheck = false;
    palInput.setAttribute('aria-label', PAL_TITLE);
    palInput.setAttribute('role', 'combobox');
    palInput.setAttribute('aria-expanded', 'true');
    palInput.setAttribute('aria-autocomplete', 'list');
    palInput.setAttribute('aria-controls', 'mp-palette-list');
    field.appendChild(ico); field.appendChild(palChip); field.appendChild(palInput);
    palList = palNode('ul', 'mp-palette-list');
    palList.id = 'mp-palette-list';
    palList.setAttribute('role', 'listbox');
    palList.setAttribute('aria-label', 'Search results');
    var foot = palNode('div', 'mp-palette-foot');
    palNote = palNode('span', 'mp-palette-note');
    palNote.setAttribute('role', 'status');
    var keys = palNode('span', 'mp-palette-keys');
    keys.appendChild(palNode('kbd', '', 'Enter'));
    keys.appendChild(palNode('span', '', 'open'));
    palMore = palNode('span', 'mp-palette-more');
    palMore.appendChild(palNode('kbd', '', '→'));
    palMore.appendChild(palNode('span', '', 'more'));
    palMore.hidden = true;
    keys.appendChild(palMore);
    keys.appendChild(palNode('kbd', '', 'Esc'));
    keys.appendChild(palNode('span', '', 'close'));
    foot.appendChild(palNote); foot.appendChild(keys);
    box.appendChild(field); box.appendChild(palList); box.appendChild(foot);
    palEl.appendChild(box);
    document.body.appendChild(palEl);
    palEl.addEventListener('mousedown', function (ev) { if (ev.target === palEl) palClose(); });
    palInput.addEventListener('input', function () { palSel = 0; palRender(); });
    palInput.addEventListener('keydown', function (ev) {
      var it = palItems[palSel];
      var len = palInput.value.length;
      if (ev.key === 'ArrowDown') { ev.preventDefault(); palMove(1); }
      else if (ev.key === 'ArrowUp') { ev.preventDefault(); palMove(-1); }
      else if (ev.key === 'Enter') { ev.preventDefault(); palGo(); }
      else if (ev.key === 'Escape') { ev.preventDefault(); if (palScope) palLeave(); else palClose(); }
      else if (ev.key === 'ArrowRight' && !palScope && it && it.drill
               && palInput.selectionStart === len && palInput.selectionEnd === len) { ev.preventDefault(); palEnter(it.drill); }
      else if ((ev.key === 'ArrowLeft' || ev.key === 'Backspace') && palScope
               && palInput.selectionStart === 0 && palInput.selectionEnd === 0) { ev.preventDefault(); palLeave(); }
      else if (ev.key === 'Tab') { ev.preventDefault(); }   // the field is the dialog's one control
    });
  }

  // Lower-case once what each row is searched by: `main` is its name, `extra` the supporting facts.
  function palPrepare(d) {
    var i, r;
    d.pages = d.pages || []; d.clients = d.clients || []; d.devices = d.devices || [];
    d.recent = d.recent || []; d.computer_tabs = d.computer_tabs || []; d.client_tabs = d.client_tabs || [];
    d.staff = d.staff === true;
    d.deviceById = {}; d.clientById = {};
    for (i = 0; i < d.pages.length; i++) {
      r = d.pages[i];
      r.main = String(r.label).toLowerCase();
      r.extra = ((r.keys || '') + ' ' + (r.group || '')).toLowerCase();
    }
    for (i = 0; i < d.clients.length; i++) {
      r = d.clients[i];
      r.main = String(r.label).toLowerCase(); r.extra = '';
      d.clientById[palId(r.id)] = r;
    }
    for (i = 0; i < d.devices.length; i++) {
      r = d.devices[i];
      r.main = (r.label + ' ' + (r.host || '')).toLowerCase();
      r.extra = ((r.user || '') + ' ' + (r.client || '')).toLowerCase();
      d.deviceById[palId(r.id)] = r;
    }
    for (i = 0; i < d.computer_tabs.length; i++) {
      r = d.computer_tabs[i];
      r.words = (r.label + ' ' + (r.keys || '')).toLowerCase();
    }
    for (i = 0; i < d.client_tabs.length; i++) {
      r = d.client_tabs[i];
      r.words = String(r.label).toLowerCase();
    }
    return d;
  }

  function palOpen() {
    if (!palOffered()) return;
    if (!palEl) palBuild();
    if (!palEl.classList.contains('open')) palOpener = document.activeElement;
    palEl.classList.add('open');
    palScope = null;
    palShowScope();
    palInput.value = '';
    palSel = 0;
    if (!palData && !palLoading) {
      palLoading = true;
      fetch('palette_data.php', { credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          palLoading = false;
          if (d && d.ok) palData = palPrepare(d);
          palRender();
        })
        .catch(function () { palLoading = false; palRender(); });
    }
    // Draw once, after the loading flag is set, so the status line never flashes the wrong message.
    palRender();
    palInput.focus();
  }
  function palClose() {
    if (!palEl || !palEl.classList.contains('open')) return;
    palEl.classList.remove('open');
    if (palOpener && typeof palOpener.focus === 'function' && document.contains(palOpener)) palOpener.focus();
    palOpener = null;
  }

  // The second level: list one computer's or client's parts, and go back to the whole search.
  function palEnter(drill) {
    palScope = drill;
    palInput.value = '';
    palSel = 0;
    palShowScope();
    palRender();
  }
  function palLeave() {
    palScope = null;
    palInput.value = '';
    palSel = 0;
    palShowScope();
    palRender();
  }
  function palShowScope() {
    var name = palScope ? palScope.row.label : '';
    palChip.textContent = name;
    palChip.hidden = !palScope;
    palInput.placeholder = palScope ? 'Go to a part of ' + name : PAL_TITLE;
    palInput.setAttribute('aria-label', palScope ? 'Go to a part of ' + name : PAL_TITLE);
  }

  // Every typed word must be found. A word that starts the name ranks above one that starts a later
  // word of it, then one inside it, then one found only in the supporting facts.
  function palScore(words, main, extra) {
    var score = 0;
    for (var i = 0; i < words.length; i++) {
      var at = main.indexOf(words[i]);
      if (at === 0) score += 4;
      else if (at > 0) score += /[\s\-_.]/.test(main.charAt(at - 1)) ? 3 : 2;
      else if (extra.indexOf(words[i]) !== -1) score += 1;
      else return 0;
    }
    return score;
  }
  // Whether a word starts one of a part's words ("al" names Alerts; "s" inside "Updates" does not).
  function palStartsAWord(word, words) { return (' ' + words).indexOf(' ' + word) !== -1; }

  // The best `max` rows of one kind, best first; equal scores keep the server's order.
  function palPick(rows, words, max, toItem) {
    var hits = [], i, s;
    for (i = 0; i < rows.length; i++) {
      s = palScore(words, rows[i].main, rows[i].extra);
      if (s > 0) hits.push({ s: s, i: i });
    }
    hits.sort(function (a, b) { return b.s - a.s || a.i - b.i; });
    var out = [];
    for (i = 0; i < hits.length && i < max; i++) out.push(toItem(rows[hits[i].i]));
    return out;
  }

  function palComputer(dv) {
    var meta = [];
    if (dv.client) meta.push(dv.client);
    if (dv.user) meta.push('Signed in: ' + dv.user);
    if (dv.host) meta.push('Host name ' + dv.host);
    return { kind: 'computer', label: dv.label, meta: meta.join(', '), sub: dv.online ? 'Online' : 'Offline',
             online: !!dv.online, href: 'agent.php?id=' + palId(dv.id), rec: 'd:' + palId(dv.id),
             drill: palData.staff ? { kind: 'computer', row: dv } : null };
  }
  function palClient(c) {
    return { kind: 'client', label: c.label, meta: '', sub: 'Client', href: 'client.php?id=' + palId(c.id),
             rec: 'c:' + palId(c.id), drill: { kind: 'client', row: c } };
  }
  function palPage(p) { return { kind: 'page', label: p.label, meta: '', sub: p.group || '', href: p.href }; }

  // A computer's second level, for staff: Connect, then the parts of its page by their tab names.
  function palComputerParts(dv) {
    var out = [], id = palId(dv.id), i, t;
    if (!palData.staff) return out;
    out.push({ kind: 'part', name: 'Connect', label: 'Connect to ' + dv.label, meta: dv.client || '', sub: 'Connect',
               href: 'remote.php?id=' + id, words: PAL_CONNECT_WORDS, rec: 'd:' + id });
    for (i = 0; i < palData.computer_tabs.length; i++) {
      t = palData.computer_tabs[i];
      out.push({ kind: 'part', name: t.label, label: dv.label + ' › ' + t.label, meta: dv.client || '', sub: 'Computer',
                 href: 'agent.php?id=' + id + '&tab=' + encodeURIComponent(t.tab), words: t.words, rec: 'd:' + id });
    }
    return out;
  }
  // A client's second level: its tabs, as its own pages draw them for this person, then (for staff)
  // "Add computer for" it.
  function palClientParts(c) {
    var out = [], id = palId(c.id), i, t;
    for (i = 0; i < palData.client_tabs.length; i++) {
      t = palData.client_tabs[i];
      out.push({ kind: 'part', name: t.label, label: c.label + ' › ' + t.label, meta: '', sub: 'Client',
                 href: String(t.href).split('{id}').join(id), words: t.words, rec: 'c:' + id });
    }
    if (palData.staff) {
      out.push({ kind: 'part', name: 'Add computer', label: 'Add computer for ' + c.label, meta: '', sub: 'Client',
                 href: 'deploy.php?client_id=' + id, words: PAL_ADD_WORDS, rec: 'c:' + id });
    }
    return out;
  }

  // A part found from the top: every typed word names the computer or client, or starts a word of the
  // part, and at least one does each. So "frontdesk run" finds FRONTDESK-02 › Run, while "frontdesk"
  // alone or "run" alone lists no parts at all.
  function palPartScore(words, target, part) {
    var score = 0, onTarget = 0, onPart = 0, s;
    for (var i = 0; i < words.length; i++) {
      if (palStartsAWord(words[i], part.words)) { onPart++; score += 3; continue; }
      s = palScore([words[i]], target.main, target.extra);
      if (s === 0) return 0;
      onTarget++; score += s;
    }
    return onTarget && onPart ? score : 0;
  }
  function palPartsFor(rows, words, partsOf, hits) {
    for (var i = 0; i < rows.length; i++) {
      var named = false;
      for (var w = 0; w < words.length && !named; w++) {
        named = rows[i].main.indexOf(words[w]) !== -1 || rows[i].extra.indexOf(words[w]) !== -1;
      }
      if (!named) continue;
      var parts = partsOf(rows[i]);
      for (var j = 0; j < parts.length; j++) {
        var s = palPartScore(words, rows[i], parts[j]);
        if (s > 0) hits.push({ s: s, n: hits.length, it: parts[j] });
      }
    }
  }
  function palParts(words) {
    var hits = [];
    palPartsFor(palData.devices, words, palComputerParts, hits);
    palPartsFor(palData.clients, words, palClientParts, hits);
    hits.sort(function (a, b) { return b.s - a.s || a.n - b.n; });
    var out = [];
    for (var i = 0; i < hits.length && i < PAL_MAX.part; i++) out.push(hits[i].it);
    return out;
  }

  // What this person opened lately. Kept in this browser by kind and id only ("d:12", "c:3"), for each
  // person apart, and shown only for rows the server sent this time, so a removed computer drops out and
  // a name is always today's.
  // Named by MSP and person; every mp-pal- key is removed when the person signs out (palForget()).
  function palRecentKey() {
    var me = palData.me || {};
    return 'mp-pal-recent-' + palId(me.tenant) + '-' + palId(me.user);
  }
  function palForget() {
    try {
      for (var i = localStorage.length - 1; i >= 0; i--) {
        var k = localStorage.key(i);
        if (k && k.indexOf('mp-pal-') === 0) localStorage.removeItem(k);
      }
    } catch (e) {}
  }
  function palRecentRead() {
    try {
      var v = JSON.parse(localStorage.getItem(palRecentKey()) || '[]');
      return Array.isArray(v) ? v.filter(function (x) { return typeof x === 'string'; }) : [];
    } catch (e) { return []; }
  }
  function palRemember(tag) {
    if (!tag || !palData) return;
    var list = palRecentRead().filter(function (x) { return x !== tag; });
    list.unshift(tag);
    try { localStorage.setItem(palRecentKey(), JSON.stringify(list.slice(0, 10))); } catch (e) {}
  }
  function palRecent() {
    var out = [], seen = {}, local = palRecentRead(), i;
    function add(tag) {
      if (seen[tag] || out.length >= PAL_MAX.recent) return;
      var kind = tag.slice(0, 2), id = tag.slice(2);
      var row = kind === 'd:' ? palData.deviceById[id] : kind === 'c:' ? palData.clientById[id] : null;
      if (!row) return;
      seen[tag] = true;
      out.push(kind === 'd:' ? palComputer(row) : palClient(row));
    }
    for (i = 0; i < local.length; i++) add(local[i]);
    for (i = 0; i < palData.recent.length; i++) add('d:' + palId(palData.recent[i]));
    return out;
  }

  function palRender() {
    var raw = (palInput.value || '').trim();
    var words = raw.toLowerCase().split(/\s+/);
    var groups = [], note = '', i, j;
    if (!palData) {
      note = palLoading ? 'Loading…' : 'Search is not available on this page right now. Use the menu to move around.';
    } else if (palScope) {
      var parts = palScope.kind === 'computer' ? palComputerParts(palScope.row) : palClientParts(palScope.row);
      var shown = [];
      for (i = 0; i < parts.length; i++) {
        if (raw === '' || palScore(words, parts[i].name.toLowerCase(), parts[i].words) > 0) {
          shown.push({ kind: 'part', label: parts[i].name, meta: '', sub: '', href: parts[i].href, rec: parts[i].rec });
        }
      }
      groups.push([palScope.row.label, shown]);
      note = raw !== '' && !shown.length ? 'Nothing here matches “' + raw + '”.' : 'Esc goes back to search.';
    } else if (raw === '') {
      groups.push(['Recent', palRecent()]);
      var all = [];
      for (i = 0; i < palData.pages.length; i++) all.push(palPage(palData.pages[i]));
      groups.push(['Go to', all]);
      note = 'Type a computer name, a person’s sign-in name or a client.';
    } else {
      groups.push(['Computers', palPick(palData.devices, words, PAL_MAX.computer, palComputer)]);
      groups.push(['Clients', palPick(palData.clients, words, PAL_MAX.client, palClient)]);
      groups.push(['Jump to', palParts(words)]);
      groups.push(['Go to', palPick(palData.pages, words, PAL_MAX.page, palPage)]);
      if (palData.devices_capped && palData.clients_capped) note = 'Searching the first 500 computers and the first 500 clients.';
      else if (palData.devices_capped) note = 'Searching the first 500 computers.';
      else if (palData.clients_capped) note = 'Searching the first 500 clients.';
    }
    palItems = []; palRows = [];
    palList.textContent = '';
    for (i = 0; i < groups.length; i++) {
      if (!groups[i][1].length) continue;
      var head = palNode('li', 'mp-pal-group', groups[i][0]);
      head.setAttribute('role', 'presentation');
      palList.appendChild(head);
      for (j = 0; j < groups[i][1].length; j++) palRow(groups[i][1][j]);
    }
    if (palData && !palScope && raw !== '' && !palItems.length) {
      note = 'Nothing matches “' + raw + '”. Try a computer name, a person’s sign-in name or a client.';
    }
    palNote.textContent = note;
    if (palSel >= palItems.length) palSel = Math.max(0, palItems.length - 1);
    palMark();
  }

  function palRow(it) {
    var idx = palItems.length;
    var li = palNode('li', 'mp-pal-row');
    li.id = 'mp-pal-' + idx;
    li.setAttribute('role', 'option');
    if (it.kind === 'computer') li.appendChild(palNode('span', 'mp-pal-dot' + (it.online ? ' is-on' : '')));
    var main = palNode('span', 'mp-pal-main');
    var lbl = palNode('span', 'mp-pal-label'); lbl.textContent = it.label;
    main.appendChild(lbl);
    if (it.meta) main.appendChild(palNode('span', 'mp-pal-meta', it.meta));
    li.appendChild(main);
    if (it.sub) li.appendChild(palNode('span', 'mp-pal-sub', it.sub));
    // A pointer or a finger opens the second level here; the keyboard has the right arrow.
    if (it.drill && !palScope) {
      var more = palNode('span', 'mp-pal-more', '›');
      more.setAttribute('aria-hidden', 'true');
      more.title = 'More for ' + it.label;
      more.addEventListener('mousedown', function (ev) { ev.preventDefault(); ev.stopPropagation(); palEnter(it.drill); });
      li.appendChild(more);
    }
    li.addEventListener('mousedown', function (ev) { ev.preventDefault(); palSel = idx; palGo(); });
    palList.appendChild(li);
    palItems.push(it); palRows.push(li);
  }

  // Show which row Enter will open, and tell assistive technology the same thing.
  function palMark() {
    for (var i = 0; i < palRows.length; i++) {
      palRows[i].classList.toggle('active', i === palSel);
      palRows[i].setAttribute('aria-selected', i === palSel ? 'true' : 'false');
    }
    if (palRows[palSel]) {
      palInput.setAttribute('aria-activedescendant', palRows[palSel].id);
      if (palRows[palSel].scrollIntoView) palRows[palSel].scrollIntoView({ block: 'nearest' });
    } else {
      palInput.removeAttribute('aria-activedescendant');
    }
    palMore.hidden = !(palItems[palSel] && palItems[palSel].drill && !palScope);
  }
  function palMove(delta) {
    if (!palItems.length) return;
    palSel = (palSel + delta + palItems.length) % palItems.length;
    palMark();
  }
  function palGo() {
    var it = palItems[palSel];
    if (!it) return;
    palRemember(it.rec);
    window.location.href = it.href;
  }

  // ── The keys, and their list ───────────────────────────────────────────────────────────────
  // "g" then a letter goes to the rail item with that file, only when the rail offers this person that
  // link (so a key never leads anywhere the rail would not). The list names each by the rail's label.
  var PAL_GO = [['h', 'index.php'], ['n', 'work_queue.php'], ['c', 'clients.php'], ['a', 'alerts.php'], ['u', 'patches.php']];
  var PAL_KEYS_OFF = 'mp-keys-single-off';
  var PAL_MAC = /Mac|iPhone|iPad/.test(navigator.platform || '');
  var palGAt = 0;
  var keysEl = null, keysOpener = null, keysOff = null, keysClose = null;

  function palRailLink(file) {
    var links = document.querySelectorAll('#topnav a[href]');
    for (var i = 0; i < links.length; i++) {
      if ((links[i].getAttribute('href') || '').replace(/^(\.\.\/)+/, '') === file) return links[i];
    }
    return null;
  }
  function palSingleKeysOn() {
    try { return localStorage.getItem(PAL_KEYS_OFF) !== '1'; } catch (e) { return true; }
  }
  // Something else is asking the person a question, or search or this list is open: an open <dialog>,
  // or any modal overlay (role="dialog" aria-modal="true") that is on screen, whatever it is built from.
  function palBusy() {
    if ((palEl && palEl.classList.contains('open')) || (keysEl && keysEl.classList.contains('open'))) return true;
    if (document.querySelector('dialog[open]')) return true;
    var modals = document.querySelectorAll('[aria-modal="true"]');
    for (var i = 0; i < modals.length; i++) {
      if (!modals[i].hidden && modals[i].getClientRects().length) return true;
    }
    return false;
  }
  function palTyping(t) {
    if (!t || !t.tagName) return false;
    var tag = String(t.tagName).toUpperCase();
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || !!t.isContentEditable;
  }

  function keysRow(list, keys, what) {
    var dt = palNode('dt', '');
    for (var i = 0; i < keys.length; i++) {
      if (i) dt.appendChild(palNode('span', 'mp-keys-then', 'then'));
      dt.appendChild(palNode('kbd', '', keys[i]));
    }
    list.appendChild(dt);
    list.appendChild(palNode('dd', '', what));
  }
  function keysBuild() {
    keysEl = palNode('div', 'mp-keys');
    keysEl.setAttribute('role', 'dialog');
    keysEl.setAttribute('aria-modal', 'true');
    keysEl.setAttribute('aria-labelledby', 'mp-keys-title');
    var box = palNode('div', 'mp-keys-box');
    var head = palNode('div', 'mp-keys-head');
    var title = palNode('h2', '', 'Keyboard shortcuts');
    title.id = 'mp-keys-title';
    keysClose = palNode('button', 'btn-ghost mp-keys-close', 'Close');
    keysClose.type = 'button';
    head.appendChild(title); head.appendChild(keysClose);
    var list = palNode('dl', 'mp-keys-list');
    keysRow(list, [PAL_MAC ? '⌘K' : 'Ctrl K'], 'Search');
    keysRow(list, ['/'], 'Search');
    for (var i = 0; i < PAL_GO.length; i++) {
      var link = palRailLink(PAL_GO[i][1]);
      var name = link && link.querySelector('.nav-txt');
      if (name) keysRow(list, ['g', PAL_GO[i][0]], name.textContent);
    }
    keysRow(list, ['?'], 'This list');
    keysRow(list, ['Esc'], 'Close search or this list');
    var opt = palNode('label', 'mp-keys-opt');
    keysOff = document.createElement('input');
    keysOff.type = 'checkbox';
    opt.appendChild(keysOff);
    opt.appendChild(palNode('span', '', 'Use the single keys (/, g and ?). Ctrl K always works.'));
    box.appendChild(head); box.appendChild(list); box.appendChild(opt);
    keysEl.appendChild(box);
    document.body.appendChild(keysEl);
    keysEl.addEventListener('mousedown', function (ev) { if (ev.target === keysEl) keysHide(); });
    keysClose.addEventListener('click', keysHide);
    keysOff.addEventListener('change', function () {
      try { if (keysOff.checked) localStorage.removeItem(PAL_KEYS_OFF); else localStorage.setItem(PAL_KEYS_OFF, '1'); } catch (e) {}
    });
  }
  // Escape and Tab for this list are answered on the document while it is open, so they still work after
  // a click on its text has moved the focus off its two controls. Tab moves between them, in turn.
  function keysKey(ev) {
    if (ev.key === 'Escape') { ev.preventDefault(); keysHide(); }
    else if (ev.key === 'Tab') {
      ev.preventDefault();
      var at = document.activeElement;
      if (at === keysClose) keysOff.focus();
      else if (at === keysOff) keysClose.focus();
      else (ev.shiftKey ? keysOff : keysClose).focus();
    }
  }
  function keysShow() {
    if (!palOffered()) return;
    if (!keysEl) keysBuild();
    if (palEl && palEl.classList.contains('open')) palClose();
    keysOpener = document.activeElement;
    keysOff.checked = palSingleKeysOn();
    keysEl.classList.add('open');
    keysClose.focus();
  }
  function keysHide() {
    if (!keysEl || !keysEl.classList.contains('open')) return;
    keysEl.classList.remove('open');
    if (keysOpener && typeof keysOpener.focus === 'function' && document.contains(keysOpener)) keysOpener.focus();
    keysOpener = null;
  }

  document.addEventListener('keydown', function (ev) {
    if (keysEl && keysEl.classList.contains('open')) { keysKey(ev); return; }
    // A click on the search panel's own text can take the focus out of its field; Escape still closes it.
    if (palEl && palEl.classList.contains('open') && ev.target !== palInput && ev.key === 'Escape') {
      ev.preventDefault(); palClose(); return;
    }
    if ((ev.ctrlKey || ev.metaKey) && (ev.key === 'k' || ev.key === 'K')) {
      // No search field on this page (it holds a secret): the keys stay the browser's.
      if (!palOffered()) return;
      ev.preventDefault();
      if (palEl && palEl.classList.contains('open')) palClose(); else palOpen();
      return;
    }
    // The single keys: never while a person types, holds a modifier, or answers something else.
    if (ev.defaultPrevented || ev.ctrlKey || ev.metaKey || ev.altKey || ev.isComposing) return;
    if (!palOffered() || !palSingleKeysOn() || palTyping(ev.target) || palBusy()) { palGAt = 0; return; }
    if (palGAt && Date.now() - palGAt < 1500) {
      palGAt = 0;
      for (var i = 0; i < PAL_GO.length; i++) {
        var link = PAL_GO[i][0] === ev.key ? palRailLink(PAL_GO[i][1]) : null;
        if (link) { ev.preventDefault(); window.location.href = link.href; return; }
      }
      return;
    }
    palGAt = 0;
    if (ev.key === '/') { ev.preventDefault(); palOpen(); }
    else if (ev.key === '?') { ev.preventDefault(); keysShow(); }
    else if (ev.key === 'g') { palGAt = Date.now(); }
  });
  // The search field in the top bar is a button that opens the same palette; the rail's "Keyboard
  // shortcuts" opens the list.
  document.addEventListener('click', function (ev) {
    var t = ev.target;
    if (!t || typeof t.closest !== 'function') return;
    if (t.closest('[data-mp-palette-open]')) palOpen();
    else if (t.closest('[data-mp-shortcuts-open]')) keysShow();
    // Signing out forgets what this person opened through search on this browser.
    var out = t.closest('a[href]');
    if (out && /(^|\/)logout\.php$/.test(out.getAttribute('href') || '')) palForget();
  });
  // Show the shortcut this keyboard really has.
  if (PAL_MAC) {
    var palKeys = document.querySelectorAll('[data-mp-palette-key]');
    for (var pk = 0; pk < palKeys.length; pk++) palKeys[pk].textContent = '⌘K';
  }

  // Local-time display: any <span data-utc="YYYY-MM-DD HH:MM[:SS]"> gets its text replaced with the
  // viewer's local date/time (title keeps the original UTC for reference). Display only — every
  // stored/submitted value stays UTC per the DB convention.
  var utcEls = document.querySelectorAll('[data-utc]');
  for (var ui = 0; ui < utcEls.length; ui++) {
    (function (el) {
      var raw = el.getAttribute('data-utc');
      if (!raw) return;
      var ms = Date.parse(raw.replace(' ', 'T') + (raw.length <= 16 ? ':00' : '') + 'Z');
      if (isNaN(ms)) return;
      var d = new Date(ms);
      el.title = raw + ' UTC';
      el.textContent = d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
    })(utcEls[ui]);
  }

  // ── UX sweep #2: resizable desktop sidebar ─────────────────────────────────────────────────
  // Drag the sidebar's right edge to resize (persisted as mp-sidebar-w); double-click resets.
  // The handle is display:none at <=780px, so the mobile hamburger layout is untouched. Null-safe:
  // pages without a topbar (login.php, setup.php) never create the handle. No innerHTML anywhere.
  var mpSidebar = document.querySelector('header.topbar');
  if (mpSidebar) {
    var SIDE_KEY = 'mp-sidebar-w', SIDE_MIN = 180, SIDE_MAX = 420, SIDE_DEF = 246;
    var sideRoot = document.documentElement;
    var sideCur = SIDE_DEF;
    function sideApply(w) {
      if (w === null) sideRoot.style.removeProperty('--mp-sidebar-w');
      else sideRoot.style.setProperty('--mp-sidebar-w', w + 'px');
    }
    function sideSet(w, persist) {
      sideCur = Math.max(SIDE_MIN, Math.min(SIDE_MAX, Math.round(w)));
      sideApply(sideCur);
      if (persist) { try { localStorage.setItem(SIDE_KEY, String(sideCur)); } catch (e) {} }
    }
    try {
      var sideStored = parseInt(localStorage.getItem(SIDE_KEY), 10);
      if (!isNaN(sideStored)) sideSet(sideStored, false);
    } catch (e) {}
    var sideHandle = document.createElement('div');
    sideHandle.className = 'mp-side-resize';
    sideHandle.setAttribute('role', 'separator');
    sideHandle.setAttribute('aria-orientation', 'vertical');
    sideHandle.setAttribute('aria-label', 'Resize sidebar');
    sideHandle.setAttribute('tabindex', '0');
    sideHandle.title = 'Drag to resize the sidebar · double-click to reset';
    document.body.appendChild(sideHandle);
    var sideDragging = false;
    sideHandle.addEventListener('pointerdown', function (ev) {
      sideDragging = true;
      if (sideHandle.setPointerCapture) sideHandle.setPointerCapture(ev.pointerId);
      document.body.classList.add('mp-side-dragging');
      ev.preventDefault();
    });
    sideHandle.addEventListener('pointermove', function (ev) {
      if (sideDragging) sideSet(ev.clientX, false);
    });
    function sideDragEnd() {
      if (!sideDragging) return;
      sideDragging = false;
      document.body.classList.remove('mp-side-dragging');
      try { localStorage.setItem(SIDE_KEY, String(sideCur)); } catch (e) {}
    }
    sideHandle.addEventListener('pointerup', sideDragEnd);
    sideHandle.addEventListener('pointercancel', sideDragEnd);
    sideHandle.addEventListener('dblclick', function () {
      sideCur = SIDE_DEF;
      try { localStorage.removeItem(SIDE_KEY); } catch (e) {}
      sideApply(null);
    });
    sideHandle.addEventListener('keydown', function (ev) {
      if (ev.key === 'ArrowLeft') { ev.preventDefault(); sideSet(sideCur - 16, true); }
      else if (ev.key === 'ArrowRight') { ev.preventDefault(); sideSet(sideCur + 16, true); }
      else if (ev.key === 'Home') { ev.preventDefault(); sideCur = SIDE_DEF; try { localStorage.removeItem(SIDE_KEY); } catch (e) {} sideApply(null); }
    });
  }

  // ── UX sweep #3: script-library view menu (list / details / grid) ──────────────────────────
  // A [data-viewmenu] button strip drives the data-view attribute on every [data-viewtarget]
  // container on the page; the chosen view persists as mp-lib-view (shared across library pages).
  var viewMenu = document.querySelector('[data-viewmenu]');
  if (viewMenu) {
    var VIEW_KEY = 'mp-lib-view', VIEWS = ['list', 'details', 'grid'];
    function applyView(v) {
      var targets = document.querySelectorAll('[data-viewtarget]');
      for (var i = 0; i < targets.length; i++) targets[i].setAttribute('data-view', v);
      var btns = viewMenu.querySelectorAll('[data-view-set]');
      for (var j = 0; j < btns.length; j++) {
        var on = btns[j].getAttribute('data-view-set') === v;
        btns[j].classList.toggle('is-on', on);
        btns[j].setAttribute('aria-pressed', on ? 'true' : 'false');
      }
    }
    viewMenu.addEventListener('click', function (ev) {
      var b = ev.target && ev.target.closest ? ev.target.closest('[data-view-set]') : null;
      if (!b) return;
      var v = b.getAttribute('data-view-set');
      try { localStorage.setItem(VIEW_KEY, v); } catch (e) {}
      applyView(v);
    });
    var savedView = 'details';
    try { var vv = localStorage.getItem(VIEW_KEY); if (VIEWS.indexOf(vv) >= 0) savedView = vv; } catch (e) {}
    applyView(savedView);
  }

  // Sortable table headers (details view): click/Enter on a th sorts tbody rows by that column.
  // Numeric-aware; a cell can carry data-sortval (e.g. a UTC datetime) to sort by instead of its
  // display text. Pure DOM reordering of existing rows — nothing is rebuilt, no innerHTML.
  var sortTables = document.querySelectorAll('table[data-sortable]');
  for (var sti = 0; sti < sortTables.length; sti++) {
    (function (tbl) {
      var ths = tbl.querySelectorAll('thead th');
      var cellKey = function (tr, idx) {
        var td = tr.children[idx];
        if (!td) return '';
        return (td.getAttribute('data-sortval') || td.textContent).trim();
      };
      for (var i = 0; i < ths.length; i++) {
        (function (th, idx) {
          if (!th.textContent.trim()) return;   // empty header (actions column) stays unsortable
          th.classList.add('mp-sortable');
          th.setAttribute('tabindex', '0');
          th.setAttribute('role', 'button');
          th.title = 'Sort by ' + th.textContent.trim();
          var doSort = function () {
            var body = tbl.querySelector('tbody');
            if (!body) return;
            var dir = th.getAttribute('data-sort') === 'asc' ? 'desc' : 'asc';
            for (var k = 0; k < ths.length; k++) ths[k].removeAttribute('data-sort');
            th.setAttribute('data-sort', dir);
            var rows = [].slice.call(body.children);
            rows.sort(function (a, b) {
              var ta = cellKey(a, idx), tb = cellKey(b, idx);
              var na = parseFloat(ta.replace(/[^0-9.\-]/g, '')), nb = parseFloat(tb.replace(/[^0-9.\-]/g, ''));
              var c;
              if (!isNaN(na) && !isNaN(nb) && /^[^A-Za-z]*$/.test(ta) && /^[^A-Za-z]*$/.test(tb)) c = na - nb;
              else c = ta.localeCompare(tb, undefined, { sensitivity: 'base', numeric: true });
              return dir === 'asc' ? c : -c;
            });
            for (var m = 0; m < rows.length; m++) body.appendChild(rows[m]);
          };
          th.addEventListener('click', doSort);
          th.addEventListener('keydown', function (ev) {
            if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); doSort(); }
          });
        })(ths[i], i);
      }
    })(sortTables[sti]);
  }
})();

/* Exact-interface SNMP history. Data stays tenant/client/device/interface scoped server-side;
   this presentation layer only draws returned rate points and never combines ports. */
(function () {
  var triggers = document.querySelectorAll('[data-snmp-interface-history]');
  if (!triggers.length) return;
  var ns = 'http://www.w3.org/2000/svg';
  var chartKeys = {
    traffic: ['in_bps', 'out_bps'],
    reliability: ['in_errors_per_sec', 'out_errors_per_sec', 'in_discards_per_sec', 'out_discards_per_sec']
  };

  function svgNode(name, attrs) {
    var node = document.createElementNS(ns, name);
    Object.keys(attrs || {}).forEach(function (key) { node.setAttribute(key, String(attrs[key])); });
    return node;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function draw(svg, payload, kind) {
    clear(svg); svg.setAttribute('viewBox', '0 0 720 220');
    var keys = chartKeys[kind], all = [], series = payload.series || {};
    keys.forEach(function (key) {
      var points = Array.isArray(series[key]) ? series[key] : [];
      points.forEach(function (point) {
        var stamp = String(point.at || '').replace(' ', 'T') + 'Z';
        var at = Date.parse(stamp), value = Number(point.value);
        if (isFinite(at) && isFinite(value) && value >= 0) all.push({ key: key, at: at, value: value });
      });
    });
    if (!all.length) {
      var empty = svgNode('text', { x: 360, y: 112, 'text-anchor': 'middle', class: 'network-interface-chart-empty' });
      empty.textContent = 'No current-rate samples in this range'; svg.appendChild(empty); return 0;
    }
    var minAt = Math.min.apply(null, all.map(function (p) { return p.at; }));
    var maxAt = Math.max.apply(null, all.map(function (p) { return p.at; }));
    var maxValue = Math.max.apply(null, all.map(function (p) { return p.value; }));
    if (maxAt === minAt) maxAt = minAt + 1;
    if (maxValue <= 0) maxValue = 1;
    svg.appendChild(svgNode('line', { x1: 48, y1: 190, x2: 706, y2: 190, class: 'network-interface-chart-axis' }));
    svg.appendChild(svgNode('line', { x1: 48, y1: 18, x2: 48, y2: 190, class: 'network-interface-chart-axis' }));
    var maxLabel = svgNode('text', { x: 44, y: 20, 'text-anchor': 'end', class: 'network-interface-chart-label' });
    maxLabel.textContent = maxValue.toLocaleString(undefined, { maximumFractionDigits: 2 }); svg.appendChild(maxLabel);
    keys.forEach(function (key) {
      var points = all.filter(function (p) { return p.key === key; }).sort(function (a, b) { return a.at - b.at; });
      if (!points.length) return;
      var coords = points.map(function (point) {
        var x = 48 + ((point.at - minAt) / (maxAt - minAt)) * 658;
        var y = 190 - (point.value / maxValue) * 162;
        return x.toFixed(2) + ',' + y.toFixed(2);
      }).join(' ');
      svg.appendChild(svgNode('polyline', { points: coords, class: 'network-interface-chart-line is-' + key.replace(/_/g, '-') }));
    });
    return all.length;
  }

  function setRange(panel, range) {
    var buttons = panel.querySelectorAll('[data-history-range]');
    for (var i = 0; i < buttons.length; i++) {
      var active = buttons[i].getAttribute('data-history-range') === range;
      buttons[i].classList.toggle('is-on', active);
      buttons[i].setAttribute('aria-pressed', active ? 'true' : 'false');
    }
  }

  function load(panel, range) {
    var state = panel._snmpHistory;
    if (!state) return;
    state.sequence = (state.sequence || 0) + 1;
    var sequence = state.sequence, status = panel.querySelector('[data-history-status]');
    setRange(panel, range); state.range = range; status.textContent = 'Loading saved interface history…';
    var query = new URLSearchParams({ client_id: state.clientId, device_id: state.deviceId, if_index: state.ifIndex, range: range });
    fetch('snmp_interface_history_data.php?' + query.toString(), { headers: { Accept: 'application/json' }, credentials: 'same-origin' })
      .then(function (response) { if (!response.ok) throw new Error('request failed'); return response.json(); })
      .then(function (payload) {
        if (sequence !== state.sequence || !payload || payload.ok !== true) return;
        var traffic = draw(panel.querySelector('[data-history-chart="traffic"]'), payload, 'traffic');
        var reliability = draw(panel.querySelector('[data-history-chart="reliability"]'), payload, 'reliability');
        var tier = payload.source === 'raw' ? 'raw samples' : String(payload.bucket_kind || 'saved') + ' averages';
        status.textContent = (traffic + reliability) + ' rate points shown from ' + tier + '. Reset, unavailable, and learning samples are intentionally omitted.';
      })
      .catch(function () { if (sequence === state.sequence) status.textContent = 'Interface history could not be loaded.'; });
  }

  for (var i = 0; i < triggers.length; i++) triggers[i].addEventListener('click', function () {
    var panel = document.getElementById(this.getAttribute('data-panel-id'));
    if (!panel) return;
    panel.hidden = false;
    panel._snmpHistory = {
      clientId: this.getAttribute('data-client-id'), deviceId: this.getAttribute('data-device-id'),
      ifIndex: this.getAttribute('data-if-index'), name: this.getAttribute('data-interface-name'), sequence: 0
    };
    var title = panel.querySelector('[data-history-title]');
    if (title) title.textContent = panel._snmpHistory.name + ' history';
    load(panel, '24h'); panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  });

  var panels = document.querySelectorAll('.network-interface-history-panel');
  for (var p = 0; p < panels.length; p++) panels[p].addEventListener('click', function (event) {
    var button = event.target && event.target.closest ? event.target.closest('[data-history-range]') : null;
    if (button && this.contains(button)) load(this, button.getAttribute('data-history-range'));
  });
})();

/* A row of tabs (mp_tabs() in lib/render.php) keeps one line on a phone and scrolls sideways (app.css).
   As the page opens, the current tab is brought into view inside its row, so it is never past the edge.
   Only the row scrolls, never the page. Display only: no state, no network. */
(function () {
  var rows = document.querySelectorAll('.mp-tabs');
  for (var i = 0; i < rows.length; i++) {
    var row = rows[i], on = row.querySelector('[aria-current="page"]');
    if (!on || row.scrollWidth <= row.clientWidth) continue;
    var box = row.getBoundingClientRect(), tab = on.getBoundingClientRect();
    row.scrollLeft += (tab.left - box.left) - (box.width - tab.width) / 2;
  }
})();

/* The 8 West IT 365 app drawer and the account menu are wired by the vendored shared launcher
   (assets/w365/w365-launcher.js); nothing app-specific is needed here. */
