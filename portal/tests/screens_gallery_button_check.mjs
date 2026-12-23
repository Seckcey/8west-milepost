#!/usr/bin/env node
/**
 * Reads the screens gallery manifest and fails when a button on one of the screens below takes more
 * than one line. The gallery records, for every screenshot, the buttons whose label wrapped
 * (`wrapped_buttons`), and for these screens it measures once more at 1280 wide
 * (`wrapped_buttons_at_1280`), so each is checked at 1440, 1280 and 390.
 *
 *   node portal/tests/screens_gallery_button_check.mjs <path to manifest.json>
 *
 * Why: on Platform operations a "Rename" button inside a one-line form was squeezed until it stood
 * one letter per line, 34px wide and 108px tall. Every screen that puts a text box and a button on one
 * no-wrap row is listed here, so a squeezed button cannot come back unnoticed. Screens that were
 * never captured, or captured without a reading, are reported too: a check that silently skips its
 * subject proves nothing.
 */
import { readFile } from 'node:fs/promises';

/** Screens with a text box and a button on one no-wrap row (tenants, Team, Policies), plus Clients. */
export const ONE_LINE_BUTTON_SCREENS = ['tenants.php', 'users.php', 'policies.php', 'clients.php'];

/** Runs in the page: every visible button in the page content whose label takes more than one line. */
export function scanWrappedButtons() {
  const wrapped = [];
  let buttons = 0;
  const selector = 'main button, main a.btn-primary, main a.btn-ghost, main a.btn-danger, main a.btn-sm, main summary.btn-ghost, main summary.btn-sm';
  for (const el of document.querySelectorAll(selector)) {
    const box = el.getBoundingClientRect();
    if (box.width === 0 || box.height === 0) continue;
    // a closed <details> keeps its content's size in Chromium, but nothing of it is on screen
    if (typeof el.checkVisibility === 'function' && !el.checkVisibility()) continue;
    buttons++;
    // the label's own text, line by line: an icon or a count beside the text is not a second line
    const rects = [];
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (!node.nodeValue.trim()) continue;
      const range = document.createRange();
      range.selectNodeContents(node);
      for (const r of range.getClientRects()) if (r.width > 0 && r.height > 0) rects.push(r);
    }
    rects.sort((a, b) => a.top - b.top);
    let lines = 0;
    let bottom = -Infinity;
    for (const r of rects) { if (r.top >= bottom - 2) lines++; bottom = Math.max(bottom, r.bottom); }
    if (lines > 1) wrapped.push({ label: el.textContent.replace(/\s+/g, ' ').trim().slice(0, 60), lines, size: `${Math.round(box.width)}x${Math.round(box.height)}` });
  }
  return { buttons, wrapped };
}

/** Pure: returns the list of problems for a parsed manifest (empty when everything is fine). */
export function buttonProblems(manifest, screens = ONE_LINE_BUTTON_SCREENS) {
  const shots = Array.isArray(manifest && manifest.shots) ? manifest.shots : [];
  const problems = [];
  // The gallery reads 1280 in its light desktop view only; a gallery of other views does not owe it.
  const owes1280 = !Array.isArray(manifest && manifest.views) || manifest.views.includes('desktop-light');
  const report = (screen, s, reading, width) => {
    const where = `${screen} (${s.role}, ${s.state}, ${width} wide, ${s.theme})`;
    if (!reading || !Array.isArray(reading.wrapped)) { problems.push(`${where}: the manifest has no button reading`); return; }
    for (const b of reading.wrapped) problems.push(`${where}: "${b.label}" takes ${b.lines} lines (${b.size})`);
  };
  for (const screen of screens) {
    const mine = shots.filter((s) => s.screen === screen && !s.tech_refused && s.ok !== false && !s.capture_error);
    if (mine.length === 0) { problems.push(`${screen}: no screenshot in the manifest, so its buttons were not checked`); continue; }
    let at1280 = false;
    for (const s of mine) {
      report(screen, s, s.wrapped_buttons, String(s.viewport || '').split('x')[0] || '?');
      if (s.wrapped_buttons_at_1280 !== undefined) { at1280 = true; report(screen, s, s.wrapped_buttons_at_1280, '1280'); }
    }
    if (owes1280 && !at1280) problems.push(`${screen}: no reading at 1280 wide`);
  }
  return problems;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  const file = process.argv[2];
  if (!file) { console.error('usage: screens_gallery_button_check.mjs <manifest.json>'); process.exit(2); }
  let manifest;
  try { manifest = JSON.parse(await readFile(file, 'utf8')); }
  catch (e) { console.error(`Cannot read the gallery manifest at ${file}: ${e.message}`); process.exit(2); }
  const problems = buttonProblems(manifest);
  if (problems.length) {
    console.error('Buttons that must keep their label on one line:');
    for (const p of problems) console.error('  - ' + p);
    process.exit(1);
  }
  console.log(`Every button is one line in ${(manifest.views || ['every view']).join(', ')} on: ${ONE_LINE_BUTTON_SCREENS.join(', ')}`);
}
