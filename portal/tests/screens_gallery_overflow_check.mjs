#!/usr/bin/env node
/**
 * Reads the screens gallery manifest and fails when a screen on the list below was wider than the
 * window it was captured in (the gallery records `horizontal_overflow` for every screenshot).
 *
 *   node portal/tests/screens_gallery_overflow_check.mjs <path to manifest.json>
 *
 * The list holds screens whose wide tables were fixed to stay inside their card. Add a screen here when
 * its overflow is fixed, so it cannot come back unnoticed. Screens that were never captured are
 * reported too: a check that silently skips its subject proves nothing.
 */
import { readFile } from 'node:fs/promises';

export const MUST_NOT_OVERFLOW = ['automation_review.php', 'script_audit.php', 'automation_closeout.php',
  'network_map_designer.php', 'network_map_view.php'];

/** Pure: returns the list of problems for a parsed manifest (empty when everything is fine). */
export function overflowProblems(manifest, screens = MUST_NOT_OVERFLOW) {
  const shots = Array.isArray(manifest && manifest.shots) ? manifest.shots : [];
  const problems = [];
  for (const screen of screens) {
    const mine = shots.filter((s) => s.screen === screen && !s.tech_refused && s.ok !== false && !s.capture_error);
    if (mine.length === 0) { problems.push(`${screen}: no screenshot in the manifest, so its width was not checked`); continue; }
    for (const s of mine) {
      if (s.horizontal_overflow === true) {
        problems.push(`${screen} (${s.role}, ${s.state}, ${s.viewport} ${s.theme}): the page is ${s.page_size}, wider than its window`);
      } else if (s.horizontal_overflow !== false) {
        problems.push(`${screen} (${s.role}, ${s.state}, ${s.viewport} ${s.theme}): the manifest has no overflow reading`);
      }
    }
  }
  return problems;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  const file = process.argv[2];
  if (!file) { console.error('usage: screens_gallery_overflow_check.mjs <manifest.json>'); process.exit(2); }
  let manifest;
  try { manifest = JSON.parse(await readFile(file, 'utf8')); }
  catch (e) { console.error(`Cannot read the gallery manifest at ${file}: ${e.message}`); process.exit(2); }
  const problems = overflowProblems(manifest);
  if (problems.length) {
    console.error('Screens that must stay inside the window:');
    for (const p of problems) console.error('  - ' + p);
    process.exit(1);
  }
  console.log(`No sideways overflow on: ${MUST_NOT_OVERFLOW.join(', ')}`);
}
