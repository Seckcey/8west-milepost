'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { REPO_ROOT } = require('./_helpers');

const required = {
  'automation.php': 'mp-scripts-and-fixes',
  'policies.php': 'mp-policies',
  'automation_approvals.php': 'mp-approvals',
  'script_run_new.php': 'mp-run-script',
  'alerts.php': 'mp-work-alert',
  'computers.php': 'mp-find-computer',
  'deploy.php': 'mp-add-computer',
  'patches.php': 'mp-updates-status',
  'network_map_designer.php': 'mp-network-map-design',
  'network_map_view.php': 'mp-network-map',
  'bitdefender_progress_view.php': 'mp-bitdefender-install',
  'terminal.php': 'mp-terminal',
  'westy_settings.php': 'mp-westy-settings',
  'client_autonomy.php': 'mp-autonomy',
  'westy_diag.php': 'mp-westy-troubleshoot',
};

// Read the staff index through the same approval and manifest checks as the portal.
// PHP tokens distinguish calls from examples in comments, strings or inline HTML.
const scan = String.raw`
  require 'portal/lib/help_catalog.php';
  $ids = array_column(help_catalog_index('staff')['articles'], 'id');
  $files = new RecursiveDirectoryIterator('portal/public', FilesystemIterator::SKIP_DOTS);
  $calls = [];
  foreach (new RecursiveIteratorIterator($files) as $file) {
      if ($file->getExtension() !== 'php') continue;
      $source = file_get_contents($file->getPathname());
      if (stripos($source, 'mp_help_link') === false) continue;
      $tokens = array_values(array_filter(PhpToken::tokenize($source), static fn($t) => !$t->isIgnorable()));
      foreach ($tokens as $i => $name) {
          if (!$name->is([T_STRING, T_NAME_FULLY_QUALIFIED]) || strcasecmp(ltrim($name->text, '\\'), 'mp_help_link') !== 0
              || ($tokens[$i + 1]->text ?? '') !== '(') continue;
          if ($i > 0 && $tokens[$i - 1]->is([T_FUNCTION, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON])) continue;

          $args = [''];
          $depth = 0;
          for ($j = $i + 2; isset($tokens[$j]); ++$j) {
              $t = $tokens[$j];
              if ($depth === 0 && $t->is(')')) break;
              if ($depth === 0 && $t->is(',')) {
                  $args[] = '';
                  continue;
              }
              $args[array_key_last($args)] .= $t->text;
              if ($t->is(['(', '[', '{', T_ATTRIBUTE, T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES])) ++$depth;
              if ($t->is([')', ']', '}'])) --$depth;
          }
          $article = str_starts_with($args[0], 'articleId:') ? $args[0] : ($args[1] ?? '');
          $calls[] = [str_replace('\\', '/', $file->getPathname()), $name->line, $article];
      }
  }
  echo json_encode(['ids' => $ids, 'calls' => $calls], JSON_THROW_ON_ERROR);
`;

test('public Help links use approved staff article literals and each required page links to its guide', () => {
  const { ids, calls } = JSON.parse(execFileSync('php', ['-r', scan], { cwd: REPO_ROOT, encoding: 'utf8' }));
  const approved = new Set(ids);
  const pages = new Map();
  for (const [file, line, argument] of calls) {
    const literal = /^(?:articleId:)?(['"])([a-z][a-z0-9-]{0,63})\1$/.exec(argument);
    assert.ok(literal, `${file}:${line} must pass a literal article ID to mp_help_link`);
    const id = literal[2];
    assert.ok(approved.has(id), `${file}:${line} links to an unapproved or missing staff guide: ${id}`);
    if (!pages.has(file)) pages.set(file, new Set());
    pages.get(file).add(id);
  }
  for (const [page, id] of Object.entries(required)) {
    assert.ok(pages.get('portal/public/' + page)?.has(id), `${page} must link to ${id}`);
  }
});
