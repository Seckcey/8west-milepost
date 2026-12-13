'use strict';

// Exercise compiler selection and rejection without compiling or executing an agent.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { REPO_ROOT } = require('./_helpers');
const COMMIT = '1234567890abcdef1234567890abcdef12345678';
const haveShell = process.platform !== 'win32'
  && spawnSync('bash', ['--version']).status === 0;

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'native-toolchain-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  function write(rel, contents) {
    const file = path.join(root, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, contents, { mode: 0o755 });
  }
  for (const rel of ['agent-linux/scripts/build.sh', 'tools/linux-release/build-release.sh',
    'tools/mac-release/build-release.sh']) {
    write(rel, fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n'));
  }
  fs.mkdirSync(path.join(root, '.git'));
  write('agent-mac/main.go', 'const agentVersion = "0.6.0"\n');
  write('bin/git', `#!/bin/sh
case "$1" in
  rev-parse) echo ${COMMIT} ;;
  status|cat-file) exit 0 ;;
  *) exit 91 ;;
esac
`);
  write('bin/go', `#!/bin/sh
set -eu
echo "$GOTOOLCHAIN $*" >> "$TEST_GO_LOG"
[ "$GOTOOLCHAIN" = local ] || exit 92
case "$1" in
  env) echo "$TEST_COMPILER" ;;
  test|vet) exit 0 ;;
  build)
    shift
    while [ "$1" != -o ]; do shift; done
    printf 'synthetic build, not an executable' > "$2"
    ;;
  version)
    version=go1.26.10
    case "$3" in *"$TEST_BAD_TARGET"*) version=go1.26.5 ;; esac
    printf '%s: %s\n' "$3" "$version"
    printf '\tpath\tgithub.com/8westventures/milepost-agent-mac\n'
    printf '\tbuild\tGOOS=darwin\n'
    case "$3" in *"$TEST_TAG_TARGET"*) printf '\tbuild\t-tags=integration\n' ;; esac
    case "$3" in *arm64*) arch=arm64 ;; *) arch=amd64 ;; esac
    printf '\tbuild\tGOARCH=%s\n' "$arch"
    printf '\tbuild\tvcs.revision=${COMMIT}\n\tbuild\tvcs.modified=false\n'
    ;;
  *) exit 93 ;;
esac
`);
  write('bin/php', '#!/bin/sh\nexit 0\n');
  write('agent-linux/scripts/package-deb.sh', `#!/bin/sh
printf 'synthetic Debian package' > "$(dirname "$0")/../dist/milepost-agent_$2_$1.deb"
`);
  for (const platform of ['linux', 'mac']) {
    write(`tools/${platform}-release/validate-bundle.sh`, '#!/bin/sh\nexit 0\n');
  }
  function run(script, overrides = {}) {
    const args = script === 'agent-linux/scripts/build.sh' ? ['all']
      : script.includes('linux-release') ? [COMMIT, '0.3.0-1', path.join(root, 'bundle')]
        : [COMMIT, path.join(root, 'bundle')];
    return spawnSync('bash', [path.join(root, script), ...args], {
      cwd: root, encoding: 'utf8', env: { ...process.env,
        PATH: `${path.join(root, 'bin')}:${process.env.PATH}`,
        // An ambient toolchain setting must not silently select a different compiler.
        GOTOOLCHAIN: 'auto', TEST_COMPILER: 'go1.26.10', TEST_BAD_TARGET: 'no-match', TEST_TAG_TARGET: 'no-match',
        TEST_GO_LOG: path.join(root, 'go.log'), ...overrides },
    });
  }
  return { root, run };
}

for (const script of ['agent-linux/scripts/build.sh', 'tools/linux-release/build-release.sh',
  'tools/mac-release/build-release.sh']) {
  for (const compiler of ['go1.26.5', 'go1.27.3']) {
    test(`${script} refuses ${compiler} before tests, compilation, or output`, { skip: !haveShell }, (t) => {
      const f = fixture(t);
      const result = f.run(script, { TEST_COMPILER: compiler });
      assert.notEqual(result.status, 0, result.stdout);
      assert.match(result.stderr, /Go 1\.26\.10 is required/);
      assert.equal(fs.existsSync(path.join(f.root, 'bundle')), false);
      assert.equal(fs.existsSync(path.join(f.root, 'agent-linux/dist')), false);
      assert.equal(fs.readFileSync(path.join(f.root, 'go.log'), 'utf8'), 'local env GOVERSION\n');
    });
  }
}

test('Linux rejects stale helper metadata and removes the rejected temporary binary', { skip: !haveShell }, (t) => {
  const f = fixture(t);
  const result = f.run('agent-linux/scripts/build.sh', { TEST_BAD_TARGET: '.milepost-helper-' });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /helper binary does not embed Go 1\.26\.10/);
  const files = fs.readdirSync(path.join(f.root, 'agent-linux/dist'));
  assert.deepEqual(files, ['milepost-agent-linux-amd64']);
});

for (const target of ['.milepost-agent-', '.milepost-helper-']) {
  test(`Linux rejects build tags in ${target}`, { skip: !haveShell }, (t) => {
    const f = fixture(t);
    const result = f.run('agent-linux/scripts/build.sh', { TEST_TAG_TARGET: target });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /must not use build tags/);
    assert.equal(fs.readdirSync(path.join(f.root, 'agent-linux/dist')).some(name => name.startsWith(target)), false);
  });
}

test('Mac rejects stale embedded compiler before producing a release manifest', { skip: !haveShell }, (t) => {
  const f = fixture(t);
  const result = f.run('tools/mac-release/build-release.sh', { TEST_BAD_TARGET: 'arm64' });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /arm64 binary does not embed Go 1\.26\.10/);
  assert.equal(fs.existsSync(path.join(f.root, 'bundle/mac-agent-release.json')), false);
});

for (const platform of ['linux', 'mac']) {
  test(`${platform} pinned compiler build preserves existing manifest contract`, { skip: !haveShell }, (t) => {
    const f = fixture(t);
    const result = f.run(`tools/${platform}-release/build-release.sh`);
    assert.equal(result.status, 0, result.stderr);
    const manifest = JSON.parse(fs.readFileSync(path.join(f.root, `bundle/${platform}-agent-release.json`)));
    assert.equal(manifest.sourceCommit, COMMIT);
    assert.equal(manifest.agentVersion, platform === 'linux' ? '0.3.0' : '0.6.0');
    if (platform === 'linux') assert.equal(manifest.packageVersion, '0.3.0-1');
    assert.deepEqual(manifest.artifacts.map(a => a.architecture), ['amd64', 'arm64']);
    const calls = fs.readFileSync(path.join(f.root, 'go.log'), 'utf8').trim().split('\n');
    assert.ok(calls.every(call => call.startsWith('local ')));
    const inspections = calls.filter(call => call.startsWith('local version -m '));
    // Linux checks compiler and build tags separately for both binaries on both architectures.
    assert.equal(inspections.length, platform === 'linux' ? 8 : 2);
    if (platform === 'linux') {
      for (const binary of ['agent', 'helper']) {
        for (const arch of ['amd64', 'arm64']) {
          assert.equal(inspections.filter(call => call.includes(`/.milepost-${binary}-${arch}.`)).length, 2);
        }
      }
    }
  });
}
