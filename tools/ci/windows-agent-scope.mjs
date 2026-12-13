import { appendFileSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const productPaths = [
  'agent/**',
  '.github/workflows/windows-agent.yml',
  'tools/ci/windows-agent-scope.mjs',
  'portal/resources/endpoint-shell-policy.json',
  'portal/resources/immutable_installer_bootstrap.ps1',
  'portal/resources/views/setup_not_showing.php',
  'portal/tests/ImmutableInstallerBootstrap.Tests.ps1',
];

export const harnessOnlyPaths = [
  'portal/lib/file_transfer.php',
  'portal/tests/fixtures/file_transfer_paths.json',
  'portal/lib/script_catalog.php',
  'portal/lib/script_catalog_pins.php',
  'portal/lib/customer_device_recipes.php',
  'portal/resources/customer_system_temp.ps1',
  'portal/tests/system_temp_recipe_test.ps1',
  'portal/tests/customer_system_temp_test.ps1',
  'portal/tests/customer_health_wire_test.ps1',
];

function touches(files, patterns) {
  return patterns.some((pattern) => {
    if (pattern.endsWith('/**')) {
      const directory = pattern.slice(0, -2);
      return files.some((file) => file.startsWith(directory));
    }
    return files.includes(pattern);
  });
}

export function classify(files) {
  const product = touches(files, productPaths);
  return { product, harness: product || touches(files, harnessOnlyPaths) };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  // Git supplies NUL-delimited paths so a newline inside a name stays part of that name.
  const separator = process.argv[2] === '-z' ? '\0' : /\r?\n/;
  const { product, harness } = classify(readFileSync(0, 'utf8').split(separator));
  const output = `product=${product}\nharness=${harness}\n`;
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, output);
  else process.stdout.write(output);
}
