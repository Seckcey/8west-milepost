/** The filters of the Protection page. Everything is on the page, so without this script nothing is hidden. */
(() => {
  'use strict';
  const root = document.querySelector('.bd-workspace');
  if (!root) return;

  // Earlier links led to the company connection on the Computers tab. It has its own tab now.
  const setupTab = root.querySelector('a[data-tab="setup"]:not([aria-current])');
  if (setupTab && /^#client-connections?$/.test(location.hash)) {
    location.replace(setupTab.href);
    return;
  }

  function filterPackages() {
    const filters = Array.from(root.querySelectorAll('[data-bd-filter]'));
    const packages = Array.from(root.querySelectorAll('[data-bd-modules]'));
    const count = root.querySelector('[data-bd-filter-count]');
    const empty = root.querySelector('[data-bd-no-packages]');
    function filter() {
      const selected = filters.filter(input => input.checked).map(input => input.dataset.bdFilter);
      let visible = 0;
      packages.forEach(pkg => {
        const modules = pkg.dataset.bdModules.split(' ');
        pkg.hidden = !selected.every(module => modules.includes(module));
        if (!pkg.hidden) visible++;
      });
      if (count) count.textContent = `${visible} ${visible === 1 ? 'package' : 'packages'} match`;
      if (empty) empty.hidden = visible !== 0;
    }
    filters.forEach(input => input.addEventListener('change', filter));
  }

  function filterClients() {
    const filters = root.querySelector('[data-bd-client-filters]');
    if (!filters) return;
    const search = root.querySelector('[data-bd-client-search]');
    const status = root.querySelector('[data-bd-client-status]');
    const count = root.querySelector('[data-bd-client-count]');
    const empty = root.querySelector('[data-bd-no-clients]');
    const rows = Array.from(root.querySelectorAll('[data-bd-client-row]')).map(row => ({ row, text: [
      row.querySelector('[data-bd-client-name]').textContent, row.querySelector('[data-bd-company-name]').textContent
    ].join(' ').toLocaleLowerCase() }));
    function filter() {
      const text = search.value.trim().toLocaleLowerCase();
      let visible = 0;
      rows.forEach(item => {
        const state = item.row.dataset.bdConnection === 'connected' ? 'connected' : 'needs_setup';
        item.row.hidden = !item.text.includes(text) || (status.value !== 'all' && status.value !== state);
        if (!item.row.hidden) visible++;
      });
      count.textContent = `${visible} of ${rows.length} clients shown`;
      empty.hidden = visible !== 0 || rows.length === 0;
    }
    search.addEventListener('input', filter);
    status.addEventListener('change', filter);
    filters.hidden = false;
    filter();
  }

  function setup() {
    filterPackages();
    filterClients();
  }
  setup();
  // bitdefender-saved.js puts newer results in place of the ones this set up.
  root.addEventListener('bd-results-shown', setup);
})();
