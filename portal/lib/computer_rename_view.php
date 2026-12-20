<?php
declare(strict_types=1);

// The head supplies only computer facts and permission. Never repopulate credentials from a request.
function cr_render_form(array $c): void
{
    if (empty($c['canRename'])) return;
    $agent = $c['agent'];
    $joined = in_array($agent['rename_join'] ?? '', ['domain', 'hybrid'], true);
    $note = cr_pending_note($agent, $agent['last_rename'] ?? null);
    ?>
    <?php if ($note !== null): ?><span role="status" class="cp-head-note"><?= e($note) ?></span><?php endif; ?>
    <details class="cp-rename">
      <summary class="ep-button">Rename this PC</summary>
      <form id="computer-rename" method="post" action="agent.php?id=<?= (int)$agent['id'] ?>"
            autocomplete="off" data-current="<?= e($agent['hostname']) ?>">
        <input type="hidden" name="csrf" value="<?= e($c['csrf']) ?>">
        <input type="hidden" name="action" value="computer_rename">
        <label>New computer name
          <input type="text" name="new_name" maxlength="15" required aria-describedby="rename-help">
        </label>
        <p class="muted small" id="rename-help">Use up to 15 letters, numbers or hyphens. The name cannot be all numbers or start or end with a hyphen.</p>
        <label><input type="checkbox" name="domain" value="1"<?= $joined ? ' checked' : '' ?>> This PC is joined to a domain</label>
        <fieldset<?= $joined ? '' : ' hidden disabled' ?>>
          <legend>Domain credentials</legend>
          <label>Domain account <input type="text" name="account" autocomplete="off" required></label>
          <label>Password <input name="password" type="password" autocomplete="off" required></label>
          <p class="muted small">The computer must be online. Milepost erases the password on pickup or after 15 minutes.</p>
        </fieldset>
        <button type="submit" class="btn-primary" disabled>Rename this PC</button>
      </form>
    </details>
    <script>
    (function () {
      const form = document.getElementById('computer-rename');
      const fields = form.elements;
      const credentials = form.querySelector('fieldset');
      const send = form.querySelector('button');
      fields.domain.addEventListener('change', function () {
        credentials.hidden = credentials.disabled = !fields.domain.checked;
        if (!fields.domain.checked) fields.password.value = '';
      });
      form.addEventListener('submit', async function (event) {
        event.preventDefault();
        if (send.disabled) return;
        const name = fields.new_name.value;
        send.disabled = true;
        try {
          const yes = await window.mpConfirm({
            title: 'Rename ' + form.dataset.current + ' to ' + name + '? It takes effect at the next restart. Milepost will not restart it.',
            ok: 'Rename this PC'
          });
          if (yes && name === fields.new_name.value) form.submit();
        } finally {
          send.disabled = false;
        }
      });
      send.disabled = false;
    }());
    </script>
    <?php
}
