(function () {
  'use strict';

  // Queue one versioned map change.
  async function saveEdit(action, fields) {
    throw new Error('not implemented: saveEdit');
  }

  // Replace the canvas while keeping the selection and view.
  async function refreshCanvas() {
    throw new Error('not implemented: refreshCanvas');
  }

  // Announce save progress or a conflict.
  function setStatus(state, text) {
    throw new Error('not implemented: setStatus');
  }
})();
