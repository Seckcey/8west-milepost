<?php
/**
 * Cache-busting version for static assets (app.css, app.js and the page sheets). Hand-bump it whenever
 * a stylesheet or script changes. render.php and the standalone sign-in, setup and password-reset pages
 * all read it from here. Guarded because test fixtures define their own value first.
 */
declare(strict_types=1);

<<<<<<< HEAD
if (!defined('MP_ASSET_VER')) define('MP_ASSET_VER', '20261213-file-transfer-history');
=======
if (!defined('MP_ASSET_VER')) define('MP_ASSET_VER', '20261213-file-transfer');
>>>>>>> origin/main
