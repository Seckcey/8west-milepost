# Administrator file transfers

The portal accepts one administrator-requested file for one Windows computer. The page and session routes use the transfer library, polling protocol and retention described below. The Windows handlers ship separately.

## Pilot access

No computer is included by default. The `file_transfer.enabled` kill switch defaults to true, but the portal also requires the computer ID under its own tenant in `file_transfer.pilot_computers`. For example, the following entry inside `file_transfer` admits only computer 1234 in tenant 7. Both IDs are synthetic. The computer ID is the number in `agent.php?id=1234`.

```php
'pilot_computers' => [7 => [1234]],
```

Use 1–20 positive integer tenant keys, each with a list of 1–50 distinct positive integer computer IDs. An absent or empty list admits nobody. One malformed entry closes the entire pilot and the minute sweep logs one fixed warning without values. Re-enrollment gives a computer a new ID that must be listed separately. There is no wildcard. Opening access to all computers requires a later release.

For a computer outside the pilot, a transfer request, browser upload or finish, agent byte request and requester download return HTTP 404. The job mint refuses with 409. Switching off `enabled` returns 503 for requests, uploads, finishes and downloads. A queued job refused at pickup closes with reason `disabled`.

Removing an ID, emptying the list or setting `enabled` to false also blocks access to already fetched files. A response already streaming can finish, so cancel unfinished transfers before changing the list. Changes apply on the next request once the configuration cache refreshes. Cancellation, result settlement and retention continue while access is off.

## Administrator page and session routes

On a listed Windows computer, open **More actions → Files** beside **Open terminal**. The classic layout shows **Files** in the computer header. Enter the computer's name to send or fetch one file. A Send replaces a file of the same name in the administrator-only Transfers folder. Milepost never opens or runs it. A delivered file stays there until an administrator removes it. A Get needs the full local path. Only the requester can download the copy or cancel unfinished work.

__GET /file_transfer.php?id=N__ returns an empty 404 unless the session belongs to an administrator of the computer's tenant, the active computer belongs to a client in that tenant and the pilot admits it.

__GET /file_transfer_api.php?agent=N__ returns `ok`, `computer` (name, online, agent_version, ready), `limits` (max_bytes, chunk_bytes, send_dir) and `transfers` for that computer. The list contains the newest 20 requests in the last 2 days, newest first. A fetched file is deleted after 24 hours. Its row then says “Deleted after 24 hours.” Each row has id, direction, state, reason, name, bytes (null while unknown), stored_bytes, requester_name, mine, created_at and expires_at. Times are UTC. Only the requester's rows include path. For a cancelled Send the list reports `cancelled_after_pickup` if the computer picked up the job. A copy may have arrived.

__POST /file_transfer_api.php__ takes form fields `csrf` and `action` plus the fields below. The API checks the session (401), administrator role (404), method (405), POST token (403), computer and pilot (404), in order. Transfer IDs resolve only for the requester and the original computer. While the switch is off, the requester can still cancel on a listed computer. An empty or malformed list closes all session routes.

| Action | Fields | Success |
| --- | --- | --- |
| `send_begin` | agent, confirm, name, bytes | JSON with ok and transfer |
| `send_chunk` | transfer, offset, chunk (multipart file, 1 byte to 1 MiB) | JSON with ok and bytes committed |
| `send_finish` | transfer, sha256 (lowercase hex) | JSON with ok |
| `get_request` | agent, confirm, path | JSON with ok and transfer |
| `cancel` | transfer | JSON with ok |
| `download` | transfer, submitted as a browser form | Full binary attachment with length, ASCII and UTF-8 names, no-store, nosniff and sandbox CSP |

Starting a request checks the typed display name or hostname, ignoring case and surrounding spaces. A bad name, confirmation or path returns 400. The problem field distinguishes `confirm`, `format` and `protected`. Offline, busy or unsupported computers and cancellation of finished work return 409. The size limit returns 413, the tenant cap 429 and unavailable storage 503.

The browser sends chunks in order, hashes incrementally and finishes even a zero-byte file. Replaying the last identical chunk is safe. A gap, conflicting replay or early finish returns 409 with the committed byte count. A failed integrity check returns 410. The browser retries interrupted chunks and finish requests with delays of 1 to 30 seconds. New bytes in flight and increases in committed bytes count as progress. After five minutes without progress, **Try again** continues in the same tab. After a reload, use **Clear it** and start again. The page polls every two seconds for your queued, delivering or receiving transfer and every 15 seconds otherwise. Polling pauses while the tab is hidden.

The Files page submits the download form to a hidden same-origin frame with `frame=1`. A refusal returns only the HTTP status as plain text so the page can show a message without interrupting an upload. Downloads stop at the deadline. Range requests do not resume a partial response. Click **Download** again for a fresh, audited open while the file is available.

Session downloads have no concurrency cap. Each open holds a PHP worker while streaming, and a double-click can record two audited opens.

## Pilot access

No computer is included by default. The `file_transfer.enabled` kill switch defaults to true, but the portal also requires the computer ID under its own tenant in `file_transfer.pilot_computers`. For example, the following entry inside `file_transfer` admits only computer 1234 in tenant 7. Both IDs are synthetic. The computer ID is the number in `agent.php?id=1234`.

```php
'pilot_computers' => [7 => [1234]],
```

Use 1–20 positive integer tenant keys, each with a list of 1–50 distinct positive integer computer IDs. An absent or empty list admits nobody. One malformed entry closes the entire pilot and the minute sweep logs one fixed warning without values. Re-enrollment gives a computer a new ID that must be listed separately. There is no wildcard. Opening access to all computers requires a later release.

For a computer outside the pilot, a transfer request, browser upload or finish, agent byte request and requester download return HTTP 404. The job mint refuses with 409. Switching off `enabled` returns 503 for requests, uploads, finishes and downloads. A queued job refused at pickup closes with reason `disabled`.

Removing an ID, emptying the list or setting `enabled` to false also blocks access to already fetched files. A response already streaming can finish, so cancel unfinished transfers before changing the list. Changes apply on the next request once the configuration cache refreshes. Cancellation, result settlement and retention continue while access is off.

## Polling contract

Only the file-transfer library can mint a job. The tenant and the computer must be active, the requester must be an active administrator of that tenant, and the computer must advertise `file_transfer` on Windows with agent version 1.32.0 or later. This is the planned protocol floor. The capability registry records a released minimum when a Windows build ships. A generic job, script, schedule, automation, or real-time dispatch cannot create or deliver a transfer.

The normal bearer-authenticated job poll returns `payload` as a JSON **string**. Decode it once. The two v1 objects have exactly these members, with JSON integers for numbers. Digests are 64 lowercase hexadecimal characters. The following field descriptions use placeholders.

```text
file_push  {"v":1,"transfer":<transfer id>,"name":"<clean basename>","bytes":<size>,"sha256":"<digest>"}
file_pull  {"v":1,"transfer":<transfer id>,"path":"<absolute local Windows file>","max_bytes":104857600}
```

Use the **job ID** from the enclosing poll response in the following URLs. The portal binds it to the current bearer, tenant, device, requester, direction and stored transfer. At pickup it rechecks authority, expiry, switch and stored push bytes under the pickup transaction. A refusal closes the job and records its reason. Realtime wake-ups and service receipts cannot deliver or complete a transfer.

### Send a file to the computer

Call `GET /api/file_transfer_content.php?job=<job id>`. A complete response is HTTP 200 with `Content-Type: application/octet-stream`, exact `Content-Length`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store, no-transform` and `Accept-Ranges: bytes`.

To resume, send exactly one open-ended `Range: bytes=N-`. A valid start yields 206 and `Content-Range: bytes N-(size-1)/size`. Invalid, closed, multiple and end-of-file ranges yield 416 with `Content-Range: bytes */size`. An empty file is a 200 with length zero. The portal checks the size and SHA-256 of the opened file before sending any bytes, including on a resume. A missing or changed blob fails the transfer with 410. An interrupted stream can resume while the job and deadline permit.

The Windows handler must write beneath the fixed directory `C:\ProgramData\Milepost\Transfers` using the supplied clean basename, verify the complete size and hash, and report the exact resulting absolute path. If Windows resolves `CommonApplicationData` anywhere other than `C:\ProgramData`, the handler must report `write_failed`. Publish only a complete verified file. If the name already exists, replace it atomically only when the target is a safe regular file. Fail the transfer if safe replacement is impossible. Never choose a numbered or alternate name.

### Get a file from the computer

The result must echo the final component of the requested path byte for byte, including the casing from the payload even if the on-disk name has different casing.

Call `POST /api/file_transfer_upload.php?job=<job id>&offset=<n>` with one raw binary chunk of 1 through 1,048,576 bytes. The first offset is zero. A successful response is `{"ok":true,"bytes":<committed total>}`. Advance to that total. An exact replay of the last chunk, including its offset, length and contents, returns the same total. A gap, older chunk or conflicting replay returns 409 and `{"ok":false,"bytes":<current total>}`. The portal checks the 100 MiB ceiling before writing. Only the committed prefix counts after an interrupted append.

Append `&final=1&sha256=<digest>&bytes=<total>` to seal the file. Send an empty body at the committed end, or include the last chunk at its starting offset. The portal independently hashes the stored file and checks the declared total. Mismatch returns 410, fails the job and removes the private data. A matching final request can be retried. Conflicting retry metadata returns 409 and preserves the accepted seal. If the sealed bytes on disk have changed, a matching retry returns 410 and fails the job. The transfer stays in `receiving` until the separate job result matches.

Both routes require the correct HTTP method and agent bearer. Wrong method is 405, missing or invalid authentication is 401, and an insecure request is 403 when HTTPS is required. Malformed or duplicate query parameters return 400. A computer outside the pilot list receives 404 before the handler takes a slot or reads upload bytes. The same 404 applies to the wrong device, tenant or direction, a missing job, expired authority or an ineligible job state. The agent treats 404 as terminal. An oversized body returns 413. Both routes share the request slots described under **Storage and retention**. A full slot returns 429 with `Retry-After: 2`. The kill switch or unavailable storage returns 503. Error bodies contain no file data.

### Job result

Post the normal `job_id`, `status`, `exit_code` and `output` to `/api/jobs.php`. The output is a JSON **string** containing exactly one object of at most 2,048 bytes.

| Outcome | Exact fields inside the output |
| --- | --- |
| Push success | `{"ok":true,"bytes":<n>,"sha256":"<digest>","saved_as":"<fixed directory plus exact basename>"}` |
| Pull success | `{"ok":true,"bytes":<n>,"sha256":"<digest>","name":"<clean requested basename>"}` |
| Failure | `{"ok":false,"reason":"<code>"}` |

Success requires `status=done` and exit code zero or null. A push must match its recorded size and digest. A pull must have a verified final upload, matching result and matching bytes on disk. Only the reconstructed fields enter `jobs.output`. Unrecognized keys, types, names, paths, reason strings and malformed results become `{"ok":false,"reason":"invalid_result"}`. A late result cannot reopen a closed job.

If the success reply is lost, the same agent may retry with `status=done`, exit code zero or null and exactly the successful fields stored in `jobs.output`. JSON field order can differ. For a completed job, the portal accepts a push in `done` or a pull in `ready` or `downloaded`. Only the pull must still be within its download deadline. A matching retry returns HTTP 200 without changing either row or recording another audit event. Other late results return 404.

Agent failure codes are `too_large`, `not_found`, `not_a_file`, `is_a_link`, `protected_path`, `hash_mismatch`, `no_space`, `access_denied`, `write_failed`, `download_failed`, `upload_failed` and `timed_out`. Portal decisions may additionally record `invalid_result`, `invalid_payload`, `upload_incomplete`, `transfer_missing`, `unsupported_agent`, `disabled`, `state_changed`, `requester_inactive`, `storage_unavailable`, `expired`, `job_closed`, `stalled` or `cancelled`.

## File identity and protected paths

A Get request identifies a single drive-qualified local path of at most 240 UTF-8 bytes. Use backslash separators. The portal rejects device/UNC namespaces, alternate data streams, relative and dot segments, wildcards, controls, invisible formatting characters, reserved device names and ambiguous trailing dots or spaces. Both Send and Get reject a final filename component over 120 UTF-8 bytes with HTTP 400 before reserving storage or creating a job. A Send name is reduced to its last component, stripped of control characters and trimmed. A valid extension is preserved. Only portal-generated names address storage.

The complete Get exclusion list below matches `FT_CREDENTIAL_STORES`. Matching ignores case. A path sequence matches whole adjacent components on any drive.

| Match | Refused values |
| --- | --- |
| Exact component anywhere | `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `Credentials`, `Protect`, `Vault`, `keyrings`, `CryptnetUrlCache`, `Ngc`, `key4.db`, `logins.json`, `Login Data`, `Web Data`, `Cookies` |
| Directory sequence, including all descendants | `Microsoft\Crypto`, `Microsoft\Credentials`, `System32\config`, `Windows\repair`, `System Volume Information`, `Windows\NTDS`, `Microsoft\TokenBroker`, `ProgramData\8WestIT` (the agent state tree), `RustDesk\config`, `Wlansvc\Profiles` |
| Exact final path components | `.docker\config.json` |
| Exact filename | `Local State`, `signons.sqlite`, `unattend.xml`, `autounattend.xml`, `.git-credentials`, `.netrc`, `_netrc` |
| Filename alone or followed by a dot or hyphen and any suffix | `NTUSER.DAT`, `UsrClass.dat`, `ntds.dit`, `Login Data`, `Login Data For Account`, `Web Data`, `Cookies`, `key3.db`, `key4.db` |
| SSH key filename | `id_rsa`, `id_ecdsa`, `id_ed25519`, `id_dsa`, each alone or followed by exactly `-cert` or `-cert.pub` |
| Filename extension | `.kdb`, `.kdbx`, `.pfx`, `.p12`, `.keychain`, `.keychain-db`, `.ppk`, `.pem`, `.key` |
| Registry hive filename | `SAM`, `SECURITY`, `SYSTEM`, each alone or followed by exactly one of `.sav`, `.save`, `.hiv`, `.hive`, `.bak`, `.old`, `.reg` |
| Dump filename | Starts with `lsass` and ends with `.dmp`, including `lsass.dmp` |

The portal folds ASCII case only. Windows can also fold Unicode characters such as U+017F and U+212A onto ASCII. The Windows handler must apply the exclusions to both the requested path and the final path obtained from the opened handle using Unicode-aware comparisons. It must reject links, reparse points, non-local volumes and non-regular files. The portal cannot inspect a Windows volume or verify that an alias points to the requested file.

## Storage and retention

Provision `file_transfer.storage_dir` once. Its default is `/srv/8west/apps/milepost/file-transfers`. It must be an existing canonical absolute directory disjoint from the application and web roots, writable and traversable by the portal, and protected against group and other writes. The portal never creates the base. It creates mode-0700 tenant directories and exclusive mode-0600 regular files named with 128 random bits in hexadecimal.

The limits are 100 MiB per file, one unfinished transfer per computer, four per tenant, and 512 MiB reserved or stored per tenant. A pending pull reserves its entire 100 MiB allowance until its actual size is verified. Retained, downloadable pulls still count towards storage. The locked tenant row serializes admissions. Failed cleanup keeps its reservation.

The shared stream limits are one request per device, two per tenant and four per database. One tenant can therefore use at most half the slots. MySQL releases a request's named locks when its connection is idle for 120 seconds, even if PHP is blocked writing to a slow client. Incoming bytes renew an upload's request slot. While sending content, the portal checks the slot once a second and records progress every ten seconds after flushing bytes. It does both on the last flush. If a response ends early, the portal records progress once for any flushed bytes since the last update. A response that sent no file bytes leaves the clock unchanged. The agent's result confirms receipt, and an interrupted download can resume by Range.

An unfinished transfer gets 30 minutes to leave the queue or make progress. This allows a normal one-minute agent poll and a 1 MiB chunk even at 1 KiB/s. Creation, enqueue, pickup, newly committed chunks, the first verified upload seal and flushed content bytes use the server's UTC clock. Invalid requests and duplicate upload chunks do not refresh it. At the next minute sweep a stalled transfer fails with `stalled`, releases the computer, closes its unfinished job, purges the bytes and records one result audit. A cleanup failure produces one fixed warning per tick and is retried independently of the script-run heartbeat.

| Direction | State progression |
| --- | --- |
| Push | `uploading → queued → delivering → done`. Failure or expiry closes unfinished work. |
| Pull | `queued → receiving → ready → downloaded → expired`. Failure or expiry can close unfinished work. The requester may reopen a downloaded file before expiry. |

The byte deadline is the earlier of the recorded expiry and 24 hours after request creation in UTC. Authorized opens stop at that boundary. The minute job removes expired bytes before marking the row expired, and marks any still-owned unfinished job expired. Push completion and failure remove their file. A failed pull also removes its unverified bytes. Failed erasure remains eligible for cleanup. The minute sweep removes unreferenced files older than 24 hours, including files in private directories belonging to removed tenants. Physical erasure occurs on the next successful tick when the storage is accessible.

## Library calls for the session routes

All calls use the bound tenant. Pass the authenticated requester's user ID and the selected computer ID. The library checks the active tenant, current device and administrator in storage. The session routes own login, CSRF and attachment headers.

| Operation | PHP call and return value |
| --- | --- |
| Start Send | `ft_begin_push($pdo, $agent, $requester, $name, $bytes)` returns the transfer ID. |
| Append Send | `ft_append_browser_chunk($pdo, $requester, $id, $offset, $chunk)` returns the committed count. |
| Finish Send | `ft_complete_push($pdo, $requester, $id, $sha256)` verifies bytes and returns the polling job ID. An early finish returns 409 and the committed byte count. Continue from that offset. A complete upload with a bad size or digest fails with 410. |
| Request Get | `ft_request_pull($pdo, $agent, $requester, $path)` returns the transfer ID with its polling job already linked. |
| Cancel Send or Get | `ft_cancel($pdo, $requester, $id)` closes the requester's unfinished transfer and job with `cancelled`, purges bytes and records one result audit. If storage is offline, access is revoked immediately and the call returns 503 until the sweep confirms erasure. A retry by the same requester after erasure succeeds. A foreign or missing transfer returns 404. |
| Download Get | `ft_open_download($pdo, $requester, $id)` returns an open, verified `handle`, `name`, `bytes` and Unix `deadline`. Stop streaming at the deadline and close the handle. The download timestamp records the authorized open. |

Recent commands and generic job detail omit both transfer types. Audit actions are `file_transfer_request`, `file_transfer_refused`, `file_transfer_result` and `file_transfer_download`. They carry requester, computer, direction, name or requested path, known size, digest, outcome and reason. Mission Control already reads failed-job types for titles and a bounded summary of error output. A future failed transfer can contribute its type and reason to that existing signal. The new table has no Mission Control reader or new grant.
