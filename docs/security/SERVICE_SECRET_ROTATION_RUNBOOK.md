# `service_secret` Rotation — Operator Runbook (PROCEDURE ONLY)

> **Production RT moved to AWS.** Use the authorized SSH alias `app-relay` for
> `milepost-rt`. The old Linode address no longer belongs to us. Do not connect to it.
> The July 2026 execution record is historical.

The 2026-07-20 rotation was completed and verified (§6-outcome). This runbook de-risks
prerequisite **P3** of `../V1_0_RELEASE_BOUNDARY_PROPOSAL.md`.

Westy's saved sign-ins do not depend on any secret. `desktop_companion.service_secret` is a different secret, shared with Safeharbor. Changing it (both servers together) ends no saved sign-in: Westy windows opened in the previous 30 minutes need one Reconnect, and nothing is logged as theft.

Context: the 2026-07 public-backup exposure
(`INCIDENT_2026_07_PUBLIC_BACKUP_EXPOSURE.md`)
compromised `service_secret` — the symmetric HMAC secret guarding the portal's `/api/svc/*`
endpoints, including job creation (remote command execution). It is the only remotely exploitable
compromised secret. The exposed value was rotated on 2026-07-20.

## 0. The prerequisite

**The realtime host must be identified and its access authorized first.** Verify the
existing known-host entry for `app-relay` and confirm the AWS host identifies as
`app-relay-aws`. Use the documented Compose project `realtime` and file
`/opt/milepost/realtime/docker-compose.aws.json`. See the
[backend README](../../realtime/backend/README.md#current-production-release-aws-image-only)
and the [AWS security release record](../deployment/MILEPOST_RT_NODE_SECURITY_20261023.md).

## 1. Why this rotation is a hard cutover

`lib/svc_auth.php` validates against a **single** configured secret — there is no
current-plus-previous window. The portal and the RT backend must therefore change **together**;
between the two changes, every `/api/svc/*` call fails authentication (fail-closed — nothing runs
with a wrong secret, requests are simply rejected 401).

**What degrades during the gap, and what does not:**
- Real-time job dispatch, RT-side result persistence, and live-metrics batches **pause** (the RT
  backend's calls are rejected).
- **Nothing is lost**: agents keep working via HTTPS polling (the permanent fallback), job results
  re-deliver via the REST outbox drain, and metrics resume on the next batch. Real-time is additive
  by design; the polling floor carries the fleet.
- Alerts detection embedded in `metrics_snapshot` pauses with the metrics stream and resumes with it.

A future, **separately approved** code slice could add current+previous dual validation to
`svc_auth.php` to make rotation non-atomic; that changes an auth surface and is deliberately NOT
part of this runbook.

## 2. Preconditions checklist

- [ ] Founder authorization for this execution, recorded (date + who).
- [ ] RT host identified + access authorized per §0 (record how).
- [ ] Confirmed maintenance moment (low activity; the RT gap is minutes, but pick a quiet window).
- [ ] Confirm authorized access to both the live portal and `app-relay`.
- [ ] Before changing either side, verify the live portal's `config.php` path and how its
      `service_secret` change takes effect on the portal server. On `app-relay`, verify where
      the AWS Compose service gets `MILEPOST_SERVICE_SECRET` and edit only that verified source
      during cutover. The references do not establish these locations or the portal reload method.
- [ ] Verify the current RT image and hold the existing `/run/lock/milepost-rt-release.lock`
      through the cutover and verification, following the linked backend README.
- [ ] **No Mission Control involvement exists in this procedure** — `service_secret` is not a
      database credential; if anything unexpected suggests MC infrastructure, STOP (per §0).

## 3. Procedure (hard cutover, portal first)

Portal-first ordering retires the old value on the portal as soon as its config change takes
effect. The RT backend adopts the new value when its container is recreated.

1. **Generate** a new 64-hex secret on the operator machine (e.g. `openssl rand -hex 32`). Never
   paste it into chat logs, tickets, commits, or this repo. It exists only in the two runtime
   locations below.
2. **Portal:** set `service_secret` to `<new-64-hex-secret>` in the live `config.php` verified in
   §2. Apply the change using the method verified on the portal server.
3. **Verify old-secret death** (optional but recommended): a single svc call signed with the old
   secret must return 401. Absence of proof here is acceptable; step 5 is the load-bearing check.
4. **RT backend:** on `app-relay`, set `MILEPOST_SERVICE_SECRET` to the same new value at the source
   verified in §2. Recreate only `milepost-rt` so it reads the updated setting.

   ```bash
   sudo -n docker compose -p realtime \
     -f /opt/milepost/realtime/docker-compose.aws.json \
     up -d --no-build --pull never --no-deps --force-recreate milepost-rt
   ```

5. **Verify recovery, from evidence:**
   - [ ] Local and public `/healthz` respond successfully with `portal_reachable:true`.
   - [ ] Both `realtime_default` and `8westbio-lots_default` are attached to `milepost-rt`.
   - [ ] RT backend log shows successful portal calls (no 401s) after restart.
   - [ ] A device page shows live metrics updating (metrics_snapshot flowing).
   - [ ] Queue a harmless job (e.g. an admin `powershell` echo via the terminal) on an online
         dogfood device → delivered `realtime`, result persists.
   - [ ] `alert_deliveries` / alerts behavior normal on the next cron minute.
6. **Record completion:** after steps 1–5 are verified, append the date, evidence, and operator
   for this rotation.

## 4. Rollback

If the RT backend cannot be updated after step 2, polling continues and the portal rejects the old
value. Either complete step 4 when access is restored, or — only if real-time must be
restored urgently and the new secret is suspected mis-set — repeat steps 1–5 with a **fresh**
secret. **Never** roll back to the compromised value.

## 5. What this runbook explicitly does not do

No secret value appears here or ever should. No RT-host access path is invented here. No
`svc_auth.php` code change is authorized here. Executing any of this without the §0 prerequisite
and founder authorization is out of bounds.

---

## 6-outcome. Historical execution record — 2026-07-20 (append-only)

**Executed and verified 2026-07-20, founder-authorized (Frankie).** The §0 prerequisite cleared: the
RT host was identified from the founder's hosting records as the Linode at `173.255.206.232` (serving
`rt.8westit.com` + `relay.8westit.com`), running the `milepost-rt` container with the secret in
`/opt/milepost/realtime/backend/.env`. Mission Control is a **separate** Linode (`45.33.125.99` /
`mc.8westit.com`) and was not involved.

Procedure followed exactly (portal-first hard cutover): a fresh `openssl rand -hex 32` value was set in
the EC2 `config.php` `service_secret` (retiring the exposed value portal-side), then the same value placed
in the RT `backend/.env` and the container force-recreated (`docker compose … up -d --force-recreate`).

**Evidence (per §3 step 5):**
- Portal fingerprint == RT container fingerprint (verified equal in-session), and **different** from the
  retired/exposed value (`sha256=bdc39a04…b668b25d`, now dead). *(Only the retired value's fingerprint is
  recorded — it was already public and is dead. The live value and its fingerprint are committed nowhere.)*
- RT container returned to `healthy`; `docker logs` showed **no `401`/auth failures** over a multi-minute
  window while making periodic portal calls.
- Live CPU/RAM telemetry resumed on a device page (the metrics-snapshot path is HMAC-signed with
  `service_secret`, so its flow confirms end-to-end authentication on the new value).

The retired value is dead everywhere. The incident doc's `service_secret` row and the roadmap's
unresolved-secrets paragraph were moved off NOT ROTATED accordingly (append, not rewrite).

---

## 7. `app_secret` is a different secret: read this before changing it

**If `app_secret` leaks, change it immediately and leave the refresh cutoff where it is.**
Computers installed by code keep working on their current sign-in. Without a fresh code they
cannot renew that sign-in. Computers installed by `.cmd` or `ENROLLKEY=` use a key and are
unaffected. Every previously downloaded named MSI and saved `ENROLLTOKEN=` stops enrolling.
Download fresh installers and replace the saved codes in Intune, GPO and other deployment tools.

On Windows agent 1.29.1 or later, running another customer's named installer on a computer
with a working enrollment credential leaves that credential in place once the portal refuses
the replacement. The computer keeps its current sign-in.

### Planned change

1. After round A and its migration, run `php cron/enroll_credential_report.php` from the deployed
   portal directory. Check the versions of the `current` code holders by tenant and customer, and
   understand any `not recorded` code holders before changing the secret. Wait for those computers
   to check in with a round-B agent. Look for 1.29.1 or later in the report's version column.
   Agent 1.29.0 can receive the agent update on its sign-in, but
   cannot collect a fresh code.
2. In the same configuration edit that changes `app_secret`, enter the actual UTC time of the
   change in place of the placeholder below. Use a space between the date and time.

   ```php
   'enroll_refresh_recorded_before' => 'YYYY-MM-DD HH:MM:SS',
   ```

3. Run the report again and check the cutoff on its first line. A stale code on a usable link
   becomes `needs refresh` only if the computer's last enrollment was recorded strictly before
   that time. After a heartbeat and an accepted rotation it returns to `current`. The report
   lists records at or after the cutoff as `refresh held`. An absent, invalid or future cutoff
   holds all otherwise eligible records.

### Leak

1. Change `app_secret` immediately. Anyone with it can issue a code for any active setup link.
   Keep `enroll_refresh_recorded_before` at its existing value, including leaving it unset.
   Advancing it now could give a new code to a computer enrolled during the exposure.
2. Run `php cron/enroll_credential_report.php`. Read the cutoff in the header and review every
   computer marked `refresh held` with its customer. Archive computers that do not belong to
   the customer and turn off any abused setup links. Held computers keep using their sign-ins
   during the review.
3. Only after the review and cleanup, move the cutoff forward using the same UTC config line
   above. Run the report again. Reviewed computers recorded before it can collect a new code
   on their next eligible heartbeat.

A credential record counts only for the sign-in it was written with. A computer whose record did
not follow its sign-in shows as `not recorded`, is never offered a code, and is recorded again by
one ordinary rotation while its code still works.

A computer that loses its sign-in before it refreshes needs the right customer's fresh installer.
For `link off`, `link expired`, `link deleted` or `other customer`, use a valid setup link for
the computer's current customer.

`not recorded` means the portal has no credential record bound to the computer's current sign-in,
including computers that have not enrolled since the migration. A round-B code holder can write a
bound record by rotating while the old code still works.
If the secret has already changed, that computer needs a fresh installer. For a same-build
reinstall, uninstall first and then run the newly downloaded file. Until the portal, migration
and round-B agent are in place, follow the S5 manual recovery procedure for affected computers.
[S5 recovery](../design/AGENT_INSTALL_S5_DIRECT_MSI.md#7-threat-list) and [S5b release order](../design/AGENT_INSTALL_S5B_CREDENTIAL_REFRESH.md#7-release-order-and-1290)
