# Fedora dashboard review checklist

Install the prepared bundle once from the repository root with
`./update-fedora.sh`. Compare the printed installed dashboard asset with the
browser if a page still looks old. For a disposable test run, use
`./update-fedora.sh --fresh-test`. This clears local alerts, their notes,
Hunt events, and queued uploads.

## Startup and live evidence

- [ ] Installer reports both services active and all three sensors loaded.
- [ ] Run `./tests/local/test-hunt.sh` and record the printed marker and server receipt result.
- [ ] Run `./tests/local/test-mixed-load.sh`. Record the totals and final pass or fail.
- [ ] With a deliberately selected signed test pack installed, generate a
  harmless event that matches a rule. Confirm the alert and its MITRE mapping.

## Hunt

- [ ] Recent activity loads on open. Search by process, path, or IP.
- [ ] Change host, sensor, and receipt-time filters. Toggle **Hide loopback**.
- [ ] Expand one activity and switch between **Graph** and **List**. Select a
  graph node and check its file, process, or network details.
- [ ] Check host telemetry health for last stored event, drops, rate limiting,
  and queued uploads. Verify the empty-state message for a search with no hits.
- [ ] From the signed test alert, open **Investigate in Hunt** and check the
  related activity. The pivot needs process identity and retained telemetry.

## Rules

- [ ] Find shipped examples and custom files using search and origin, status,
  sensor, severity, and MITRE filters.
- [ ] Create a file named without the extension. Check the `.ggr` preview,
  autocomplete, validation feedback, and saved source.
- [ ] Compare an edited shipped file with its shipped source. Reset it and
  check that its enabled setting is preserved.
- [ ] Import, toggle, and delete a disposable rule file. Check that a deleted
  shipped file stays removed after a restart if testing shipped deletion.
- [ ] Trigger a live match and reload Rules. Check the seven-day count,
  latest match time, and link to Alerts.
- [ ] Sign the intended selection. Open **Signing history** and download the
  pack and public key. Verify with `ggrpack verify PACK.ggp public.key REVISION`.
- [ ] Manually deploy the signed test pack and check its reported revision on
  Agents and the matching agent count in Signing history.

## Alerts, Agents, and Overview

- [ ] Group alerts by rule and host, inspect counts and first/last occurrence,
  and open a group to see the individual alerts.
- [ ] Bulk acknowledge or close disposable alerts. Open one alert to verify
  assignment, classification, notes, export, and admin-only delete.
- [ ] On Agents, check contact time, last telemetry, sensor health, reported
  pack revision, and filters for offline, degraded, drops, and older revisions.
- [ ] On Overview, follow each **Needs attention** count to its filtered page.

Record any failure with the page, active filters, hostname, and timestamp.
For install or delivery failures, also capture the installer output or
`sudo gateguardianctl logs`.

## Evidence, alert exceptions, and repeats

- [ ] Open a live multi-stage alert and follow an evidence stage to Hunt.
  Check that the selected timestamp matches the retained event.
- [ ] Create a short-lived exception on a disposable alert. Confirm it appears
  under **Rules → Alert exceptions** and remove it after the check.
- [ ] Verify the scoped rule stays quiet for the chosen host and executable
  or user, while a different scope still produces alerts.
- [ ] Trigger repeated matches from the same live process within one minute.
  Check the occurrence count and first and last receipt times. Close the
  alert and verify subsequent matches can open a new item.
