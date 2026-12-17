# windows-artifact-triage

![tests](https://github.com/fariselkhatib/windows-artifact-triage/actions/workflows/tests.yml/badge.svg)

Takes EVTX and Prefetch CSV exports and builds one sorted timeline in UTC.

I wrote this because the first hour of most endpoint cases is the same chore: event logs from one tool, Prefetch from another, half the timestamps in local time with no offset, and somebody's report ends up an hour off because of DST. This merges everything, converts to UTC, and marks every row where it had to guess the timezone so you know which times to double check.

It also tags the stuff I usually look for first (RDP logons, failed logon bursts, new services, new accounts, log clears, rclone/7z/PsExec) with ATT&CK IDs. Tags are hints. Plenty of admins run PsExec.

## Usage

Python 3.10+, standard library only.

```bash
python -m triage \
  --evtx samples/evtx_export.csv \
  --prefetch samples/prefetch_export.csv \
  --evtx-tz America/Chicago \
  --csv timeline.csv --md timeline.md
```

`--evtx-tz` only applies to EVTX timestamps that have no offset. `--start`/`--end` scope the window, `--tagged-only` drops the noise for a first pass. Every row keeps a `source_ref` (file:line) so you can go back to the raw export.

Column formats are in [docs/input-formats.md](docs/input-formats.md).

## Sample

The data in `samples/` is made up: an external brute force that lands an RDP session, then recon, a new local admin, PsExec, 7z staging, rclone out, log cleared. Trimmed down, the output looks like this:

```
2026-03-14T07:01:02Z   evtx      Failed logon for svc_backup from 203.0.113.45      brute-force:T1110
2026-03-14T07:03:12Z   evtx      RDP logon for svc_backup from 203.0.113.45         rdp-logon:T1021.001
2026-03-14T07:05:40Z*  evtx      cmd.exe /c whoami /all                             discovery
2026-03-14T07:09:00Z   evtx      User account created: helpdesk_tmp                 persistence:T1136.001
2026-03-14T07:12:00Z   evtx      Service installed: PSEXESVC                        persistence:T1543.003
2026-03-14T07:18:11Z   prefetch  7Z.EXE executed                                    archive:T1560.001
2026-03-14T07:31:05Z   prefetch  RCLONE.EXE executed (run count 2)                  exfil-tool:T1567.002
2026-03-14T07:48:55Z   evtx      Security audit log was cleared                     defense-evasion:T1070.001
```

`*` = timezone was assumed. Full output in [docs/sample_timeline.md](docs/sample_timeline.md).

## Things to know

- Prefetch is off on a lot of servers, only keeps the last 8 runs, and LastRun lands about 10 seconds after the process actually started. No Prefetch file doesn't mean it didn't run.
- `--evtx-tz` is one zone for the whole export. If you have hosts in different zones, run them separately.
- It reads CSV exports, not raw `.evtx`. Export first with whatever you normally use.
- The failed-logon burst logic groups by source IP, so a distributed spray won't trip it.
- Everything is loaded into memory. Fine for one host, not for a fleet.

Tests: `pip install pytest && python -m pytest`

MIT license.
