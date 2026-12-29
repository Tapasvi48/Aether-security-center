# Analyst attendance (`/attendance/`)

SOC analysts mark what they are doing, so the board, SOC operations, Analyst workload and the allocation of new detections
all agree on who can take work. Backend: `app/attendance.py` (on top of the Splunk SOC roster, table `splunk_analysts`,
in `app/splunk_ops.py`). Works fully offline; nothing is called outside the console.

## Statuses

| Key (API / SOAR) | Shown as | Gets new detections |
|---|---|---|
| `available` | Active | yes (if below max load) |
| `busy` | Busy (incident) | no |
| `break` | On break | no |
| `meeting` | In meeting | no |
| `training` | Training | no |
| `leave` | On leave | no |
| `offline` | Off shift | no |

The first four are the roster's original values and keep their meaning, so existing data and SOAR integrations keep
working. The API also accepts `active`, `on_break`, `in_meeting`, `on_leave`, `off_shift`, `lunch`, `incident`.

## What the page shows

- **My status**: one button per status, an optional note, and an optional end ("until"): 15 min, 30 min, 1 h or a
  time of day. **Plan leave** takes a from–to date range.
- **Counts**: active now (and how many can take work), busy, on break, in meeting, training, on leave, off shift, total.
- **Live board**: a card per analyst with their shift, status colour, how long they've been in it, the note, the end time
  (amber/red ring when overdue), open detections against max load, whether allocation can pick them (and why not), and
  a bar of today's statuses. Admins can change anyone's status from the card and link the card to a sign-in.
- **Timeline**: one bar per analyst for any day (the SOC's local day).
- **History**: every change with from, to, duration, planned until, note, who set it and how (self, admin, roster,
  auto-return, planned-leave). Filters: days, analyst, status. Server-side paged.
- **Daily summary**: per analyst per day, first and last time on duty (Active or Busy), working time (Active + Busy), and
  Active, Busy, Break, Meeting and Training time, plus a leave flag.
- **Planned leave**: current and upcoming leave, with cancel.
- **Excel**: history and daily summary for the filtered range (two sheets), through the app's usual export.
- The board refreshes every 30 seconds.

SOC operations (Splunk → SOC operations) and Analyst workload show the same status badge; the roster table's status
picker offers all seven statuses.

## End times, auto-return and leave

- With an "until", the status goes back to **Active** on its own when the time passes. The change is back-dated to the
  exact time, so history and the summary stay accurate. Leave goes back to **Off shift** instead, so nobody is handed
  work at midnight. No scheduler is needed: it's applied before any read, write or allocation.
- Setting `attendance_on_expiry=overdue` (PUT `/api/attendance/settings` `{"on_expiry": "overdue"}`) keeps the status
  and marks it **overdue** instead. Overdue analysts are still not allocated.
- **Planned leave** (dates) shows as On leave from local midnight of the first day through the last day. Leave added for
  today applies at once. Overlapping leave for the same person is refused. Cancelling applied leave sets Off shift.
- **Days** use the SOC's time zone. Set `attendance_tz_offset_min` (minutes east of UTC; default 330 = IST, or env
  `ATTENDANCE_TZ_OFFSET_MIN`) with PUT `/api/attendance/settings` `{"tz_offset_min": 330}`. Times are shown in the
  browser's own time zone.

## Who may set what

| Console mode | Own status | Anyone's status / leave, link sign-ins |
|---|---|---|
| Open (no sign-in) | pick "I am…" on the page | everyone |
| Basic auth (break-glass admin) | when linked | yes |
| Portal **admin** | when linked | yes |
| Portal **viewer** | only when linked to a roster entry (`POST /api/attendance/me`) | no (read-only) |
| Read-only VM mirror | no | no (every write refused; no auto-return writes) |

A roster entry is **linked** when its `login` equals the portal user name or email, or when the roster email equals the
signed-in email. Admins set the login with the link icon on a card (`PUT /api/attendance/analysts/{id}/login`).
`/api/attendance/me` is the one write a viewer may make (`auth.VIEWER_POST_OK`), and it only changes the caller's own
entry.

## Allocation

SOAR (`POST /api/soar/allocate`) and console allocation (`POST /api/splunk/allocate`, `{incident, urgency,
analyst_id?}`) pick the least-loaded **Active** analyst with spare capacity. Both answers list everyone skipped and why
(for example `On break until 15:30`, `In meeting until 16:00`, `On leave through 2026-12-31`, `At capacity (5/5)`,
`Off shift`). Asking for a named analyst who isn't Active returns 409 with the reason. `GET /api/soar/analysts` adds
`status_label`, `status_until`, `allocatable` and `not_allocatable_reason`; `available_capacity` stays 0 unless Active.

## API

| Method | Path | |
|---|---|---|
| GET | `/api/attendance/board` | me, counts, analysts with today's bars |
| GET | `/api/attendance/timeline?day=` | one day's bars |
| GET | `/api/attendance/history?from&to&analyst_id&status&page&size` | log, paged |
| GET | `/api/attendance/summary?from&to&analyst_id` | per analyst per day |
| GET | `/api/attendance/leave[?all=1]` | planned leave |
| GET | `/api/attendance/export?from&to&analyst_id&status` | Excel (history + daily summary) |
| POST | `/api/attendance/me` | `{status, note, until \| minutes \| until_date}`, `{leave: {from, to, note}}` or `{cancel_leave: id}` |
| PUT | `/api/attendance/analysts/{id}/status` | admin: `{status, note, until \| minutes \| until_date}` |
| POST / DELETE | `/api/attendance/leave`, `/api/attendance/leave/{id}` | admin: plan / cancel leave |
| PUT | `/api/attendance/analysts/{id}/login` | admin: link to a sign-in |
| GET / PUT | `/api/attendance/settings` | `tz_offset_min`, `on_expiry` |

`until` takes an ISO time, or `HH:MM` in the SOC's local time (the next such time). `minutes` is counted from now.
`until_date` runs to the end of that local day. All of them must be in the future and at most 120 days away.

Tables: `attendance_log` (one row per status; `ended_at` NULL = current), `attendance_leave`. Columns added to
`splunk_analysts`: `status_until`, `status_by`, `login`.

## Sample data

`DEMO=1` adds three analysts to the five-person roster (8 in all), linked to their emails. It also adds about a day and
a half of status history relative to the current time: shifts, tea and lunch breaks (some auto-returned), stand-ups,
incident work, one analyst in training, one in a meeting, one on break, one off shift, one on planned leave today. Leave
is also planned in the coming weeks.
