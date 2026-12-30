# Scan capacity: how many scans run at once

From v25 a scan never gets "queue is full". Every scan that cannot start right away waits in the **scan queue** and
starts the moment a scan slot frees. Before v25 the console ran at most 3 scans; the 4th was refused, and refused seeds
waited for the next scheduler pass, which packed them all into one batch scan that ran alone.

## The pieces

| Piece | What it does | Setting (Settings API, `PUT /api/easm/settings`) |
|---|---|---|
| Scan pool | Scans that run at the same time in this console | `max_concurrent_scans` — `0` = auto (default): 2 per CPU, at most one per 0.6 GB of memory, 2–24. Any number 1–64 fixes it. |
| Scan queue | Scans waiting for a slot, oldest first. Survives a restart. A seed already waiting is not queued twice; a disabled or deleted seed leaves the queue | — (see it: `GET /api/easm/scan/queue`, Scan Console → Queued; remove one: `DELETE /api/easm/scan/queue/{id}` or "Remove from queue") |
| Packet ceiling | Packets per second that **all** scans together may send (masscan, nmap). This is the real limit on how fast many port sweeps finish | `scan_rate_pps` (default 1000), `fast_rate` |
| Heavy-tool cap | nmap / masscan / nuclei processes at once, all scans together | `max_tool_procs` — `0` = auto (default): 3 per CPU, 12–48 |
| Discovery sweeps | Port sweeps at once, all scans together; they share `fast_rate` (a sweep alone gets all of it) | `discovery_parallel` — default 4 |
| ZAP | ZAP JVMs at once | `zap_parallel` (default 2) |
| nuclei | nuclei runs at once | `nuclei_parallel` (default 4) |

An install that still had the old fixed values (3 scans, 12 tools, 1 sweep) moves to the new defaults once on upgrade.
A value you set yourself is kept.

The scheduler (repeat scans) now fills free slots: small due seeds are split over the free slots instead of being
packed into one batch scan, and what does not fit goes into the queue.

## Remote scanners (DMZ sensors)

Each remote scanner (`easm/agent.py`) runs `EASM_AGENT_SLOTS` scans at once (default `auto`: half the CPUs, 1–4,
at most 16). The slots share the sensor's packet ceiling and tool cap, so a sensor never sends more than one scan was
allowed to. Several sensors can pull from one console: a job for a seed that is not pinned to a scanner goes to
whichever online sensor has a free slot first. See [remote-scanners.md](remote-scanners.md).

## Sizing on a laptop (Docker Desktop, WSL)

* Docker Desktop gives its VM a share of the laptop's CPUs and memory (Settings → Resources). Auto sizing reads what
  the container sees, so a VM with 8 CPUs and 8 GB runs 13 scans at once; with 4 CPUs and 6 GB, 8.
* The packet ceiling is what bounds a big batch of port sweeps: a full 65,535-port TCP connect sweep of one host at
  1,000 packets/s takes about a minute, whatever the number of scans. If your laptop and link cope, raise
  `scan_rate_pps` and `fast_rate` together (e.g. 3000); lower `max_concurrent_scans` if the laptop gets sluggish.
