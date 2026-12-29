# Aether Security Center documentation

Start here, in this order:

| # | Document | Read it when |
|---|---|---|
| 1 | [architecture.md](architecture.md) | you want the picture: the three products, the portal, the laptop and the three VMs, ports, data flow, trust boundaries |
| 2 | [install-laptop.md](install-laptop.md) | setting up the laptop: Windows + WSL2 + Docker Desktop from zero, or plain Linux; `sc.py doctor / setup / build / up / bundle` |
| 3 | [install-vm.md](install-vm.md) | installing each offline VM from its bundle: Docker from offline media, firewall, `sc.py load / up`, first sign-in |
| 4 | [rbac.md](rbac.md) | creating users, module access and roles, break-glass sign-in, moving the portal |
| 5 | [sync.md](sync.md) | what travels from the laptop to each VM, what stays, when, and how to check it |
| 6 | [upgrades.md](upgrades.md) | new versions on the laptop and the VMs, backups, rollback, rotating secrets |
| 7 | [troubleshooting.md](troubleshooting.md) | something does not work: symptom -> cause -> fix |
| 8 | [reference-env.md](reference-env.md) | every environment variable of every compose file, with its default |

Older material: [legacy-edr-automate-README.md](legacy-edr-automate-README.md) is the README of the earlier
EDR-automate repository, kept for reference (its paths are the old ones).

## The one helper: scripts/sc.py

```
Laptop (repository folder)                          VM (bundle folder, no internet)
  python3 scripts/sc.py doctor                        python3 sc.py load
  python3 scripts/sc.py setup --easm-vm A \           python3 sc.py up [--replace-env]
        --vuln-vm B --edr-vm C [--tag T] [--rotate]   python3 sc.py status
  python3 scripts/sc.py build [easm|vuln|edr]         python3 sc.py logs [service]
  python3 scripts/sc.py up laptop [--build]           python3 sc.py down
  python3 scripts/sc.py status | logs | down laptop
  python3 scripts/sc.py bundle all|vm-easm|vm-vuln|vm-edr
  python3 scripts/sc.py sync check|push|status [easm|vuln|edr]
```

`python3 scripts/sc.py <command> --help` lists the options of each command.

## Product documentation

Each product keeps its own detailed docs in its folder:

| Product | Docs |
|---|---|
| Aether EASM (`easm/`) | `easm/README.md`; `easm/docs/` (scanning, scan pipeline, tool audit, `vm-mirror.md`, `portal.md`, `laptop-scanner.md`, SSO, deployment) |
| Vulnerability management (`vuln/`) | `vuln/docs/` (`architecture.md`, `offline-vm.md`, `sync.md`, `integrations.md`, prioritization notes) |
| EDR asset console (`edr/`) | `edr/docs/README.md`, `deployment.md`, `security-center.md`, `soc-operations.md` |
| Sign-in portal (`portal/`) | the docstrings of `portal/app.py`, `portal/store.py`, `portal/ticket.py`; [rbac.md](rbac.md) |

Some product documents were written before the merge and still name the older repositories, compose files
(`docker-compose.vm.yml`, `make-offline-bundle.sh`) and folder layouts. For deployment, the documents in this `docs/`
folder and `scripts/sc.py` are the current way.
