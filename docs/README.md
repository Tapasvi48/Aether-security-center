# Aether Security Center documentation

Start here, in this order:

| # | Document | Read it when |
|---|---|---|
| 1 | [install-single-vm.md](install-single-vm.md) | **installing (the default)**: one VM behind one port; `sc.py quick` on the laptop, `sc.py load` + `sc.py up` on the VM, first sign-in, checking the sync, upgrades, HTTPS option |
| 2 | [architecture.md](architecture.md) | you want the picture: the three products, the portal, the gateway, the laptop and the VM, ports, data flow, trust boundaries |
| 3 | [install-laptop.md](install-laptop.md) | setting up the laptop itself: Windows + WSL2 + Docker Desktop from zero, or plain Linux; older laptop data |
| 4 | [rbac.md](rbac.md) | creating users, module access and roles, break-glass sign-in |
| 5 | [sync.md](sync.md) | what travels from the laptop to the VM, what stays, when, and how to check it |
| 6 | [external-connections.md](external-connections.md) | what each module connects to outside its machine, firewall lists, and the switches that turn connections off |
| 7 | [upgrades.md](upgrades.md) | new versions on the laptop and the VM, backups, rollback, rotating secrets |
| 8 | [troubleshooting.md](troubleshooting.md) | something does not work: symptom -> cause -> fix |
| 9 | [reference-env.md](reference-env.md) | every environment variable of every compose file, with its default |
| 10 | [install-vm.md](install-vm.md) | later: one VM per module (three VMs, each with its own ports) |

Older material: [legacy-edr-automate-README.md](legacy-edr-automate-README.md) is the README of the earlier
EDR-automate repository, kept for reference (its paths are the old ones).

## The one helper: scripts/sc.py

```
Laptop (repository folder)                              VM (bundle folder, no internet)
  python3 scripts/sc.py quick --vm A [--port 8080] \      python3 sc.py load
        [--build] [--scheme https] [--no-laptop]          python3 sc.py up [--replace-env]
  python3 scripts/sc.py doctor                            python3 sc.py status
  python3 scripts/sc.py setup --single-vm A [--port P]    python3 sc.py logs [service]
  python3 scripts/sc.py setup --easm-vm A --vuln-vm B \   python3 sc.py down
        --edr-vm C        (three VMs, later)
        [--tag T] [--rotate]
  python3 scripts/sc.py build [easm|vuln|edr]
  python3 scripts/sc.py up laptop [--build]
  python3 scripts/sc.py status | logs | down laptop
  python3 scripts/sc.py bundle single|all|vm-easm|vm-vuln|vm-edr [--build]
  python3 scripts/sc.py sync check|push|status [easm|vuln|edr]
```

`quick` = `setup --single-vm` + every image + `bundle single` + `up laptop`.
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
