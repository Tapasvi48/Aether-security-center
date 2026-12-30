# Aether Security Center documentation

Start here, in this order:

| # | Document | Read it when |
|---|---|---|
| 1 | [install-single-vm.md](install-single-vm.md) | **installing on one VM (the default)**: one port; `sc.py quick` on the laptop, `sc.py load` + `sc.py up` on the VM, first sign-in, checking the sync, upgrades, HTTPS option, modes |
| 2 | [install-multi-vm.md](install-multi-vm.md) | **installing on two, three or more VMs**, each with its own port; moving from one VM to several later; HTTPS between VMs |
| 3 | [architecture.md](architecture.md) | you want the picture: the module registry, the topology, the gateway on each VM, one sign-in for every module, sync and modes, networks, trust boundaries |
| 4 | [install-laptop.md](install-laptop.md) | setting up the laptop itself: Windows + WSL2 + Docker Desktop from zero, or plain Linux; older laptop data |
| 5 | [install-vm.md](install-vm.md) | preparing a VM (offline Docker, clock, firewall), what `sc.py up` does there, each module on a VM, earlier installs |
| 6 | [rbac.md](rbac.md) | creating users, module access and roles, break-glass sign-in |
| 7 | [sync.md](sync.md) | what travels from the laptop to each VM, what stays, when, and how to check it |
| 8 | [adding-a-module.md](adding-a-module.md) | adding a new module: the contract, the four files in `deploy/modules/<id>/`, the hello-module example |
| 9 | [external-connections.md](external-connections.md) | what each module connects to outside its machine, firewall lists, and the switches that turn connections off |
| 10 | [upgrades.md](upgrades.md) | new versions on the laptop and the VMs, backups, rollback, rotating secrets |
| 11 | [troubleshooting.md](troubleshooting.md) | something does not work: symptom -> cause -> fix |
| 12 | [reference-env.md](reference-env.md) | every environment variable of every compose file, with its default; which `.env` keys `sc.py` owns |

Older material: [legacy-edr-automate-README.md](legacy-edr-automate-README.md) is the README of the earlier
EDR-automate repository, kept for reference (its paths are the old ones).

## The one helper: scripts/sc.py

```
Laptop (repository folder)                                VM (bundle folder or ~/aether-sc/<vm>/, no internet)
  python3 scripts/sc.py quick --vm A [--port 8080] \        python3 sc.py load
        [--build] [--scheme https] [--no-laptop]            python3 sc.py up [--replace-env]
  python3 scripts/sc.py quick --vm A:8080=portal,easm \     python3 sc.py status
        --vm B:8080=vuln,edr [--build]                      python3 sc.py logs [service]
  python3 scripts/sc.py doctor                              python3 sc.py mode [module|all] [sync|normal]
  python3 scripts/sc.py modules                             python3 sc.py down
  python3 scripts/sc.py setup --vm ... [--vm ...] \         python3 sc.py doctor
        [--tag T] [--rotate]      (no --vm: reuse deploy/topology.json)
  python3 scripts/sc.py build [module|all]
  python3 scripts/sc.py up laptop [--build]
  python3 scripts/sc.py status | logs | down laptop
  python3 scripts/sc.py bundle [all|single|<vm>] [--build]
  python3 scripts/sc.py sync check|push|status|on|off [module]
```

`quick` = `setup` + the images + one bundle per VM (`bundle all`) + `up laptop`. `--vm HOST` alone = one VM with
every module (`vm-single`); several `--vm HOST[:PORT]=modules` = several VMs (`vm1`, `vm2`, ... in the order given;
`portal` marks the VM with the sign-in page). The old flags `--single-vm` and `--easm-vm/--vuln-vm/--edr-vm` still work.
`python3 scripts/sc.py <command> --help` lists the options of each command.

## Product documentation

Each product keeps its own detailed docs in its folder:

| Product | Docs |
|---|---|
| Aether EASM (`easm/`) | `easm/README.md`; `easm/docs/` (scanning, scan pipeline, tool audit, `vm-mirror.md`, `portal.md`, `laptop-scanner.md`, SSO, deployment) |
| VulnManagement (`vuln/`) | `vuln/docs/` (`architecture.md`, `offline-vm.md`, `sync.md`, `integrations.md`, prioritization notes) |
| Aether Prism, the EDR asset console (`edr/`) | `edr/docs/README.md`, `deployment.md`, `security-center.md`, `soc-operations.md` |
| Sign-in portal (`portal/`) | the docstrings of `portal/app.py`, `portal/registry.py`, `portal/store.py`, `portal/ticket.py`; [rbac.md](rbac.md) |
| Example module (`examples/hello-module/`) | its `README.md`; [adding-a-module.md](adding-a-module.md) |

Some product documents were written before the merge and still name the older repositories, compose files
(`docker-compose.vm.yml`, `make-offline-bundle.sh`) and folder layouts. For deployment, the documents in this `docs/`
folder and `scripts/sc.py` are the current way.
