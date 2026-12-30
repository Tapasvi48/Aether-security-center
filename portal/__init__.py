"""Aether Security Center: one sign-in page and module picker for the consoles in the module registry (built-in: Aether
EASM, VulnManagement and Aether Prism; more through SC_MODULES_FILE, see portal/registry.py), with user profiles,
a portal role (admin | user), per-user module access with a role in each module, and an audit log.

Run (from the repository root, or anywhere the `portal` package is importable):
       python -m portal                      (port PORTAL_PORT, default 8700; database PORTAL_DB_PATH)
       python -m portal --new-secret         (prints a 64-hex secret for PORTAL_EASM_SECRET / _VULN_ / _EDR_)
       python -m portal --reset-admin <user> (break-glass: new one-time password, printed)
       python -m portal --list-modules       (check SC_MODULES_FILE and list the modules offered)

Standalone on purpose: stdlib + fastapi + uvicorn only; it never imports the consoles' code (easm, vuln, edr), so the
same package ships in all three images and can run on whichever VM you choose. See portal/app.py for the variables."""
