"""Aether Portal: one sign-in page and app picker for the consoles on one VM (Aether EASM, VulnManagement), with
user profiles, a portal role (admin | user) and a role per console, and an audit log.

Run:   python -m easm.portal                 (port PORTAL_PORT, default 8700; database PORTAL_DB_PATH)
       python -m easm.portal --new-secret    (prints a 64-hex secret for PORTAL_EASM_SECRET / PORTAL_VULN_SECRET)
       python -m easm.portal --reset-admin <user>   (break-glass: new one-time password, printed)

Standalone on purpose: stdlib + fastapi + uvicorn only; it never imports easm.db, easm.auth or easm.server."""
