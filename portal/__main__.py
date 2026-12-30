"""`python -m portal` serves the Aether Security Center sign-in portal; see portal/__init__.py for the options."""
import argparse
import secrets
import sys


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m portal",
                                 description="Aether Security Center: one sign-in for every registered module (built-in: Aether EASM, VulnManagement, Aether Prism)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--new-secret", action="store_true",
                   help="print a new 64-hex secret and exit (run it once per module: PORTAL_EASM_SECRET, PORTAL_VULN_SECRET, "
                        "PORTAL_EDR_SECRET; never reuse one secret for two modules)")
    g.add_argument("--reset-admin", metavar="USER",
                   help="break-glass: give USER a new one-time password (printed), enable it and make it a portal admin")
    g.add_argument("--list-modules", action="store_true",
                   help="check the module registry (SC_MODULES_FILE, default /etc/aether/modules.json) and list the "
                        "modules the portal would offer; exits 1 if an entry was skipped")
    args = ap.parse_args(argv)
    if args.list_modules:
        from . import registry
        problems = []
        mods, source = registry.load(logger=problems.append)
        for p in problems:
            if not p.startswith("modules from "):
                print(f"problem: {p}", file=sys.stderr)
        print(f"modules ({'built-in list' if source == 'built-in' else source}):")
        for m in mods:
            print(f"  {m['id']:<16} {m['name']}  env PORTAL_{m['env']}_*  base {m['path']}  roles {', '.join(m['roles'][1:])}")
        return 1 if any(not p.startswith("modules from ") for p in problems) else 0
    if args.new_secret:
        print(secrets.token_hex(32))
        return 0
    if args.reset_admin:
        from .store import Store
        st = Store().init()
        try:
            password, created = st.break_glass(args.reset_admin)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        finally:
            st.close()
        bar = "=" * 72
        print(f"{bar}\n  Aether Security Center: {'created' if created else 'reset'} admin '{args.reset_admin}'\n"
              f"  One-time password: {password}\n  Sign in and choose a new password. This is shown only once.\n{bar}")
        return 0
    from .app import serve
    serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
