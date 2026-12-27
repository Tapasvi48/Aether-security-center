"""What counts as "new" on a host.

On a host's first scan every port and finding is new, so marking them says nothing. A port (or finding) is new only when
<<<<<<< HEAD
it first appeared after the first scan of that host had finished. That is the first full, successful scan (not a
passive look-up or a Nessus / OpenVAS run) covering the
=======
it first appeared after the first scan of that host had finished. That is the first full, successful scan covering the
>>>>>>> sw/overview
host that ended after the host was first seen: a scan that runs for hours, or one that was cancelled and run again,
still counts as the first scan. A host whose first scan has not finished yet has nothing new.

The functions return SQL for a query in which the hosts table is joined under the alias `h`."""


def end_sql(h="h"):
    """When this host's first scan finished (NULL while it has not)."""
    return f"""(SELECT MIN(fs.finished_at) FROM scans fs
                WHERE fs.status='ok' AND fs.finished_at>={h}.first_seen
<<<<<<< HEAD
                  AND COALESCE(fs.kind,'') NOT IN ('engine-retry','nessus','openvas','deep','passive')
=======
                  AND COALESCE(fs.kind,'') NOT IN ('engine-retry','nessus')
>>>>>>> sw/overview
                  AND (fs.target_id={h}.target_id OR (fs.target_id IS NULL AND (COALESCE(fs.target_ids,'') IN ('','[]')
                       OR EXISTS (SELECT 1 FROM json_each(fs.target_ids) j WHERE j.value={h}.target_id))))
                  AND (COALESCE(fs.asset_ips,'') IN ('','[]') OR fs.asset_ips LIKE '%"' || {h}.ip || '"%'))"""


def after_sql(col, h="h"):
    """True (1) when the timestamp `col` is later than the host's first scan, else 0. The plain comparison comes first:
    it settles most rows of a first scan without looking the scan up."""
    return f"COALESCE({col}>{h}.first_seen AND {col}>{end_sql(h)}, 0)"


def new_sql(alias, h="h"):
    """A port or finding row to mark NEW: not accepted into the baseline, and not from the host's first scan."""
    return f"({alias}.baselined=0 AND {after_sql(alias + '.first_seen', h)})"
