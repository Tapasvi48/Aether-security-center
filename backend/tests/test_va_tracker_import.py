"""The VA tracker sheet format: one row per node and vulnerability, with the node's inventory
details beside it and a CVE column that is often blank. CVEs are read from the vulnerability
name (then synopsis, references, description); the node name identifies the host; node type,
OEM, MSP, domain and OS fill the asset where no inventory has; extra node columns become asset
attributes usable in dedup rules and filters; rows the sheet marks Closed are not imported as
open findings."""

import io

from openpyxl import Workbook

from app.ingestion.nessus_csv_parser import check_mapping, extract_cves, guess_mapping, parse_nessus_xlsx_file
from app.models.host_asset import HostAsset
from app.models.finding import RawFinding

from tests.test_import_flow import _upload_scan, env  # noqa: F401 - the env fixture

HEADERS = [
    "S.No.", "LOB", "Vulnerability Status", "NEW/ CARRY-FORWARDED/ RE-OPEN", "IP ADDRESS", "SOLUTION AVAILABILITY",
    "MS BUCKET", "MS REMARKS", "VA BUCKET", "VA REMARKS", "Solution Owner", "Action Plan", "ACTION PLAN", "NODE NAME",
    "DOMAIN NAME", "SUB-DOMAIN NAME", "DOMAIN BY VA", "Domain Owner", "Node Type", "MSP", "VULNERABILITY NAME",
    "SEVERITY", "PROTOCOL", "PORT", "CORE/CII/CTI", "CIRCLE", "HARDWARE MAKE/OEM", "APPLICATION NAME", "HARDWARE MODEL",
    "NODE APPLICATION SOFTWARE RELEASE VERSION", "OS NAME", "OS VERSION", "SYNOPSIS", "DESCRIPTION", "STEPSTOREMEDIATE",
    "PLUGINOUTPUT", "SEEALSO", "CVE", "CLOSURE OWNER", "STATUS", "CLOSURE DATE", "AGEING DATE", "AGEING (IN DAYS)",
    "SOD Number", "SOD START DATE", "SOD END DATE", "SOD STATUS", "SOD OWNERS", "Q1-2026", "Q2-2026", "Q3-2026",
    "ESCALATED TO", "ESCALATION DATE",
]


def _row(sno, status, ip, node, name, sev, cve="", node_type="MME", oem="Nokia", desc="", see_also="", circle="Delhi"):
    values = {
        "S.No.": sno, "LOB": "Packet Core", "Vulnerability Status": status, "NEW/ CARRY-FORWARDED/ RE-OPEN": "NEW",
        "IP ADDRESS": ip, "NODE NAME": node, "DOMAIN NAME": "Core", "SUB-DOMAIN NAME": "EPC", "Node Type": node_type,
        "MSP": "Acme Services", "VULNERABILITY NAME": name, "SEVERITY": sev, "PROTOCOL": "tcp", "PORT": "22",
        "CORE/CII/CTI": "CII", "CIRCLE": circle, "HARDWARE MAKE/OEM": oem, "HARDWARE MODEL": "AirFrame",
        "OS NAME": "RHEL", "OS VERSION": "8.6", "SYNOPSIS": "", "DESCRIPTION": desc, "STEPSTOREMEDIATE": "Upgrade",
        "SEEALSO": see_also, "CVE": cve, "AGEING DATE": "2026-10-01", "Action Plan": "patch", "ACTION PLAN": "Q1",
    }
    return [values.get(h, "") for h in HEADERS]


ROWS = [
    _row(1, "Open", "10.1.0.1", "MME01", "OpenSSH < 9.6 Terrapin (CVE-2023-48795)", "High"),
    _row(2, "Open", "10.1.0.1", "MME01", "Apache Log4j RCE", "Critical", desc="Affected by cve 2021 44228 and CVE–2021–45046."),
    _row(3, "Open", "10.1.0.2", "SGW01", "TLS 1.0 enabled", "Medium", cve="NA", node_type="SGW", oem="Ericsson"),
    _row(4, "Closed", "10.1.0.2", "SGW01", "OpenSSH < 9.6 Terrapin (CVE-2023-48795)", "High", node_type="SGW"),
    _row(5, "Open", "10.1.0.3", "pgw01.core.example", "Weak ciphers", "Low", cve="CVE-2015-2808, CVE-2013-2566",
         node_type="PGW", see_also="https://example.net/CVE-2099-0001"),
]


def _xlsx() -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "VA Tracker"
    ws.append(HEADERS)
    for r in ROWS:
        ws.append(r)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def test_extract_cves_reads_the_forms_people_type():
    assert extract_cves("OpenSSH (CVE-2023-48795)") == ["CVE-2023-48795"]
    assert extract_cves("cve 2021 44228, CVE–2021–45046; CVE-2021-44228") == ["CVE-2021-44228", "CVE-2021-45046"]
    assert extract_cves("NA") == [] and extract_cves(None) == [] and extract_cves("MS17-010") == []


def test_tracker_headers_are_recognised():
    mapping = guess_mapping(HEADERS)
    fields = {v: k for k, v in mapping.items()}
    assert fields["host"] == "IP ADDRESS" and fields["node_name"] == "NODE NAME"
    assert fields["plugin_name"] == "VULNERABILITY NAME" and fields["severity_num"] == "SEVERITY"
    assert fields["vuln_status"] == "Vulnerability Status" and fields["solution"] == "STEPSTOREMEDIATE"
    assert fields["node_type"] == "Node Type" and fields["oem"] == "HARDWARE MAKE/OEM" and fields["msp"] == "MSP"
    assert fields["domain_name"] == "DOMAIN NAME" and fields["first_discovered"] == "AGEING DATE"
    _, problems = check_mapping(HEADERS, None)
    assert problems == []


def test_parse_derives_cves_and_skips_closed_rows(tmp_path):
    path = tmp_path / "tracker.xlsx"
    path.write_bytes(_xlsx())
    stats: dict = {}
    rows = list(parse_nessus_xlsx_file(str(path), stats=stats))
    assert len(rows) == 4 and stats["closed_rows"] == 1
    by_name = {r.plugin_name: r for r in rows}
    assert by_name["OpenSSH < 9.6 Terrapin (CVE-2023-48795)"].cve_list == ["CVE-2023-48795"]
    assert by_name["OpenSSH < 9.6 Terrapin (CVE-2023-48795)"].raw_row["cve_source"] == "plugin_name"
    assert by_name["Apache Log4j RCE"].cve_list == ["CVE-2021-44228", "CVE-2021-45046"]
    assert by_name["TLS 1.0 enabled"].cve_list == []  # "NA" is not a CVE
    assert by_name["Weak ciphers"].cve_list == ["CVE-2015-2808", "CVE-2013-2566"]  # the column wins
    mme = by_name["Apache Log4j RCE"]
    assert mme.netbios_name == "MME01" and mme.host_ip == "10.1.0.1"
    assert by_name["Weak ciphers"].host_fqdn == "pgw01.core.example"
    attrs = mme.raw_row["host_attributes"]
    assert attrs["node_type"] == "MME" and attrs["oem"] == "Nokia" and attrs["domain_name"] == "Core"
    assert attrs["extra"]["CIRCLE"] == "Delhi" and attrs["extra"]["CORE/CII/CTI"] == "CII"
    # Both action plan columns survive, under their own headers.
    cols = mme.raw_row["source_columns"]
    assert cols["Action Plan"] == "patch" and cols["ACTION PLAN (2)"] == "Q1"


def test_tracker_upload_fills_assets_without_overriding_inventory(client, db, env):  # noqa: F811
    lob = env["lob"]
    # An inventory already describes SGW01: the sheet must not overwrite it.
    db.add(HostAsset(host_key="packet core|sgw01", netbios_name="SGW01", host_ip="10.1.0.2", lob="Packet Core",
                     node_type="SGW-INV", oem="Inventory OEM", custom_fields={"oem": "Inventory OEM"}))
    db.commit()
    r = _upload_scan(client, lob, "tracker.xlsx", _xlsx())
    assert r.status_code == 200, r.text
    scan = client.get(f"/api/scans/{r.json()['id']}").json()
    assert scan["status"] == "complete", scan
    db.expire_all()
    hosts = {h.netbios_name or h.host_fqdn: h for h in db.query(HostAsset).filter(HostAsset.lob == "Packet Core")}
    assert set(hosts) == {"MME01", "SGW01", "pgw01.core.example"}
    mme = hosts["MME01"]
    assert mme.node_type == "MME" and mme.oem == "Nokia" and mme.support_org == "Acme Services"
    assert mme.custom_fields["domain_name"] == "Core" and mme.custom_fields["node_name"] == "MME01"
    assert mme.software_version == "8.6" and mme.inventory_attributes["CIRCLE"] == "Delhi"
    sgw = hosts["SGW01"]
    assert sgw.node_type == "SGW-INV" and sgw.oem == "Inventory OEM"
    # The closed row was not imported; the CVE came from the name.
    names = [f.plugin_name for f in db.query(RawFinding).all()]
    assert len(names) == 4
    vulns = client.get("/api/vulnerabilities", params={"lob": "Packet Core"}).json()["items"]
    ssh = next(v for v in vulns if v["vulnerability_name"].startswith("OpenSSH"))
    assert ssh["cve_list"] == ["CVE-2023-48795"]
    assert "host_attributes" not in (db.query(RawFinding).first().raw_row or {})
