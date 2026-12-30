import { Link } from "react-router-dom";
import { PageHeader } from "../../ui/kit";
import { ImportPanel } from "../../live/ImportPanel";







const UPLOAD_SUB = "Inventories (CSV / Excel) enrich the hosts of a line of business: map the template fields (IP, Domain name, Node type, Node name, OEM, MSP, OS / software version) to your columns; the rest of the sheet is not imported. Scans add vulnerabilities.";

/** Live mode: the shared upload flow (choose file, map the template fields, import with real progress). */
function LiveUploadsPage() {
  return (
    <div className="page iv-page">
      <PageHeader title="Uploads" crumbs={[{ label: "Network inventory", to: "/inventory" }]} />
      <ImportPanel defaultKind="inventory" title="Upload an asset inventory or a scan" sub={UPLOAD_SUB} />
      <div className="muted small" style={{ marginTop: 12 }}>Every import of a line of business is listed in its workspace, under Imports &amp; mapping; scans are also under <Link className="link" to="/vulnerabilities/imports">Scan imports</Link>.</div>
    </div>
  );
}

export function UploadsPage() {
  return <LiveUploadsPage />;
}


