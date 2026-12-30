/** Settings area (/configure/*): scoring, ticketing, ownership, governance and access. */
import { Navigate, Route } from "react-router-dom";
import { SubnavPanel, type Area } from "../../shell/area";
import { ousSlice, registerExceptionSource, usersSlice } from "../../data/core";
import { contactsSlice, emailTemplatesSlice } from "../../data/governance";
import { exceptionsSlice } from "../../data/remediation";
import "./settings.css";
import { OwnershipPage } from "./OwnershipPage";
import { NotificationsPage } from "./NotificationsPage";
import { NotificationCenterPage } from "./NotificationCenterPage";
import { EmailLogPage } from "./EmailLogPage";
import { AdvisorySourcesPage, IntelFeedsPage } from "./IntelFeedsPage";
import { liveDataSlice } from "../../live/sync";
import { LiveJiraPage, LiveNodeTypesPage, LiveRiskPage, LiveSlaPage, LiveSopPage, LiveTemplateFieldsPage, LiveUnifiedPage, LiveUsersPage } from "../../live/SettingsPages";


// Approved, unexpired risk exceptions discount the risk score (core reads them through this source).
registerExceptionSource({ get: () => exceptionsSlice.get(), subscribe: (fn) => exceptionsSlice.subscribe(fn) });

import { ContactTypesPage, ContactsPage } from "./ContactsPage";
import { EmailTemplatesPage } from "./EmailTemplatesPage";

function SettingsSubnav() {
  const unowned = ousSlice.useSelect((l) => l.filter((o) => !o.ownerEmail).length);
  const users = usersSlice.useSelect((l) => l.length);
  const contacts = contactsSlice.useSelect((l) => l.length);
  const liveSop = liveDataSlice.useSelect((d) => d.sop?.filter((r) => r.is_active).length ?? 0);
  const sop = liveSop;
  const tpl = emailTemplatesSlice.useSelect((l) => l.length);
  const liveNew = liveDataSlice.useSelect((d) => d.telecom?.inventory.filter((r) => r.match === "none" && r.rule_weight === null).length ?? 0);
  const newTypes = liveNew;
  return (
    <SubnavPanel title="Settings" groups={[
      { label: "Vulnerability management", items: [
        { label: "Risk configuration", to: "/configure/risk", icon: "sliders" },
        { label: "Jira status mapping", to: "/configure/jira", icon: "ticket" },
        { label: "SLA policy", to: "/configure/sla", icon: "clock" },
        { label: "SOP rules", to: "/configure/sop-rules", icon: "list", count: sop },
        { label: "Unified rules", to: "/configure/unified-rules", icon: "layers" },
        { label: "Node types", to: "/configure/node-types", icon: "server", count: newTypes ? `${newTypes} ${"unmatched"}` : undefined },
        { label: "Prioritization sources", to: "/configure/intel-feeds", icon: "shield" },
        { label: "Advisory sources", to: "/configure/advisory-sources", icon: "file" },
      ] },
      { label: "Ownership", items: [
        { label: "Org units & alert workflows", to: "/configure/ownership", icon: "building", count: unowned ? `${unowned} unowned` : undefined },
        { label: "Contacts", to: "/configure/contacts", icon: "users", count: contacts },
        { label: "Contact types", to: "/configure/contact-types", icon: "bookmark" },
        { label: "Email templates", to: "/configure/email-templates", icon: "mail", count: tpl },
        { label: "Sent mail", to: "/configure/email-log", icon: "send" },
      ] },
      { label: "Data", items: [
        { label: "Template fields", to: "/configure/template-fields", icon: "table" },
      ] },
      { label: "Access", items: [
        { label: "Users & roles", to: "/configure/users", icon: "user", count: users },
        { label: "Notification rules", to: "/configure/notifications", icon: "bell" },
        { label: "Notification center", to: "/configure/notification-center", icon: "message" },
      ] },
    ]} />
  );
}

export const area: Area = {
  id: "settings",
  subnavPrefixes: ["/configure"],
  Subnav: SettingsSubnav,
  routes: (
    <>
      <Route path="/configure" element={<Navigate to="/configure/risk" replace />} />
      <Route path="/configure/risk" element={<LiveRiskPage />} />
      <Route path="/configure/jira" element={<LiveJiraPage />} />
      <Route path="/configure/ownership" element={<OwnershipPage />} />
      <Route path="/configure/users" element={<LiveUsersPage />} />
      <Route path="/configure/sla" element={<LiveSlaPage />} />
      <Route path="/configure/notifications" element={<NotificationsPage />} />
      <Route path="/configure/sop-rules" element={<LiveSopPage />} />
      <Route path="/configure/unified-rules" element={<LiveUnifiedPage />} />
      <Route path="/configure/node-criticality" element={<Navigate to="/configure/node-types" replace />} />
      <Route path="/configure/notification-center" element={<NotificationCenterPage />} />
      <Route path="/configure/email-log" element={<EmailLogPage />} />
      <Route path="/configure/node-types" element={<LiveNodeTypesPage />} />
      <Route path="/configure/intel-feeds" element={<IntelFeedsPage />} />
      <Route path="/configure/advisory-sources" element={<AdvisorySourcesPage />} />
      <Route path="/configure/template-fields" element={<LiveTemplateFieldsPage />} />
      <Route path="/configure/contacts" element={<ContactsPage />} />
      <Route path="/configure/contact-types" element={<ContactTypesPage />} />
      <Route path="/configure/email-templates" element={<EmailTemplatesPage />} />
      <Route path="/configure/*" element={<Navigate to="/configure/risk" replace />} />
    </>
  ),
};
