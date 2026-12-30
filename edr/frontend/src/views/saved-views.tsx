"use client";
import * as React from "react";
import { useRouter } from "next/navigation";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Bookmark, ExternalLink, Share2, Star, Trash2 } from "lucide-react";
import { api } from "@/lib/api";
import { fmtDt, fmtRel } from "@/lib/format";
import { Badge, Button, Callout, Card, Empty, Loading, PageHeader, SearchInput, Segmented, useConfirm } from "@/components/ui";
import { SimpleTable, type Column } from "@/components/data-table";
import { openView, useViews } from "@/components/saved-views";
import { useCanEdit } from "@/components/use-can-edit";

/** Every saved view the user can open: their own (any page) and the ones others shared. */
export default function SavedViews() {
  const router = useRouter();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const { mirror, admin } = useCanEdit();
  const { data, error, refetch } = useViews();
  const [who, setWho] = React.useState<"all" | "mine" | "shared">("all");
  const [q, setQ] = React.useState("");
  if (!data) return <Loading error={error} retry={() => refetch()} />;
  const rows = (data.rows as any[]).filter((v) => (who === "all" || (who === "mine" ? v.mine : !v.mine))
    && (!q || `${v.name} ${v.page} ${v.query} ${v.owner_name}`.toLowerCase().includes(q.toLowerCase())));
  const save = async (v: any, patch: Record<string, any>) => {
    try {
      await api("/api/views/save", { method: "POST", body: { id: v.id, page: v.page, name: v.name, query: v.query, columns: v.columns,
        shared: v.shared, is_default: v.is_default, ...patch } });
      qc.invalidateQueries({ queryKey: ["views"] });
    } catch (e: any) { toast.error(e.message); }
  };
  const remove = async (v: any) => {
    if (!(await confirm({ title: "Delete view", body: <>Delete “{v.name}”{v.shared ? " — everyone it is shared with loses it too" : ""}?</>, ok: "Delete", danger: true }))) return;
    try {
      await api("/api/views/delete", { method: "POST", body: { id: v.id } });
      toast.success("Deleted");
      qc.invalidateQueries({ queryKey: ["views"] });
    } catch (e: any) { toast.error(e.message); }
  };
  const cols: Column[] = [
    { key: "name", label: "View", render: (v) => (
      <button className="text-left" onClick={() => openView(v, router)}>
        <div className="flex items-center gap-1.5 font-semibold text-accent-fg hover:underline">{v.name}{v.is_default && <Star className="size-3 fill-current text-warn" />}</div>
        <div className="font-mono text-[11.5px] text-muted">{v.page}</div>
      </button>) },
    { key: "query", label: "Filters", wrap: true, render: (v) => v.query
      ? <div className="flex flex-wrap gap-1">{v.query.split("&").map((f: string) => <code key={f} className="rounded bg-surface-2 px-1.5 py-0.5 text-[11px]">{decodeURIComponent(f.replace(/\+/g, " "))}</code>)}</div>
      : <span className="text-muted">none</span> },
    { key: "columns", label: "Columns", render: (v) => v.columns && Object.keys(v.columns).length ? <Badge tone="info">layout saved</Badge> : <span className="text-muted">–</span> },
    { key: "owner", label: "Owner", render: (v) => v.mine ? <Badge tone="neutral">you</Badge> : <span>{v.owner_name || v.owner}</span> },
    { key: "shared", label: "Shared", render: (v) => v.shared ? <Badge tone="good"><Share2 className="size-3" /> everyone</Badge> : <span className="text-muted">private</span> },
    { key: "updated_at", label: "Updated", render: (v) => <span title={fmtDt(v.updated_at)}>{fmtRel(v.updated_at)}</span> },
    { key: "actions", label: "", render: (v) => (
      <div className="flex justify-end gap-1">
        <Button size="sm" variant="ghost" title="Open" onClick={() => openView(v, router)}><ExternalLink /></Button>
        {v.mine && !mirror && <Button size="sm" variant="ghost" title={v.shared ? "Stop sharing" : "Share with everyone"} onClick={() => save(v, { shared: !v.shared })}><Share2 /></Button>}
        {v.mine && !mirror && <Button size="sm" variant="ghost" title={v.is_default ? "No longer open by default" : "Open by default on its page"} onClick={() => save(v, { is_default: !v.is_default })}><Star /></Button>}
        {(v.mine || admin) && !mirror && <Button size="sm" variant="ghost" title="Delete" onClick={() => remove(v)}><Trash2 /></Button>}
      </div>) },
  ];
  return (
    <div>
      <PageHeader title="Saved views"
        sub="Filters and column layouts saved from any table page with the Views button in the top bar. Share a view to give everyone who signs in the same starting point; a default view opens when you open its page without filters." />
      {mirror && <Callout tone="info" className="mb-4">Read-only copy: views saved on the main console appear here after the next push.</Callout>}
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <Segmented value={who} onChange={setWho} options={[["all", "All"], ["mine", "Mine"], ["shared", "Shared by others"]]} />
        <SearchInput value={q} onChange={setQ} placeholder="Search views…" className="w-64" />
      </div>
      <Card>
        {rows.length ? <SimpleTable rows={rows} columns={cols} />
          : <Empty icon={<Bookmark className="size-5" />}>{data.rows.length ? "No views match" : "No saved views yet — open a table page, set its filters and press Views → Save current view."}</Empty>}
      </Card>
    </div>
  );
}
