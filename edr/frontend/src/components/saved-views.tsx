"use client";
// Saved views: the current page's filters (its URL query: filters, sort, page size, tab) and, optionally, the column layout
// of its tables, saved under a name per user and optionally shared. Works on every page whose filters live in the URL
// (useUrlState), without changes to the page: the column layouts are the "cols:<table>" / "colorder:<table>" entries the
// page's tables read from local storage, noted below as they are read.
import * as React from "react";
import * as Pop from "@radix-ui/react-popover";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Bookmark, BookmarkPlus, Share2, Star, Trash2 } from "lucide-react";
import { api } from "@/lib/api";
import { STORE_PREFIX, store, withBase } from "@/lib/base";
import { cn } from "@/lib/utils";
import { Badge, Button, Checkbox, Field, Input, Modal } from "./ui";
import { useCanEdit } from "./use-can-edit";

/* ---- which column layouts does this page use? Note every cols: / colorder: key read, with the page it was read on. ---- */
const READS = new Map<string, Set<string>>();
const COL_KEY = new RegExp("^" + STORE_PREFIX.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "(cols|colorder):");
if (typeof window !== "undefined" && !(window as any).__edrViewReads) {
  (window as any).__edrViewReads = true;
  try {
    const orig = Storage.prototype.getItem;
    Storage.prototype.getItem = function (this: Storage, key: string) {
      try {
        if (this === window.localStorage && COL_KEY.test(key)) {
          const p = window.location.pathname;
          if (!READS.has(p)) READS.set(p, new Set());
          READS.get(p)!.add(key.slice(STORE_PREFIX.length));
        }
      } catch {}
      return orig.call(this, key);
    };
  } catch {}
}
function pageColumns(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of READS.get(window.location.pathname) || []) {
    const v = store.get(k);
    if (v) out[k] = v;
  }
  return out;
}

export const normPage = (p: string) => (p.endsWith("/") ? p : p + "/");

export function useViews(page?: string) {
  return useQuery({ queryKey: ["views", page || ""], queryFn: () => api<any>("/api/views", { params: page ? { page } : {} }), staleTime: 30_000, retry: false });
}

/** Open a saved view: restore its column layouts (then a full load, so the tables read them) or just its filters. */
export function openView(v: any, router: { push: (h: string) => void }) {
  const cols = v.columns || {};
  if (Object.keys(cols).length) {
    for (const [k, val] of Object.entries(cols)) store.set(k, String(val));
    window.location.assign(withBase(v.href));
  } else router.push(v.href);
}

/** Top-bar button: the views of the current page, open / save / share / delete. */
export function SavedViewsButton() {
  const pathname = normPage(usePathname() || "/");
  const sp = useSearchParams();
  const router = useRouter();
  const qc = useQueryClient();
  const { mirror, admin } = useCanEdit();
  const { data } = useViews(pathname);
  const [open, setOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const views: any[] = data?.rows || [];
  const query = sp.toString();
  const current = views.find((v) => (v.query || "") === query.split("&").filter((x) => x && !x.startsWith("page=")).join("&"));

  // a default view opens when the page is opened with no filters (once per page per browser session)
  React.useEffect(() => {
    if (query || !views.length) return;
    const d = views.find((v) => v.mine && v.is_default);
    const flag = `view-default:${pathname}`;
    if (d && d.query && !store.get(flag, "session")) {
      store.set(flag, "1", "session");
      openView(d, { push: (h) => router.replace(h) });
    }
  }, [views, query, pathname, router]);

  const remove = async (v: any) => {
    try {
      await api("/api/views/delete", { method: "POST", body: { id: v.id } });
      toast.success(`Deleted “${v.name}”`);
      qc.invalidateQueries({ queryKey: ["views"] });
    } catch (e: any) { toast.error(e.message); }
  };
  const mine = views.filter((v) => v.mine), shared = views.filter((v) => !v.mine);
  const Row = ({ v }: { v: any }) => (
    <div className={cn("group flex items-center gap-2 rounded-lg px-2 py-1.5 text-[13px] hover:bg-surface-2", current?.id === v.id && "bg-accent-soft")}>
      <button className="min-w-0 flex-1 text-left" onClick={() => { setOpen(false); openView(v, router); }}>
        <div className="flex items-center gap-1.5 truncate font-medium">
          {v.name}{v.is_default && <Star className="size-3 fill-current text-warn" />}{v.shared && <Share2 className="size-3 text-muted" />}
        </div>
        <div className="truncate text-[11px] text-muted">{v.mine ? (v.query || "no filters") : `by ${v.owner_name || v.owner}`}</div>
      </button>
      {(v.mine || admin) && !mirror && (
        <button title="Delete this view" onClick={() => remove(v)} className="rounded p-1 text-muted opacity-0 hover:bg-surface-3 hover:text-crit-fg group-hover:opacity-100">
          <Trash2 className="size-3.5" />
        </button>
      )}
    </div>
  );
  return (
    <>
      <Pop.Root open={open} onOpenChange={setOpen}>
        <Pop.Trigger asChild>
          <Button variant="ghost" size="sm" className="print:hidden" title="Saved views of this page">
            <Bookmark /><span className="hidden max-w-[140px] truncate xl:inline">{current ? current.name : "Views"}</span>
            {views.length > 0 && !current && <Badge tone="neutral" className="hidden xl:inline-flex">{views.length}</Badge>}
          </Button>
        </Pop.Trigger>
        <Pop.Portal>
          <Pop.Content align="end" sideOffset={6} className="z-50 w-[320px] rounded-xl border border-border bg-surface p-1.5 shadow-xl">
            <div className="px-2 pb-1 pt-1 text-[11px] font-semibold uppercase tracking-wide text-muted">My views</div>
            {mine.length ? mine.map((v) => <Row key={v.id} v={v} />) : <div className="px-2 pb-1 text-[12px] text-muted">None saved for this page yet.</div>}
            {shared.length > 0 && <>
              <div className="px-2 pb-1 pt-2 text-[11px] font-semibold uppercase tracking-wide text-muted">Shared with everyone</div>
              {shared.map((v) => <Row key={v.id} v={v} />)}
            </>}
            <div className="mt-1.5 flex items-center gap-2 border-t border-border px-1 pt-1.5">
              {!mirror && <Button size="sm" variant="soft" onClick={() => { setOpen(false); setSaving(true); }}><BookmarkPlus /> Save current view</Button>}
              <Link href="/saved-views/" onClick={() => setOpen(false)} className="ml-auto text-[12px] text-accent-fg hover:underline">All views</Link>
            </div>
            {mirror && <div className="px-2 pt-1 text-[11px] text-muted">Read-only copy: views are saved on the main console.</div>}
          </Pop.Content>
        </Pop.Portal>
      </Pop.Root>
      {saving && <SaveViewModal page={pathname} query={query} current={current} onClose={() => setSaving(false)} />}
    </>
  );
}

function SaveViewModal({ page, query, current, onClose }: { page: string; query: string; current?: any; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = React.useState(current?.mine ? current.name : "");
  const [shared, setShared] = React.useState(!!(current?.mine && current.shared));
  const [isDefault, setDefault] = React.useState(!!(current?.mine && current.is_default));
  const cols = React.useMemo(() => pageColumns(), []);
  const [withCols, setWithCols] = React.useState(Object.keys(cols).length > 0);
  const [busy, setBusy] = React.useState(false);
  const save = async () => {
    setBusy(true);
    try {
      const v = await api<any>("/api/views/save", { method: "POST", body: { page, name, query, shared, is_default: isDefault, columns: withCols ? cols : null } });
      toast.success(`Saved “${v.name}”${v.shared ? " (shared)" : ""}`);
      qc.invalidateQueries({ queryKey: ["views"] });
      onClose();
    } catch (e: any) { toast.error(e.message); } finally { setBusy(false); }
  };
  const filters = query.split("&").filter((x) => x && !x.startsWith("page="));
  return (
    <Modal open onOpenChange={(o) => !o && onClose()} title="Save this view"
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={!name.trim()} onClick={save}>Save</Button></>}>
      <div className="grid gap-3">
        <Field label="Name"><Input autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Retail — offline Linux"
          onKeyDown={(e) => e.key === "Enter" && name.trim() && save()} /></Field>
        <div className="rounded-lg border border-border bg-surface-2 px-3 py-2 text-[12px]">
          <div className="mb-1 font-medium text-fg-2">Filters saved</div>
          {filters.length ? <div className="flex flex-wrap gap-1">{filters.map((f) => <code key={f} className="rounded bg-surface px-1.5 py-0.5 text-[11.5px]">{decodeURIComponent(f.replace(/\+/g, " "))}</code>)}</div>
            : <span className="text-muted">None — the page as it opens by default.</span>}
        </div>
        <Checkbox checked={withCols} onChange={setWithCols} label={Object.keys(cols).length ? `Include the column layout (${Object.keys(cols).length} table setting${Object.keys(cols).length === 1 ? "" : "s"})` : "Include the column layout (none changed on this page)"} />
        <Checkbox checked={shared} onChange={setShared} label="Share with everyone who signs in to this console" />
        <Checkbox checked={isDefault} onChange={setDefault} label="Open this view when I open the page without filters" />
        {name.trim() && current?.mine && current.name.toLowerCase() === name.trim().toLowerCase() && <p className="text-[11.5px] text-muted">Updates your view “{current.name}”.</p>}
      </div>
    </Modal>
  );
}
