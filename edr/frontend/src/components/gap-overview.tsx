"use client";
// Overview strip: the coverage gap work queue's counts (no sensor / stale / reduced functionality, open / acknowledged /
// exception, expired exceptions), each linking to the queue with that filter. Hidden when there is no inventory.
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, ListTodo } from "lucide-react";
import { api } from "@/lib/api";
import { fmtN } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Card } from "./ui";

export function GapOverview({ className }: { className?: string }) {
  const { data: s } = useQuery({ queryKey: ["gaps-summary", {}], queryFn: () => api<any>("/api/gaps/summary"), staleTime: 60_000, retry: false });
  if (!s || !s.by_lob?.length) return null;
  const items: [string, number, string, string][] = [
    ["no EDR sensor", s.by_kind.no_sensor, "/gap-queue/?kind=no_sensor", "text-crit-fg"],
    ["stale sensor", s.by_kind.stale, "/gap-queue/?kind=stale", "text-warn-fg"],
    ["reduced functionality", s.by_kind.rfm, "/gap-queue/?kind=rfm", "text-violet-fg"],
    ["internet exposed", s.exposed, "/gap-queue/?exposed=1", "text-crit-fg"],
    ["open", s.by_status.open, "/gap-queue/?status=open", ""],
    ["acknowledged", s.by_status.acknowledged, "/gap-queue/?status=acknowledged", ""],
    ["exceptions", s.by_status.exception, "/gap-queue/?status=exception", ""],
    ["exceptions expired", s.expired_exceptions, "/gap-queue/?status=expired", s.expired_exceptions ? "text-crit-fg" : ""],
  ];
  return (
    <Card className={cn("mt-4", className)}>
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 px-4 py-3">
        <Link href="/gap-queue/" className="flex items-center gap-2 text-[13px] font-semibold hover:text-accent-fg">
          <ListTodo className="size-4 text-muted" /> Gap work queue <span className="tabular text-[18px]">{fmtN(s.active)}</span>
          <span className="text-[12px] font-normal text-muted">active</span>
        </Link>
        {items.map(([label, n, href, cls]) => (
          <Link key={label} href={href} className="text-[12.5px] text-fg-2 hover:text-fg">
            <b className={cn("tabular", cls)}>{fmtN(n || 0)}</b> {label}
          </Link>
        ))}
        <Link href="/gap-queue/" className="ml-auto flex items-center gap-1 text-[12.5px] text-accent-fg hover:underline">Open queue <ArrowRight className="size-3.5" /></Link>
      </div>
    </Card>
  );
}
