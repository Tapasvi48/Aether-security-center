"use client";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";

/** Who is signed in (/api/auth/me) and whether they may change data: an admin on the main console (not a viewer, not the
 *  read-only VM copy). The server refuses the write anyway; this only hides buttons that would fail. */
export function useCanEdit() {
  const me = useQuery({ queryKey: ["auth-me"], queryFn: () => api<any>("/api/auth/me"), staleTime: 300_000, retry: false });
  const d = me.data;
  const mirror = d?.console_role === "mirror";
  return { me: d, loaded: !!d, mirror, admin: d?.role === "admin", canEdit: !!d && d.role === "admin" && !mirror };
}
