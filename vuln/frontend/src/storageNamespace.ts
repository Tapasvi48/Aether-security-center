/**
 * Behind the one-port gateway the four Security Center modules share one origin (http://<vm>:8080), so they share
 * one localStorage and sessionStorage. Every key this console stores is kept under "vuln:" so it can neither read nor
 * overwrite another module's keys. Installed first (src/main.tsx), before any module reads storage, it covers every
 * getItem / setItem / removeItem in this page (one place, instead of each caller).
 *
 * Keys stored before the move (the console's own names: tsuvm.*, vp.*, vm_token) are read once from the old name,
 * copied under the new one and removed, so a signed-in session, settings and table layouts carry over.
 * clear() removes only this console's keys.
 */
export const STORAGE_NS = "vuln:";
const LEGACY = /^(tsuvm\.|vp\.|vm_token$)/;

type Patched = Storage & { __vulnNs?: true };

export function installStorageNamespace(): void {
  if (typeof Storage === "undefined") return;
  const proto = Storage.prototype as Patched;
  if (proto.__vulnNs) return;
  const get = proto.getItem;
  const set = proto.setItem;
  const remove = proto.removeItem;
  const key = proto.key;
  const ns = (k: string) => (String(k).startsWith(STORAGE_NS) ? String(k) : STORAGE_NS + String(k));

  proto.getItem = function (this: Storage, k: string): string | null {
    const v = get.call(this, ns(k));
    if (v !== null || !LEGACY.test(String(k))) return v;
    const old = get.call(this, String(k));
    if (old !== null) {
      try { set.call(this, ns(k), old); remove.call(this, String(k)); } catch { /* quota: keep reading the old key */ }
    }
    return old;
  };
  proto.setItem = function (this: Storage, k: string, v: string): void {
    set.call(this, ns(k), v);
  };
  proto.removeItem = function (this: Storage, k: string): void {
    remove.call(this, ns(k));
    if (LEGACY.test(String(k))) remove.call(this, String(k));
  };
  proto.clear = function (this: Storage): void {
    const mine: string[] = [];
    for (let i = 0; i < this.length; i++) {
      const name = key.call(this, i);
      if (name && (name.startsWith(STORAGE_NS) || LEGACY.test(name))) mine.push(name);
    }
    mine.forEach((name) => remove.call(this, name));
  };
  proto.__vulnNs = true;
}

installStorageNamespace();
