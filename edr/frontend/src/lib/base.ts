// Base path of the console (Aether Security Center gateway: every app lives under its own prefix on one port).
// Set at BUILD time: EDR_BASE_PATH (default "/edr"; "" or "/" = served at the root). next.config.ts passes it to Next's
// basePath (pages, <Link>, router.push, /_next assets) and here, for the URLs Next does not prefix by itself: fetch / XHR
// calls to /api, Excel downloads, window.open, plain <img src> of files in public/.
export const BASE: string = process.env.NEXT_PUBLIC_BASE_PATH || "";

/** "/api/x" -> "/edr/api/x". Leaves absolute URLs (http://, //host), relative paths and already-prefixed paths alone. */
export function withBase(path: string): string {
  if (!BASE || typeof path !== "string" || !path.startsWith("/") || path.startsWith("//")) return path;
  if (path === BASE || path.startsWith(BASE + "/") || path.startsWith(BASE + "?")) return path;
  return BASE + path;
}

// localStorage / sessionStorage keys are namespaced ("edr:<key>"): behind the gateway every console shares one origin.
// The inline script in app/layout.tsx copies this console's old un-prefixed keys once (see STORAGE_MIGRATE_SCRIPT).
export const STORE_PREFIX = "edr:";
export const skey = (k: string) => STORE_PREFIX + k;

type Area = "local" | "session";
function area(a: Area): Storage | null {
  try { return typeof window === "undefined" ? null : a === "local" ? window.localStorage : window.sessionStorage; } catch { return null; }
}
export const store = {
  get(k: string, a: Area = "local"): string | null { try { return area(a)?.getItem(skey(k)) ?? null; } catch { return null; } },
  set(k: string, v: string, a: Area = "local") { try { area(a)?.setItem(skey(k), v); } catch {} },
  remove(k: string, a: Area = "local") { try { area(a)?.removeItem(skey(k)); } catch {} },
};

// Runs first in <head> (before React): copies the keys this console used before namespacing to "edr:<key>" once, then
// applies the theme. Old keys are left in place (another console on the same origin may own a key with the same name).
export const STORAGE_MIGRATE_SCRIPT = `try{var L=localStorage,P=${JSON.stringify(STORE_PREFIX)};if(!L.getItem(P+'migrated')){var K=['theme','nav-hidden','nav-open','ai-chat-sid','uploader','attendance-me'];for(var i=0;i<L.length;i++){var k=L.key(i);if(k&&(k.indexOf('cols:')===0||k.indexOf('colorder:')===0))K.push(k)}for(var j=0;j<K.length;j++){var v=L.getItem(K[j]);if(v!==null&&L.getItem(P+K[j])===null)L.setItem(P+K[j],v)}L.setItem(P+'migrated','1')}}catch(e){}`
  + `try{var t=localStorage.getItem(${JSON.stringify(STORE_PREFIX + "theme")});var d=t?t==='dark':matchMedia('(prefers-color-scheme: dark)').matches;if(d)document.documentElement.classList.add('dark')}catch(e){}`;
