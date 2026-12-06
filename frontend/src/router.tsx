// A very small history router: the backend serves index.html for every UI path.
import { useSyncExternalStore, type AnchorHTMLAttributes, type MouseEvent } from "react";

const EVENT = "aisec:navigate";

export function navigate(to: string, replace = false): void {
  if (to === location.pathname + location.search) return;
  if (replace) history.replaceState(null, "", to);
  else history.pushState(null, "", to);
  window.dispatchEvent(new Event(EVENT));
  window.scrollTo(0, 0);
}

function subscribe(update: () => void): () => void {
  window.addEventListener("popstate", update);
  window.addEventListener(EVENT, update);
  return () => {
    window.removeEventListener("popstate", update);
    window.removeEventListener(EVENT, update);
  };
}
const snapshot = () => location.pathname + location.search;

/** The current path and query. useSyncExternalStore re-reads the URL after subscribing, so a
 * navigation made by a child's effect during the first render (a redirect) is never missed. */
export function useLocation(): { path: string; query: URLSearchParams } {
  useSyncExternalStore(subscribe, snapshot);
  return { path: location.pathname, query: new URLSearchParams(location.search) };
}

/** Replace one query parameter (keeps the others). */
export function setQuery(key: string, value: string | null): void {
  const params = new URLSearchParams(location.search);
  if (value) params.set(key, value);
  else params.delete(key);
  const qs = params.toString();
  navigate(location.pathname + (qs ? `?${qs}` : ""), true);
}

export function Link({ to, ...props }: AnchorHTMLAttributes<HTMLAnchorElement> & { to: string }) {
  const onClick = (e: MouseEvent<HTMLAnchorElement>) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    navigate(to);
  };
  return <a href={to} onClick={onClick} {...props} />;
}
