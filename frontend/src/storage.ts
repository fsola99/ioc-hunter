/** Return the JSON value held under `key`, or `null` when it is absent or unreadable. */
export function readJson<T>(area: "local" | "session", key: string): T | null {
  try {
    const raw = storageArea(area).getItem(key);
    return raw === null ? null : (JSON.parse(raw) as T);
  } catch {
    return null;
  }
}

/** Hold `value` under `key`, or discard the entry when `value` is `null`. */
export function writeJson(area: "local" | "session", key: string, value: unknown): void {
  try {
    if (value === null) storageArea(area).removeItem(key);
    else storageArea(area).setItem(key, JSON.stringify(value));
  } catch {
    /* storage is full or blocked; the value lives on in memory until the page closes */
  }
}

function storageArea(area: "local" | "session"): Storage {
  return area === "local" ? window.localStorage : window.sessionStorage;
}
