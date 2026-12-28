import { readJson, writeJson } from "./storage";

export interface ProviderKeys {
  virustotal: string;
  abuseipdb: string;
}

export interface SavedKeys {
  keys: ProviderKeys;
  /** Whether the keys outlive the current browser tab. */
  remembered: boolean;
}

const STORAGE_KEY = "ioc_hunter_keys";

export const NO_KEYS: SavedKeys = { keys: { virustotal: "", abuseipdb: "" }, remembered: false };

/** Return the keys this browser holds, or empty ones when it holds none. */
export function loadKeys(): SavedKeys {
  const session = readJson<ProviderKeys>("session", STORAGE_KEY);
  if (session) return { keys: session, remembered: false };
  const local = readJson<ProviderKeys>("local", STORAGE_KEY);
  return local ? { keys: local, remembered: true } : NO_KEYS;
}

/** Hold the keys in this browser, replacing any earlier ones. */
export function saveKeys({ keys, remembered }: SavedKeys): void {
  const empty = !keys.virustotal && !keys.abuseipdb;
  writeJson("session", STORAGE_KEY, empty || remembered ? null : keys);
  writeJson("local", STORAGE_KEY, empty || !remembered ? null : keys);
}
