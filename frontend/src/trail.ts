import { readJson, writeJson } from "./storage";
import type { Report } from "./types";

const STORAGE_KEY = "ioc_hunter_trail";
const MAX_ENTRIES = 50;

/** Return the lookups made in this browser tab, most recent first. */
export function loadTrail(): Report[] {
  return readJson<Report[]>("session", STORAGE_KEY) ?? [];
}

/** Hold `entries` for as long as this browser tab stays open. */
export function saveTrail(entries: Report[]): void {
  writeJson("session", STORAGE_KEY, entries.length ? entries : null);
}

/** Return `entries` led by `report`, with one entry per indicator. */
export function withReport(entries: Report[], report: Report): Report[] {
  const others = entries.filter((entry) => entry.indicator !== report.indicator);
  return [report, ...others].slice(0, MAX_ENTRIES);
}
