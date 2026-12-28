import type { ProviderKeys } from "./keys";
import type {
  AttackMatrix,
  AttackTechniqueDetail,
  BehaviourReport,
  ClassificationResult,
  RelationsReport,
  Report,
  ServiceStatus,
} from "./types";

/** An error carrying the status and message the API returned. */
export class ApiError extends Error {
  readonly status: number;
  readonly provider: string | null;

  constructor(message: string, status: number, provider: string | null = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.provider = provider;
  }

  /** Whether this failure is an exhausted provider rate limit. */
  get isQuota(): boolean {
    return this.status === 429;
  }

  /** Whether the indicator is simply unknown to the provider. */
  get isNotFound(): boolean {
    return this.status === 404;
  }

  /** Whether the lookup needs a valid provider key from the caller. */
  get isKeyProblem(): boolean {
    return this.status === 401;
  }
}

async function request<T>(
  path: string,
  params?: Record<string, string>,
  headers?: Record<string, string>,
): Promise<T> {
  const query = params ? `?${new URLSearchParams(params)}` : "";
  const response = await send(`${path}${query}`, { headers });
  return (await response.json()) as T;
}

async function send(path: string, init: RequestInit): Promise<Response> {
  let response: Response;

  try {
    response = await fetch(`/api${path}`, init);
  } catch {
    throw new ApiError("Cannot reach the IoC Hunter API. Is the backend running?", 0);
  }

  if (response.ok) return response;

  let detail = `Request failed with status ${response.status}.`;
  let provider: string | null = null;
  try {
    const body = await response.json();
    if (typeof body.detail === "string") detail = body.detail;
    if (typeof body.provider === "string") provider = body.provider;
  } catch {
    /* the body was not JSON; the default message stands */
  }

  throw new ApiError(detail, response.status, provider);
}

function keyHeaders(keys: ProviderKeys): Record<string, string> {
  const headers: Record<string, string> = {};
  if (keys.virustotal) headers["X-VirusTotal-Key"] = keys.virustotal;
  if (keys.abuseipdb) headers["X-AbuseIPDB-Key"] = keys.abuseipdb;
  return headers;
}

/** Report how the service interprets `indicator`, without querying any provider. */
export function classify(indicator: string): Promise<ClassificationResult> {
  return request<ClassificationResult>("/classify", { indicator });
}

/** Fetch the threat intelligence report for `indicator`. */
export function lookup(indicator: string, keys: ProviderKeys): Promise<Report> {
  return request<Report>("/lookup", { indicator }, keyHeaders(keys));
}

/** Fetch sandbox behaviour and ATT&CK coverage for the file `indicator`. */
export function behaviour(indicator: string, keys: ProviderKeys): Promise<BehaviourReport> {
  return request<BehaviourReport>("/behaviour", { indicator }, keyHeaders(keys));
}

/** Fetch indicators connected to `indicator`. */
export function relations(indicator: string, keys: ProviderKeys): Promise<RelationsReport> {
  return request<RelationsReport>("/relations", { indicator }, keyHeaders(keys));
}

/** Fetch service version and provider availability. */
export function status(): Promise<ServiceStatus> {
  return request<ServiceStatus>("/health");
}

/** Fetch `reports` as a CSV file, one row per indicator. */
export async function exportCsv(reports: Report[]): Promise<Blob> {
  const response = await send("/export.csv", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(reports),
  });
  return response.blob();
}

/** Fetch the ATT&CK matrix, optionally narrowed by text and platform. */
export function attackMatrix(query = "", platform = ""): Promise<AttackMatrix> {
  const params: Record<string, string> = {};
  if (query) params.q = query;
  if (platform) params.platform = platform;
  return request<AttackMatrix>("/attack/matrix", params);
}

/** Fetch one ATT&CK technique with its sub-techniques and parent. */
export function attackTechnique(id: string): Promise<AttackTechniqueDetail> {
  return request<AttackTechniqueDetail>(`/attack/techniques/${encodeURIComponent(id)}`);
}

/** The URL that downloads the whole ATT&CK catalogue as CSV. */
export const attackExportUrl = "/api/attack/export.csv";
