import type {
  AnalysisReport,
  Health,
  Job,
  LLMSettings,
  LLMSettingsUpdate,
  ProviderCatalogItem,
  ProviderKind,
  ProviderTestResult,
  ReportDiff,
  SourceFile,
} from "./types";

export const DEFAULT_API_BASE = process.env.NEXT_PUBLIC_D3X_API_URL ?? "http://localhost:8000";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly detail?: string | null,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export interface ApiConfig {
  baseUrl: string;
  token?: string;
}

async function parseError(res: Response): Promise<ApiError> {
  let code = `http_${res.status}`;
  let message = res.statusText || "Request failed";
  let detail: string | null = null;
  try {
    const body = (await res.json()) as { error?: string; message?: string; detail?: unknown };
    if (body.error) code = body.error;
    if (body.message) message = body.message;
    else if (typeof body.detail === "string") message = body.detail;
    else if (Array.isArray(body.detail)) message = body.detail.map((d: { msg?: string }) => d.msg).join("; ");
    if (typeof body.detail === "string" && body.message) detail = body.detail;
  } catch {
    /* non-JSON error body */
  }
  return new ApiError(res.status, code, message, detail);
}

export function createApiClient({ baseUrl, token }: ApiConfig) {
  const root = `${baseUrl.replace(/\/+$/, "")}/api/v1`;
  const authHeaders: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};

  async function request<T>(path: string, init: RequestInit = {}, as: "json" | "text" = "json"): Promise<T> {
    let res: Response;
    try {
      res = await fetch(`${root}${path}`, {
        ...init,
        headers: { ...authHeaders, ...(init.body && !(init.body instanceof FormData) ? { "Content-Type": "application/json" } : {}), ...init.headers },
        cache: "no-store",
      });
    } catch {
      throw new ApiError(0, "network_error", `Cannot reach d3x API at ${baseUrl}`);
    }
    if (!res.ok) throw await parseError(res);
    if (res.status === 204) return undefined as T;
    return (as === "json" ? res.json() : res.text()) as Promise<T>;
  }

  return {
    root,
    health: () => request<Health>("/health"),
    listJobs: () => request<Job[]>("/jobs"),
    getJob: (id: string) => request<Job>(`/jobs/${id}`),
    cancelJob: (id: string) => request<Job>(`/jobs/${id}/cancel`, { method: "POST" }),
    deleteJob: (id: string) => request<void>(`/jobs/${id}`, { method: "DELETE" }),
    getReport: (id: string) => request<AnalysisReport>(`/jobs/${id}/report`),
    getManifest: (id: string) => request<string>(`/jobs/${id}/manifest`, {}, "text"),
    getPocScript: (id: string) => request<string>(`/jobs/${id}/poc.sh`, {}, "text"),
    getDiff: (id: string, baseId: string) => request<ReportDiff>(`/jobs/${id}/diff/${baseId}`),
    getSource: (id: string, path: string) =>
      request<SourceFile>(`/jobs/${id}/source?path=${encodeURIComponent(path)}`),
    providers: () => request<ProviderCatalogItem[]>("/llm/providers"),
    getLLMSettings: () => request<LLMSettings>("/llm/settings"),
    updateLLMSettings: (body: LLMSettingsUpdate) =>
      request<LLMSettings>("/llm/settings", { method: "PUT", body: JSON.stringify(body) }),
    testProvider: (body: { provider: ProviderKind; model?: string; api_key?: string; base_url?: string }) =>
      request<ProviderTestResult>("/llm/test", { method: "POST", body: JSON.stringify(body) }),
    eventsUrl: (id: string, after = 0) => {
      const params = new URLSearchParams();
      if (after) params.set("after", String(after));
      if (token) params.set("token", token); // EventSource cannot send headers
      const qs = params.toString();
      return `${root}/jobs/${id}/events${qs ? `?${qs}` : ""}`;
    },

    /** Upload via XHR to surface byte-level progress (fetch has no upload progress). */
    upload(
      file: File,
      options: { decompile: boolean; use_llm: boolean; include_libraries: boolean },
      onProgress?: (fraction: number) => void,
      signal?: AbortSignal,
    ): Promise<{ job: Job }> {
      return new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        const form = new FormData();
        form.append("file", file, file.name);
        form.append("decompile", String(options.decompile));
        form.append("use_llm", String(options.use_llm));
        form.append("include_libraries", String(options.include_libraries));
        xhr.open("POST", `${root}/upload`);
        if (token) xhr.setRequestHeader("Authorization", `Bearer ${token}`);
        xhr.upload.onprogress = (e) => e.lengthComputable && onProgress?.(e.loaded / e.total);
        xhr.onload = () => {
          let body: Record<string, unknown> = {};
          try {
            body = JSON.parse(xhr.responseText) as Record<string, unknown>;
          } catch {
            /* ignore */
          }
          if (xhr.status >= 200 && xhr.status < 300) resolve(body as unknown as { job: Job });
          else
            reject(
              new ApiError(
                xhr.status,
                String(body.error ?? `http_${xhr.status}`),
                String(body.message ?? body.detail ?? "Upload failed"),
              ),
            );
        };
        xhr.onerror = () => reject(new ApiError(0, "network_error", `Cannot reach d3x API at ${baseUrl}`));
        xhr.onabort = () => reject(new ApiError(0, "aborted", "Upload cancelled"));
        signal?.addEventListener("abort", () => xhr.abort());
        xhr.send(form);
      });
    },
  };
}

export type ApiClient = ReturnType<typeof createApiClient>;
