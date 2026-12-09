// Mirrors the d3x_core / api Pydantic models (JSON wire format).

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const STAGES = [
  "ingest",
  "extract",
  "manifest",
  "static_scan",
  "llm_manifest",
  "llm_code",
  "report",
] as const;
export type Stage = (typeof STAGES)[number];

export type JobStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type ComponentType = "activity" | "activity-alias" | "service" | "receiver" | "provider";
export type FindingSource = "static" | "llm";

export interface IntentFilter {
  actions: string[];
  categories: string[];
  schemes: string[];
  hosts: string[];
  paths: string[];
  mime_types: string[];
  auto_verify: boolean;
  priority: number | null;
  is_deep_link: boolean;
  is_launcher: boolean;
}

export interface AppComponent {
  name: string;
  type: ComponentType;
  exported: boolean;
  exported_explicit: boolean;
  enabled: boolean;
  permission: string | null;
  read_permission: string | null;
  write_permission: string | null;
  authorities: string[];
  grant_uri_permissions: boolean;
  task_affinity: string | null;
  launch_mode: string | null;
  target_activity: string | null;
  process: string | null;
  intent_filters: IntentFilter[];
}

export interface Permission {
  name: string;
  protection_level: string | null;
  dangerous: boolean;
  declared: boolean;
  max_sdk: number | null;
}

export interface AppPackage {
  package_name: string;
  file_name: string;
  sha256: string;
  size_bytes: number;
  version_name: string | null;
  version_code: string | null;
  min_sdk: number | null;
  target_sdk: number | null;
  compile_sdk: number | null;
  debuggable: boolean;
  allow_backup: boolean | null;
  uses_cleartext_traffic: boolean | null;
  network_security_config: string | null;
  test_only: boolean;
  application_class: string | null;
  components: AppComponent[];
  uses_permissions: Permission[];
  declared_permissions: Permission[];
  native_libs: string[];
  split_apks: string[];
}

export interface Finding {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  category: string;
  description: string;
  recommendation: string;
  source: FindingSource;
  component: string | null;
  file: string | null;
  line: number | null;
  evidence: string | null;
  cwe: string | null;
  masvs: string | null;
  confidence: number;
  model: string | null;
  ai_verdict: AIVerdict | null;
  ai_note: string | null;
  trace: TraceStep[];
}

export interface TraceStep {
  line: number;
  code: string;
  note: string;
  file: string | null;
}

export type AIVerdict = "confirmed" | "false_positive" | "uncertain";

export type GraphNodeKind = "actor" | "entry" | "component" | "app";

export interface GraphNode {
  id: string;
  kind: GraphNodeKind;
  label: string;
  subtitle: string | null;
  severity: Severity | null;
  data: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string | null;
  dangerous: boolean;
}

export interface AttackSurfaceGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface AnalysisOptions {
  decompile: boolean;
  use_llm: boolean;
  include_libraries: boolean;
  max_code_files: number | null;
}

export interface Job {
  id: string;
  file_name: string;
  status: JobStatus;
  stage: Stage | null;
  progress: number;
  error: string | null;
  package_name: string | null;
  finding_counts: Partial<Record<Severity, number>>;
  options: AnalysisOptions;
  created_at: string;
  updated_at: string;
}

export interface AnalysisReport {
  job_id: string;
  package: AppPackage;
  findings: Finding[];
  graph: AttackSurfaceGraph;
  pocs: ComponentPoc[];
  summary: string | null;
  models_used: Record<string, string>;
  duration_s: number;
  warnings: string[];
  generated_at: string;
  counts: Record<Severity, number>;
  risk_score: number;
}

export interface IntentExtra {
  key: string;
  type: string;
  value: string | null;
}

export interface ComponentPoc {
  component: string;
  type: ComponentType;
  permission: string | null;
  guarded: boolean;
  extras: IntentExtra[];
  commands: { label: string; command: string }[];
  kotlin: string;
  notes: string[];
}

export type EventType = "stage" | "log" | "progress" | "finding" | "package" | "llm_token" | "done" | "error";

export interface ProgressEvent {
  seq: number;
  job_id: string;
  type: EventType;
  stage: Stage | null;
  message: string;
  progress: number | null;
  level: "info" | "warn" | "error";
  data: Record<string, unknown>;
  ts: string;
}

export interface SourceFile {
  path: string;
  content: string;
  language: string;
  truncated: boolean;
}

export interface Health {
  status: "ok";
  version: string;
  tools: Record<string, string | null>;
  llm_enabled: boolean;
  active_provider: ProviderKind;
}

// -- LLM ---------------------------------------------------------------------------------

export const PROVIDER_KINDS = ["ollama", "lmstudio", "deepseek", "anthropic", "openai", "openrouter", "custom"] as const;
export type ProviderKind = (typeof PROVIDER_KINDS)[number];

export const ANALYSIS_TASKS = ["manifest_triage", "code_review", "summary"] as const;
export type AnalysisTask = (typeof ANALYSIS_TASKS)[number];

export interface ProviderCatalogItem {
  kind: ProviderKind;
  label: string;
  description: string;
  default_base_url: string;
  default_model: string;
  suggested_models: string[];
  requires_api_key: boolean;
  local: boolean;
}

export interface ProviderProfile {
  api_key_set: boolean;
  api_key_hint: string | null;
  base_url: string | null;
  default_model: string;
  temperature: number;
  max_tokens: number;
  timeout_s: number;
}

export interface TaskRoute {
  enabled: boolean;
  provider: ProviderKind | null;
  model: string | null;
  temperature: number | null;
}

export interface LLMSettings {
  enabled: boolean;
  active_provider: ProviderKind;
  profiles: Record<ProviderKind, ProviderProfile>;
  routing: Record<AnalysisTask, TaskRoute>;
  max_code_files: number;
  max_concurrency: number;
}

export interface ProviderProfileUpdate {
  api_key?: string | null;
  base_url?: string | null;
  default_model?: string | null;
  temperature?: number | null;
  max_tokens?: number | null;
  timeout_s?: number | null;
}

export interface LLMSettingsUpdate {
  enabled?: boolean;
  active_provider?: ProviderKind;
  profiles?: Partial<Record<ProviderKind, ProviderProfileUpdate>>;
  routing?: Partial<Record<AnalysisTask, TaskRoute>>;
  max_code_files?: number;
  max_concurrency?: number;
}

export interface ProviderTestResult {
  ok: boolean;
  provider: ProviderKind;
  model: string;
  latency_ms: number | null;
  detail: string | null;
  models: string[];
}

export type ChangeKind = "added" | "removed" | "changed";

export interface VersionInfo {
  job_id: string;
  package_name: string;
  file_name: string;
  sha256: string;
  version_name: string | null;
  version_code: string | null;
  target_sdk: number | null;
  risk_score: number;
  counts: Record<Severity, number>;
}

export interface FieldChange {
  field: string;
  before: string | null;
  after: string | null;
  worse: boolean;
}

export interface ComponentChange {
  name: string;
  type: ComponentType;
  change: ChangeKind;
  exported_before: boolean;
  exported_after: boolean;
  reachable: boolean;
  details: string[];
  worse: boolean;
}

export interface PermissionChange {
  name: string;
  change: ChangeKind;
  dangerous: boolean;
  declared: boolean;
  details: string[];
}

export interface ReportDiff {
  base: VersionInfo;
  head: VersionInfo;
  same_package: boolean;
  downgrade: boolean;
  settings: FieldChange[];
  components: ComponentChange[];
  permissions: PermissionChange[];
  deep_links_added: string[];
  deep_links_removed: string[];
  native_libs_added: string[];
  native_libs_removed: string[];
  findings: { change: ChangeKind; finding: Finding }[];
  unchanged_findings: number;
  ai_findings_ignored: number;
  risk_delta: number;
}
