import { invoke } from "@tauri-apps/api/core";

export interface HistoryEntry {
  id: number;
  item_id: string | null;
  command: string;
  shell: string;
  ts: number;
}

export interface FrequentEntry {
  item_id: string | null;
  command: string;
  shell: string;
  count: number;
}

export interface SessionRow {
  id: number;
  shell: string;
  started_at: number;
  ended_at: number | null;
  exit_code: number | null;
}

export interface ToolAction {
  id: string;
  title: string;
  description: string;
  shell: "powershell" | "cmd" | "sh" | "any";
  steps: string[];
  mode?: "run" | "insert";
  confirm?: boolean;
}

export interface ToolManifest {
  id: string;
  name: string;
  developer: string;
  version: string;
  description: string;
  platforms: string[];
  kind: string;
  engine: string;
  dependencies: string[];
  sdkVersion: string | null;
  minAppVersion: string | null;
  permissions: string[];
  category?: string | null;
  signature: unknown;
  actions: ToolAction[];
}

export interface ToolInfo {
  id: string;
  name: string;
  developer: string;
  version: string;
  description: string;
  source: "builtin" | "local";
  enabled: boolean;
  installedAt: number;
  packageSha256: string | null;
  manifest: ToolManifest;
  signature: SigStatus;
  granted: string[];
}

export type SigStatus = "unsigned" | "untrusted" | "trusted" | "builtin";

export interface InstallOutcome {
  tool: ToolInfo;
  updatedFrom: string | null;
  warnings: string[];
}

export interface MarketConfig {
  repo: string;
  key: string;
  keyId: string;
}

export interface MarketEntry {
  id: string;
  name: string;
  developer: string;
  version: string;
  description: string;
  platforms: string[];
  permissions: string[];
  size: number;
  sha256: string;
  status: "draft" | "scanning" | "review" | "rejected" | "approved" | "suspended" | "revoked";
  reviewedAt?: string | null;
  notes?: string | null;
  rating?: { avg: number; count: number } | null;
}

export interface MarketItem extends MarketEntry {
  installedVersion: string | null;
  official: boolean;
  state: "install" | "update" | "installed" | "blocked" | "pending";
  blockedVersions: string[];
}

export interface MarketView {
  repo: string;
  keyId: string;
  name: string;
  updated: string;
  seq: number;
  items: MarketItem[];
  disabled: string[];
}

export interface LockOffer {
  payload: string;
  code: string;
  ip: string;
  port: number;
  secs: number;
  name: string;
  svg: string;
}

export interface FoundPc {
  name: string;
  addrs: string[];
}

export interface LockStatus {
  unlocked: boolean;
  phone: string;
  emergency: boolean;
}

export interface LockInfo {
  enabled: boolean;
  supported: boolean;
  status: LockStatus;
}

export interface AdsStatus {
  available: boolean;
  enabled: boolean;
  shownInWindow: number;
  cap: number;
  note: string;
}

export interface AdsCtx {
  moment: "task_done" | "section_change" | "pc_unlock";
  terminalActive: boolean;
  dialogOpen: boolean;
  commandRunning: boolean;
  sensitive: boolean;
}

export interface AdsDecision {
  allow: boolean;
  code: string;
  reason: string;
}

export interface Finding {
  permission: string;
  rule: string;
  action: string;
  step: string;
  severity: "info" | "warn" | "high";
}

export interface LabReport {
  toolId: string;
  version: string;
  generatedAt: number;
  risk: "low" | "medium" | "high";
  required: string[];
  declared: string[];
  undeclared: string[];
  findings: Finding[];
  notes: string[];
}

export interface SecurityInfo {
  signature: { status: SigStatus; keyId: string | null; signer: string | null };
  declared: string[];
  granted: string[];
  report: LabReport | null;
}

export interface RunPlan {
  toolId: string;
  actionId: string;
  title: string;
  shell: "powershell" | "cmd" | "sh" | "any";
  steps: string[];
  mode: "run" | "insert";
  cwd: string | null;
  needsConfirm: boolean;
  warnings: string[];
  risk: string;
  signature: SigStatus;
}

export interface TrustedKey {
  keyId: string;
  name: string;
  publicKey: string;
  addedAt: number;
}

export interface AuditRow {
  id: number;
  ts: number;
  kind: string;
  subject: string;
  detail: string;
}

export interface ToolLogRow {
  id: number;
  ts: number;
  level: string;
  message: string;
}

export interface ProjectInfo {
  id: string;
  name: string;
  version: string;
  hasManifest: boolean;
}

export interface TreeEntry {
  path: string;
  dir: boolean;
  size: number;
}

export interface Diag {
  severity: "error" | "warning";
  path: string;
  message: string;
  hint: string | null;
  line: number | null;
  column: number | null;
}

export interface ValidateReport {
  ok: boolean;
  errors: string[];
  warnings: string[];
  diagnostics: Diag[];
  report: LabReport | null;
}

export interface TextCheck {
  text: string;
  fixed: boolean;
  report: ValidateReport;
}

export interface BuildOutcome {
  fileName: string;
  path: string;
  fullPath: string;
  size: number;
  sha256: string;
  fileCount: number;
  data: string;
}

export interface TestStep {
  name: string;
  ok: boolean;
  detail: string;
}

export interface TestReport {
  ok: boolean;
  steps: TestStep[];
}

export interface RuntimeInfo {
  id: string;
  name: string;
  status: "available" | "planned";
  detail: string;
}

export interface Runtimes {
  adapters: RuntimeInfo[];
  hostTools: { name: string; version: string | null }[];
}

export interface WfRow {
  id: string;
  name: string;
  body: string;
  updatedAt: number;
}

export interface WfCheck {
  ok: boolean;
  id: string | null;
  name: string | null;
  diagnostics: Diag[];
  fixed: string | null;
}

export interface WfPlanStep {
  id: string;
  title: string;
  kind: string;
  shell: string;
  commands: string[];
  group: string | null;
}

export interface WfPlan {
  id: string;
  name: string;
  steps: WfPlanStep[];
  required: string[];
  granted: string[];
  missing: string[];
  warnings: string[];
}

export interface WfStepResult {
  id: string;
  title: string;
  status: "ok" | "failed" | "skipped" | "cancelled";
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  attempts: number;
  note: string;
}

export interface WfReport {
  workflowId: string;
  status: "ok" | "partial" | "failed" | "cancelled";
  steps: WfStepResult[];
}

export interface WfRunRow {
  id: number;
  workflowId: string;
  startedAt: number;
  finishedAt: number | null;
  status: string;
  report: string | null;
}

export interface WfEvent {
  runId: number;
  kind: "step_start" | "step_end" | "step_output" | "run_end";
  stepId: string;
  status: string;
  text: string;
}

export interface ConnStatus {
  fingerprint: string;
  name: string;
  listening: boolean;
  port: number | null;
  lan: boolean;
  localIp: string | null;
  pairingCode: string | null;
  pairingSecsLeft: number | null;
}

export interface PendingPair {
  id: number;
  name: string;
  fingerprint: string;
  sas: string;
}

export interface DeviceRow {
  fingerprint: string;
  name: string;
  publicKey: string;
  role: "controller" | "host";
  addedAt: number;
  lastSeen: number | null;
  lastAddr: string | null;
}

export interface RItem {
  item: string;
  title: string;
}

export interface RemoteRun {
  ok: boolean;
  status: string;
  output: string;
}

export interface ConnEvent {
  kind: string;
  id: number;
  text: string;
}

export interface AdminInfo {
  version: string;
  dataDir: string;
  toolsDir: string;
  studioDir: string;
  dbBytes: number;
  counts: [string, number][];
}

export const api = {
  connStatus: () => invoke<ConnStatus>("conn_status"),
  connListen: (enable: boolean, lan: boolean) => invoke<void>("conn_listen", { enable, lan }),
  connPairing: (enable: boolean) => invoke<string | null>("conn_pairing", { enable }),
  connPending: () => invoke<PendingPair[]>("conn_pending"),
  connDecide: (id: number, accept: boolean) => invoke<void>("conn_decide", { id, accept }),
  connDevices: () => invoke<DeviceRow[]>("conn_devices"),
  connUnpair: (fingerprint: string) => invoke<void>("conn_unpair", { fingerprint }),
  connCatalog: () => invoke<RItem[]>("conn_catalog"),
  connAllowGet: (fingerprint: string) => invoke<string[]>("conn_allow_get", { fingerprint }),
  connAllowSet: (fingerprint: string, items: string[]) =>
    invoke<void>("conn_allow_set", { fingerprint, items }),
  connPairStart: (addr: string, code: string) => invoke<number>("conn_pair_start", { addr, code }),
  connPairConfirm: (id: number, accept: boolean) => invoke<void>("conn_pair_confirm", { id, accept }),
  connRemoteList: (fingerprint: string, addr?: string) =>
    invoke<RItem[]>("conn_remote_list", { fingerprint, addr: addr ?? null }),
  connRemoteRun: (fingerprint: string, item: string, addr?: string) =>
    invoke<RemoteRun>("conn_remote_run", { fingerprint, item, addr: addr ?? null }),
  workflowList: () => invoke<WfRow[]>("workflow_list"),
  workflowCheck: (text: string) => invoke<WfCheck>("workflow_check", { text }),
  workflowSave: (text: string) => invoke<WfRow>("workflow_save", { text }),
  workflowDelete: (id: string) => invoke<void>("workflow_delete", { id }),
  workflowPlan: (id: string) => invoke<WfPlan>("workflow_plan", { id }),
  workflowGrantsSet: (id: string, permissions: string[]) =>
    invoke<void>("workflow_grants_set", { id, permissions }),
  workflowRun: (id: string) => invoke<number>("workflow_run", { id }),
  workflowStop: (runId: number) => invoke<void>("workflow_stop", { runId }),
  workflowRuns: (id: string, limit: number) => invoke<WfRunRow[]>("workflow_runs", { id, limit }),
  adminProbe: (secret: string) => invoke<boolean>("admin_probe", { secret }),
  adminUnlock: (secret: string, name: string, year: string) =>
    invoke<void>("admin_unlock", { secret, name, year }),
  adminLock: () => invoke<void>("admin_lock"),
  adminStatus: () => invoke<boolean>("admin_status"),
  adminInfo: () => invoke<AdminInfo>("admin_info"),
  adminOpenDataDir: () => invoke<void>("admin_open_data_dir"),
  adminRescanAll: () => invoke<[string, string][]>("admin_rescan_all"),
  adminAudit: (limit: number) => invoke<AuditRow[]>("admin_audit", { limit }),
  getSetting: (key: string) => invoke<string | null>("setting_get", { key }),
  setSetting: (key: string, value: string) => invoke<void>("setting_set", { key, value }),
  favoritesList: () => invoke<string[]>("favorites_list"),
  favoriteToggle: (itemId: string) => invoke<boolean>("favorite_toggle", { itemId }),
  historyAdd: (itemId: string | null, command: string, shell: string) =>
    invoke<void>("history_add", { itemId, command, shell }),
  historyRecent: (limit: number) => invoke<HistoryEntry[]>("history_recent", { limit }),
  historyFrequent: (limit: number) => invoke<FrequentEntry[]>("history_frequent", { limit }),
  historyClear: () => invoke<void>("history_clear"),
  sessionsRecent: (limit: number) => invoke<SessionRow[]>("sessions_recent", { limit }),

  toolsList: () => invoke<ToolInfo[]>("tools_list"),
  toolInstall: (data: string) => invoke<InstallOutcome>("tool_install", { data }),
  toolUninstall: (id: string) => invoke<void>("tool_uninstall", { id }),
  toolSetEnabled: (id: string, enabled: boolean) => invoke<void>("tool_set_enabled", { id, enabled }),
  toolLogAdd: (toolId: string, level: "info" | "warn" | "error", message: string) =>
    invoke<void>("tool_log_add", { toolId, level, message }),
  toolLogRecent: (toolId: string, limit: number) => invoke<ToolLogRow[]>("tool_log_recent", { toolId, limit }),

  toolSecurity: (id: string) => invoke<SecurityInfo>("tool_security", { id }),
  toolSetGrants: (id: string, permissions: string[]) => invoke<void>("tool_set_grants", { id, permissions }),
  toolPlanRun: (toolId: string, actionId: string) => invoke<RunPlan>("tool_plan_run", { toolId, actionId }),
  toolRunCommit: (toolId: string, actionId: string) => invoke<void>("tool_run_commit", { toolId, actionId }),
  toolRescan: (id: string) => invoke<LabReport>("tool_rescan", { id }),
  trustedList: () => invoke<TrustedKey[]>("trusted_list"),
  trustedAdd: (name: string, publicKey: string) => invoke<TrustedKey>("trusted_add", { name, publicKey }),
  trustedRemove: (keyId: string) => invoke<void>("trusted_remove", { keyId }),
  auditRecent: (limit: number) => invoke<AuditRow[]>("audit_recent", { limit }),

  studioProjects: () => invoke<ProjectInfo[]>("studio_projects"),
  studioCreate: (id: string, name: string) => invoke<ProjectInfo>("studio_create", { id, name }),
  studioImport: (data: string, id: string | null) => invoke<ProjectInfo>("studio_import", { data, id }),
  studioDelete: (id: string) => invoke<void>("studio_delete", { id }),
  studioTree: (id: string) => invoke<TreeEntry[]>("studio_tree", { id }),
  studioRead: (id: string, path: string) => invoke<string>("studio_read", { id, path }),
  studioWrite: (id: string, path: string, content: string) => invoke<void>("studio_write", { id, path, content }),
  studioMkdir: (id: string, path: string) => invoke<void>("studio_mkdir", { id, path }),
  studioDeletePath: (id: string, path: string) => invoke<void>("studio_delete_path", { id, path }),
  studioRename: (id: string, from: string, to: string) => invoke<void>("studio_rename", { id, from, to }),
  studioValidate: (id: string) => invoke<ValidateReport>("studio_validate", { id }),
  studioBuild: (id: string) => invoke<BuildOutcome>("studio_build", { id }),
  studioTest: (id: string) => invoke<TestReport>("studio_test", { id }),
  studioInstall: (id: string) => invoke<InstallOutcome>("studio_install", { id }),
  studioRuntimes: () => invoke<Runtimes>("studio_runtimes"),
  studioFormat: (id: string) => invoke<void>("studio_format", { id }),
  studioCheckText: (text: string) => invoke<TextCheck>("studio_check_text", { text }),
  toolInstallText: (text: string) => invoke<InstallOutcome>("tool_install_text", { text }),
  studioOpenTool: (id: string) => invoke<ProjectInfo>("studio_open_tool", { id }),

  marketConfigGet: () => invoke<MarketConfig | null>("market_config_get"),
  marketConfigSet: (repo: string, key: string) => invoke<MarketConfig>("market_config_set", { repo, key }),
  marketConfigClear: () => invoke<void>("market_config_clear"),
  marketRefresh: () => invoke<MarketView>("market_refresh"),
  marketInstall: (id: string, version: string) => invoke<InstallOutcome>("market_install", { id, version }),
  marketOfficial: () => invoke<string[]>("market_official"),

  lockInfo: () => invoke<LockInfo>("lock_info"),
  lockSetEnabled: (on: boolean) => invoke<void>("lock_set_enabled", { on }),
  lockBegin: () => invoke<LockOffer>("lock_begin"),
  lockEmergency: (secret: string, name: string, year: string) => invoke<void>("lock_emergency", { secret, name, year }),
  lockRelock: () => invoke<void>("lock_relock"),
  lockPhoneConnect: (addr: string, code: string) => invoke<string>("lock_phone_connect", { addr, code }),
  lockDiscover: () => invoke<FoundPc[]>("lock_discover"),
  lockPhoneDisconnect: () => invoke<void>("lock_phone_disconnect"),
  lockPhoneActive: () => invoke<boolean>("lock_phone_active"),

  adsStatus: () => invoke<AdsStatus>("ads_status"),
  adsRequest: (ctx: AdsCtx) => invoke<AdsDecision>("ads_request", { ctx }),
  adsSetEnabled: (on: boolean) => invoke<void>("ads_set_enabled", { on }),
  marketIssueUrl: (kind: "report" | "rating", id: string, version: string) =>
    invoke<string>("market_issue_url", { kind, id, version }),
  marketSubmitUrl: (id: string, version: string, sha256: string, permissions: string[]) =>
    invoke<string>("market_submit_url", { id, version, sha256, permissions }),
};
