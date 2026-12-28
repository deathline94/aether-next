/*
 * @aether/ui — shared surface for Desktop and Android.
 */

export const DESIGN_TOKENS_VERSION = 1;

export function noiseIsInert(protocol: string, transport: string): boolean {
  if (protocol === "tor-only" || protocol === "psiphon-only") return true;
  return (protocol === "masque" || protocol === "mim") && transport === "h2";
}

export function profileActive(
  settings: Record<string, unknown>,
  patch: Record<string, unknown>,
): boolean {
  return Object.keys(patch).every((k) => settings[k] === patch[k]);
}

export const RUNTIME_STATUSES = ["disconnected", "connecting", "connected", "error"] as const;
export type RuntimeStatus = (typeof RUNTIME_STATUSES)[number];

export function isRuntimeStatus(value: unknown): value is RuntimeStatus {
  return typeof value === "string" && (RUNTIME_STATUSES as readonly string[]).includes(value);
}

export type RuntimeCore = {
  status: RuntimeStatus;
  detail: string;
  pid: number | null;
  endpoint: string | null;
  exitInfo: string | null;
};

export function parseRuntimeCore(payload: unknown): RuntimeCore | null {
  if (typeof payload !== "object" || payload === null) return null;
  const raw = payload as Partial<Record<keyof RuntimeCore, unknown>>;
  if (!isRuntimeStatus(raw.status)) return null;
  return {
    status: raw.status,
    detail: typeof raw.detail === "string" ? raw.detail : "",
    pid: typeof raw.pid === "number" && Number.isFinite(raw.pid) ? raw.pid : null,
    endpoint: typeof raw.endpoint === "string" ? raw.endpoint : null,
    exitInfo: typeof raw.exitInfo === "string" ? raw.exitInfo : null,
  };
}

export function beaconStatusText(
  connected: boolean,
  running: boolean,
  routingMode: string,
  status: string,
): string {
  return connected
    ? routingMode === "tun"
      ? "Routed"
      : "Local proxy"
    : running
      ? "Connecting"
      : status === "error"
        ? "Error"
        : "Standby";
}

export const RUNTIME_STATUS_TAGS: Record<RuntimeStatus, string> = {
  disconnected: "STANDBY",
  connecting: "HANDSHAKE",
  connected: "ACTIVE",
  error: "ALERT",
};

export function describeRejectedState(payload: unknown): string {
  if (typeof payload !== "object" || payload === null) return `non-object payload (${typeof payload})`;
  const raw = (payload as Record<string, unknown>).status;
  if (raw === undefined) return "no status field";
  if (typeof raw !== "string") return `status is ${typeof raw}`;
  return `status "${raw}"`;
}

export function nextOptionIndex(current: number, key: string, length: number): number | null {
  if (length <= 0) return null;
  const at = (index: number) => ((index % length) + length) % length;
  switch (key) {
    case "ArrowRight":
    case "ArrowDown":
      return at(current + 1);
    case "ArrowLeft":
    case "ArrowUp":
      return at(current - 1);
    case "Home":
      return at(0);
    case "End":
      return at(length - 1);
    default:
      return null;
  }
}

export function resetKeysChanged(
  previous: readonly unknown[] | undefined,
  next: readonly unknown[] | undefined,
): boolean {
  if (previous === undefined || next === undefined) {
    return previous !== next;
  }
  if (previous === next) return false;
  if (previous.length !== next.length) return true;
  return previous.some((value, index) => !Object.is(value, next[index]));
}

export type SessionStats = {
  upBps: number;
  downBps: number;
  upBytes: number;
  downBytes: number;
  uptimeSecs: number;
};

export function parseSessionStats(payload: unknown): SessionStats | null {
  if (typeof payload !== "object" || payload === null) return null;
  const raw = payload as Record<string, unknown>;
  const num = (v: unknown): number | null =>
    typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null;
  const upBps = num(raw.upBps);
  const downBps = num(raw.downBps);
  const upBytes = num(raw.upBytes);
  const downBytes = num(raw.downBytes);
  const uptimeSecs = num(raw.uptimeSecs);
  if (
    upBps === null ||
    downBps === null ||
    upBytes === null ||
    downBytes === null ||
    uptimeSecs === null
  ) {
    return null;
  }
  return { upBps, downBps, upBytes, downBytes, uptimeSecs };
}

export function formatThroughputRate(bps: number): string {
  if (!Number.isFinite(bps) || bps < 0) return "—";
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(1)} Mbps`;
  if (bps >= 1_000) return `${Math.round(bps / 1_000)} Kbps`;
  return `${Math.round(bps)} bps`;
}

export function formatUptimeClock(secs: number): string {
  if (!Number.isFinite(secs) || secs < 0) return "—";
  const total = Math.floor(secs);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  return [h, m, s].map((n) => String(n).padStart(2, "0")).join(":");
}

export { useOnline } from "./hooks/useOnline";
export { useTheme, type ResolvedTheme, type ThemeMode } from "./hooks/useTheme";
export {
  applyProtocolScopedPatch,
  clearProtocolProfiles,
  protocolProfileKey,
  syncProtocolProfile,
  type ProtocolScopedSettings,
  type ProtocolTuning,
} from "./protocolProfiles";
export {
  useInlineUpdater,
  type InlineUpdaterDeps,
  type InlineUpdaterState,
} from "./hooks/useInlineUpdater";
export {
  CoreSettingsSections,
  type CoreConfigurableSettings,
} from "./components/CoreSettingsSections";
export type { RegisterTarget } from "./enums";
export {
  CoreUpdateBanner,
  CoreUpdateSettingsRow,
  InlineUpdateBanner,
  UpdateSettingsRow,
  type CoreUpdateBannerProps,
  type CoreUpdateSettingsRowProps,
  type InlineUpdateBannerProps,
  type UpdateSettingsRowProps,
} from "./components/UpdateBanner";
export {
  CORE_RELEASES_PAGE,
  RELEASES_PAGE,
  coreReleasePageUrl,
  releasePageUrl,
  parseCoreUpdateInfo,
  parseUpdateInfo,
  parseUpdateProgress,
  type CoreUpdateInfo,
  type UpdateStage,
  type UpdateInfo,
  type UpdateProgress,
  type InstallOutcome,
} from "./update";
