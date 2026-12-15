/**
 * Platform bridge — connects the React WebView UI to Kotlin's `AetherAndroid`
 * interface (or a local mock runtime in browser dev preview).
 */
import { defaults, type RuntimeState, type Settings } from "./types";
import { parseSettingsPayload, type SettingsCorruption } from "./settingsPayload";
import { IpcRejection } from "./ipcError";
import { version as packageVersion } from "../package.json";

type LogPayload = { level: "info" | "warn" | "error"; message: string };

declare global {
  interface Window {
    AetherAndroid?: {
      invoke: (cmd: string, argsJson: string) => string;
    };
    __aetherEmit?: (event: string, payloadJson: string) => void;
  }
}

const listeners = new Map<string, Set<(payload: unknown) => void>>();

window.__aetherEmit = (event: string, payloadJson: string) => {
  try {
    const payload = JSON.parse(payloadJson);
    listeners.get(event)?.forEach((cb) => {
      try {
        cb(payload);
      } catch (e) {
        console.warn(`listener for ${event} threw`, e);
      }
    });
  } catch (e) {
    console.warn("emit parse failed", e);
  }
};

function isAndroid(): boolean {
  return typeof window.AetherAndroid?.invoke === "function";
}

const MOCK_ALLOWED = import.meta.env.DEV;

type PendingEnvelope = { pending: string; pollMs?: number };

function isPending(data: unknown): data is PendingEnvelope {
  return isRecord(data) && typeof data.pending === "string" && data.pending.length > 0;
}

type ResultEnvelope = { state: "pending" } | { state: "done"; envelope: unknown };

async function awaitResult<T>(id: string, pollMs: number, budgetMs: number): Promise<T> {
  const deadline = Date.now() + budgetMs;
  for (;;) {
    const raw = window.AetherAndroid?.invoke("get_result", JSON.stringify({ id }));
    if (typeof raw !== "string") {
      throw new Error("bridge disappeared while a command was in flight");
    }
    const res = unwrapEnvelope<ResultEnvelope>(raw);
    if (res.state === "done") return unwrapEnvelope<T>(res.envelope);
    if (Date.now() > deadline) {
      throw new Error(`bridge command ${id} did not settle within ${budgetMs} ms`);
    }
    await new Promise((resolve) => setTimeout(resolve, pollMs));
  }
}

const SETTLE_BUDGET_MS = 240_000;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null;
}

function unwrapEnvelope<T>(raw: string | unknown): T {
  let parsed: unknown;
  try {
    parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
  } catch {
    throw new Error("native bridge returned malformed JSON");
  }
  if (!isRecord(parsed) || typeof parsed.ok !== "boolean") {
    throw new Error("native bridge returned an unexpected shape");
  }
  if (!parsed.ok) {
    const reported = parsed.error;
    if (isRecord(reported) && typeof reported.message === "string") {
      throw new IpcRejection({
        code: typeof reported.code === "string" ? reported.code : "unknown",
        message: reported.message,
        field: typeof reported.field === "string" ? reported.field : undefined,
      });
    }
    const msg = typeof reported === "string" && reported ? reported : "native error";
    throw new Error(msg);
  }
  return parsed.data as T;
}

let mockRuntime: RuntimeState = {
  status: "disconnected",
  detail: "Ready",
  pid: null,
  endpoint: null,
  handshakeRttMs: null,
  exitInfo: null,
};

const SETTINGS_KEY = "aether.settings";
const QUARANTINE_KEY = "aether.settings.corrupt";
let mockSettingsError: SettingsCorruption | null = null;

type MockStoreRead = { settings: Settings; error: SettingsCorruption | null };

function refuseMockStore(raw: string, reason: string, field: string | null): MockStoreRead {
  try {
    localStorage.setItem(QUARANTINE_KEY, raw);
  } catch {
    /* ignore */
  }
  return {
    settings: { ...defaults },
    error: { state: "corrupt", reason, field, detectedAt: Date.now(), action: "reset" },
  };
}

function readMockStore(): MockStoreRead {
  let raw: string | null = null;
  try {
    raw = localStorage.getItem(SETTINGS_KEY);
  } catch {
    return { settings: { ...defaults }, error: null };
  }
  if (raw === null) return { settings: { ...defaults }, error: null };
  let stored: unknown;
  try {
    stored = JSON.parse(raw);
  } catch {
    return refuseMockStore(raw, "the stored settings are not readable JSON", null);
  }
  const parsed = parseSettingsPayload(stored);
  if (parsed.ok) return { settings: parsed.settings, error: null };
  return refuseMockStore(raw, parsed.reason, parsed.field);
}

function saveMockSettings(s: Settings) {
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(s));
  } catch {
    /* ignore */
  }
}

function mockStatePayload(): RuntimeState & { settingsError: SettingsCorruption | null } {
  return { ...mockRuntime, settingsError: mockSettingsError };
}

export async function invoke<T = unknown>(
  cmd: string,
  args?: Record<string, unknown>,
): Promise<T> {
  if (isAndroid()) {
    let raw: string;
    try {
      raw = window.AetherAndroid!.invoke(cmd, JSON.stringify(args ?? {}));
    } catch (e) {
      throw new Error(`bridge call ${cmd} failed: ${String(e)}`);
    }
    const data = unwrapEnvelope<unknown>(raw);
    if (isPending(data)) {
      const budget = cmd === "download_and_install_update" ? 300_000 : SETTLE_BUDGET_MS;
      return awaitResult<T>(data.pending, data.pollMs ?? 120, budget);
    }
    return data as T;
  }
  if (!MOCK_ALLOWED) {
    throw new IpcRejection({
      code: "bridge_unavailable",
      message:
        "The native bridge (AetherAndroid) is not available in this WebView, so no command " +
        "can reach the engine. Reload the app; if it persists, the packaged UI was loaded " +
        "outside the Aether activity.",
    });
  }
  return mockInvoke<T>(cmd, args);
}

async function mockInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  switch (cmd) {
    case "get_settings": {
      const read = readMockStore();
      mockSettingsError = read.error;
      return read.settings as T;
    }
    case "save_settings": {
      const read = readMockStore();
      mockSettingsError = read.error;
      if (read.error) {
        throw new IpcRejection({
          code: "validation",
          field: "settings",
          message:
            "Settings were not saved: the stored settings are corrupt and would be " +
            "overwritten. Choose Reset settings to accept defaults, or restore the " +
            "saved file, then save again.",
        });
      }
      const s = (args?.settings as Settings) || read.settings;
      saveMockSettings(s);
      return undefined as T;
    }
    case "reset_settings": {
      readMockStore();
      saveMockSettings({ ...defaults });
      mockSettingsError = null;
      emitLocal("session://state", mockStatePayload());
      return undefined as T;
    }
    case "get_state": {
      mockSettingsError = readMockStore().error;
      return mockStatePayload() as T;
    }
    case "is_admin":
      return true as T;
    case "connect": {
      const settings = (args?.settings as Partial<Settings> | undefined) ?? {};
      mockRuntime = {
        status: "connecting",
        detail: `Starting official core (${settings.protocol ?? defaults.protocol})`,
        pid: 4242,
        endpoint: null,
        handshakeRttMs: null,
        exitInfo: null,
      };
      emitLocal("session://state", mockStatePayload());
      emitLocal("session://log", {
        level: "info",
        message: "[mock] Android UI preview — package official CluvexStudio/Aether core for real tunnels",
      });
      window.setTimeout(() => {
        mockRuntime = {
          status: "connected",
          detail:
            settings.routingMode === "tun" || settings.routingMode === undefined
              ? "VPN active (full device)"
              : "Proxy only active",
          pid: 4242,
          endpoint: "162.159.198.1:443",
          handshakeRttMs: 42,
          exitInfo: "104.28.1.1 (DE)",
        };
        emitLocal("session://state", mockStatePayload());
        emitLocal("session://log", { level: "info", message: "[+] masque tunnel validated" });
      }, 900);
      return undefined as T;
    }
    case "disconnect": {
      mockRuntime = {
        status: "disconnected",
        detail: "Ready",
        pid: null,
        endpoint: null,
        handshakeRttMs: null,
        exitInfo: null,
      };
      emitLocal("session://state", mockStatePayload());
      return undefined as T;
    }
    case "test_connection":
      return {
        detail: "OK via http://127.0.0.1:1820 · ip=mock loc=?",
        latencyMs: 42,
      } as T;
    case "get_core_info":
      return {
        version: "2.5.0",
        repo: "CluvexStudio/Aether",
        available: true,
        hasLyrebird: true,
        hasPsiphon: true,
        hasTun2Socks: true,
      } as T;
    case "diagnostics":
      return {
        summary: "Aether Next Android Preview Diagnostics (CluvexStudio/Aether v2.5.0)",
        coreVersion: "2.5.0",
      } as T;
    case "register_identities":
      return {
        target: String(args?.which ?? "all"),
        detail: `Registered ${String(args?.which ?? "all")} identity configuration`,
      } as T;
    case "check_update":
      return {
        available: false,
        currentVersion: packageVersion,
        latestVersion: packageVersion,
        releaseUrl: "https://github.com/deathline94/aether-next/releases",
        assetName: "",
        assetUrl: "",
        assetSize: 0,
        sha256: null,
        notes: "",
      } as T;
    case "check_core_update":
      return {
        available: false,
        currentVersion: "2.5.0",
        latestVersion: "2.5.0",
        releaseUrl: "https://github.com/CluvexStudio/Aether/releases",
        notes: "",
      } as T;
    case "download_and_install_update":
      return {
        status: "installing",
        path: "mock://AetherNext-android-universal.apk",
      } as T;
    case "app_info":
      return {
        name: "Aether Next",
        version: packageVersion,
        author: "deathline94",
        engine: "CluvexStudio/Aether",
        platform: platformLabel().toLowerCase(),
      } as T;
    case "set_theme":
      return undefined as T;
    default:
      throw new Error(`unknown command ${cmd}`);
  }
}

function emitLocal(event: string, payload: unknown) {
  listeners.get(event)?.forEach((cb) => cb(payload));
}

export async function listen<T = unknown>(
  event: string,
  handler: (event: { payload: T }) => void,
): Promise<() => void> {
  let set = listeners.get(event);
  if (!set) {
    set = new Set();
    listeners.set(event, set);
  }
  const wrap = (payload: unknown) => handler({ payload: payload as T });
  set.add(wrap);
  return () => {
    set!.delete(wrap);
  };
}

export function platformLabel(): "Android" | "Desktop" | "Web" {
  if (isAndroid()) return "Android";
  return "Web";
}

export type { Settings, RuntimeState, LogPayload };
