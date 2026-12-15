import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useRef, useState } from "react";
import { defaults, initialRuntime, parseRuntimeState, parseSettings } from "../types";
import type { CoreInfo, RuntimeState, Settings } from "../types";
import {
  applyProtocolScopedPatch,
  clearProtocolProfiles,
  describeRejectedState,
  parseSessionStats,
  RELEASES_PAGE,
  releasePageUrl,
  syncProtocolProfile,
  useInlineUpdater,
  type InstallOutcome,
  type RegisterTarget,
  type SessionStats,
} from "@aether/ui";
import { setupDesktopPreview } from "../previewBridge";
import { errorMessage, ipcError } from "../ipcError";
import type { IpcError } from "../ipcError";

const FALLBACK_VERSION = "0.0.0";
const SAVE_DEBOUNCE_MS = 400;
const CONNECT_WATCHDOG_DEFAULT_MS = 90_000;
const CONNECT_WATCHDOG_CARRIER_MS = 240_000;
export { RELEASES_PAGE, releasePageUrl };

function uiState(status: RuntimeState["status"], detail: string): RuntimeState {
  return { status, detail, pid: null, endpoint: null, handshakeRttMs: null, exitInfo: null };
}

export function portsSaveable(s: Pick<Settings, "socksPort" | "httpPort" | "httpProxyEnabled">): boolean {
  const ok = (p: number) => Number.isInteger(p) && p >= 1024 && p <= 65535;
  if (!ok(s.socksPort)) return false;
  if (s.httpProxyEnabled && (!ok(s.httpPort) || s.socksPort === s.httpPort)) return false;
  return true;
}

export function connectWatchdogBudgetMs(
  s: Pick<Settings, "protocol" | "torMode" | "psiphonMode" | "handshakeVia">,
): number {
  const usesCarrier =
    s.protocol === "tor-only" ||
    s.protocol === "psiphon-only" ||
    s.torMode !== "off" ||
    s.psiphonMode !== "off" ||
    s.handshakeVia.trim().length > 0;
  return usesCarrier ? CONNECT_WATCHDOG_CARRIER_MS : CONNECT_WATCHDOG_DEFAULT_MS;
}

export async function engineDiagnostics(): Promise<string> {
  try {
    const report = await invoke<Record<string, unknown>>("diagnostics");
    return JSON.stringify(report, null, 2);
  } catch (error) {
    return `unavailable: ${ipcError(error).message}`;
  }
}

export function useRuntime(
  appendLog: (entry: { level: "info" | "warn" | "error"; message: string }) => void,
) {
  const [settings, setSettings] = useState<Settings>(defaults);
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const [settingsLoadError, setSettingsLoadError] = useState(false);
  const [runtime, setRuntime] = useState<RuntimeState>(initialRuntime);
  const [stats, setStats] = useState<SessionStats | null>(null);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const [testBusy, setTestBusy] = useState(false);
  const [registerBusy, setRegisterBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [saveError, setSaveError] = useState<IpcError | null>(null);
  const [testResult, setTestResult] = useState<string | null>(null);
  const [appVersion, setAppVersion] = useState<string | null>(null);
  const [coreInfo, setCoreInfo] = useState<CoreInfo | null>(null);

  const savedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const saveDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const watchdogRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingSaveRef = useRef<Settings | null>(null);
  const saveSeqRef = useRef(0);
  const settingsRef = useRef(settings);
  const rejectedStatuses = useRef(new Set<string>());

  const connected = runtime.status === "connected";
  const running = runtime.status === "connecting" || connected;
  const settingsLocked = running || !settingsLoaded;

  const loadFailureWarnedRef = useRef(false);
  const refuseOnFailedLoad = useCallback(() => {
    if (!settingsLoadError || loadFailureWarnedRef.current) return;
    loadFailureWarnedRef.current = true;
    appendLog({
      level: "warn",
      message: "Settings could not be loaded from disk; defaults are read-only until Retry in Settings succeeds.",
    });
  }, [appendLog, settingsLoadError]);

  useEffect(() => {
    let disposed = false;
    const receivedRuntimeEvent = { current: false };
    const cleanup: Array<() => void> = [];

    async function initialize() {
      const isTauri =
        typeof window !== "undefined" &&
        Boolean((window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__);

      if (!isTauri && import.meta.env.MODE !== "test") {
        const stopPreview = setupDesktopPreview(
          FALLBACK_VERSION,
          (merged) => {
            settingsRef.current = merged;
            setSettings(merged);
            setSettingsLoadError(false);
          },
          (nextState) => setRuntime(nextState),
          (nextStats) => setStats(nextStats),
          (ver) => {
            setAppVersion(ver);
            setCoreInfo({ version: "2.5.0", repo: "CluvexStudio/Aether", available: true });
            setSettingsLoaded(true);
          },
        );
        cleanup.push(stopPreview);
        return;
      }

      try {
        const unlistenState = await listen<unknown>("session://state", (event) => {
          receivedRuntimeEvent.current = true;
          const next = parseRuntimeState(event.payload);
          if (next) {
            setRuntime(next);
            if (next.status !== "connected") setStats(null);
            return;
          }
          const seen = rejectedStatuses.current;
          const key = describeRejectedState(event.payload);
          if (!seen.has(key)) {
            seen.add(key);
            appendLog({
              level: "error",
              message: `Ignored a session state the interface cannot render (${key}); showing the previous one.`,
            });
          }
        });
        if (disposed) { unlistenState(); return; }
        cleanup.push(unlistenState);

        const unlistenStats = await listen<unknown>("session://stats", (event) => {
          const parsedStats = parseSessionStats(event.payload);
          if (parsedStats) setStats(parsedStats);
        });
        if (disposed) { unlistenStats(); return; }
        cleanup.push(unlistenStats);

        const unlistenLog = await listen<{ level: "info" | "warn" | "error"; message: string }>(
          "session://log",
          (event) => appendLog(event.payload),
        );
        if (disposed) { unlistenLog(); return; }
        cleanup.push(unlistenLog);
      } catch (error) {
        appendLog({ level: "warn", message: errorMessage(error) });
      }

      let hydrated = false;
      try {
        const [loadedSettings, state, info, core] = await Promise.all([
          invoke<Settings>("get_settings").catch((e) => {
            appendLog({ level: "warn", message: `Load settings failed: ${errorMessage(e)}` });
            return null;
          }),
          invoke<RuntimeState>("get_state").catch(() => null),
          invoke<{ version?: string }>("app_info").catch(() => null),
          invoke<CoreInfo>("get_core_info").catch(() => null),
        ]);
        if (disposed) return;
        if (loadedSettings) {
          const { settings: merged, corrected } = parseSettings(loadedSettings);
          syncProtocolProfile(merged);
          settingsRef.current = merged;
          setSettings(merged);
          setSettingsLoadError(false);
          hydrated = true;
          if (corrected.length > 0) {
            appendLog({
              level: "warn",
              message: `Settings from disk were incomplete or out of range (${corrected.join(", ")}); the defaults are in use for those until you change them.`,
            });
          }
        } else {
          setSettingsLoadError(true);
        }
        const parsed = state ? parseRuntimeState(state) : null;
        if (parsed && !receivedRuntimeEvent.current) setRuntime(parsed);
        setAppVersion(info?.version ? String(info.version) : FALLBACK_VERSION);
        if (core) setCoreInfo(core);
      } finally {
        if (!disposed && hydrated) {
          setSettingsLoaded(true);
        }
      }
    }
    void initialize();
    return () => { disposed = true; cleanup.forEach((fn) => fn()); };
  }, [appendLog]);

  useEffect(() => () => {
    if (savedTimerRef.current) clearTimeout(savedTimerRef.current);
    if (saveDebounceRef.current) {
      clearTimeout(saveDebounceRef.current);
      saveDebounceRef.current = null;
      const pending = pendingSaveRef.current;
      pendingSaveRef.current = null;
      if (pending && portsSaveable(pending)) {
        void invoke("save_settings", { settings: pending }).catch(() => {});
      }
    }
    if (watchdogRef.current) clearTimeout(watchdogRef.current);
  }, []);

  const watchdogBudgetMs = connectWatchdogBudgetMs(settings);
  useEffect(() => {
    if (watchdogRef.current) {
      clearTimeout(watchdogRef.current);
      watchdogRef.current = null;
    }
    if (runtime.status !== "connecting") return;
    watchdogRef.current = setTimeout(() => {
      setRuntime((prev) =>
        prev.status === "connecting"
          ? uiState("error", "Connection timed out - no reachable route found. Try another protocol or network.")
          : prev,
      );
      void invoke("disconnect").catch(() => {});
      appendLog({
        level: "error",
        message: `Connection timed out after ${watchdogBudgetMs / 1000}s; engine stopped.`,
      });
    }, watchdogBudgetMs);
    return () => {
      if (watchdogRef.current) {
        clearTimeout(watchdogRef.current);
        watchdogRef.current = null;
      }
    };
  }, [runtime.status, watchdogBudgetMs, appendLog]);

  const checkUpdateCmd = useCallback(
    (args: { httpPort: number | null; useLocalProxy: boolean }) => invoke<unknown>("check_update", args),
    [],
  );
  const checkCoreUpdateCmd = useCallback(
    (args: { httpPort: number | null; useLocalProxy: boolean }) =>
      invoke<unknown>("check_core_update", args),
    [],
  );
  const downloadInstallCmd = useCallback(
    (args: {
      assetUrl: string;
      assetName: string;
      sha256: string | null;
      httpPort: number;
      useLocalProxy: boolean;
    }) => invoke<InstallOutcome>("download_and_install_update", args),
    [],
  );

  const updater = useInlineUpdater({
    appVersion,
    fallbackVersion: FALLBACK_VERSION,
    connected,
    routingMode: settings.routingMode,
    httpPort: settings.httpPort,
    httpProxyEnabled: settings.httpProxyEnabled,
    checkUpdateCmd,
    checkCoreUpdateCmd,
    downloadInstallCmd,
    listenEvent: listen,
    formatError: errorMessage,
    appendLog,
  });

  const safeDisconnect = useCallback(async () => {
    try {
      await invoke("disconnect");
    } catch (error) {
      const err = ipcError(error);
      appendLog({ level: "error", message: `Disconnect reported a problem: ${err.message}` });
    }
  }, [appendLog]);

  const persistSettings = useCallback((next: Settings) => {
    if (!settingsLoaded) {
      refuseOnFailedLoad();
      return;
    }
    pendingSaveRef.current = next;
    if (saveDebounceRef.current) clearTimeout(saveDebounceRef.current);
    saveDebounceRef.current = setTimeout(async () => {
      saveDebounceRef.current = null;
      const toSave = pendingSaveRef.current;
      pendingSaveRef.current = null;
      if (!toSave) return;
      if (!portsSaveable(toSave)) return;
      const mine = ++saveSeqRef.current;
      try {
        await invoke("save_settings", { settings: toSave });
        if (mine !== saveSeqRef.current) return;
        setSaveError(null);
        setSaved(true);
        setDirty(false);
        if (savedTimerRef.current) clearTimeout(savedTimerRef.current);
        savedTimerRef.current = setTimeout(() => setSaved(false), 1200);
      } catch (error) {
        if (mine !== saveSeqRef.current) return;
        const err = ipcError(error);
        setSaveError(err);
        setDirty(true);
        appendLog({ level: "error", message: err.message });
      }
    }, SAVE_DEBOUNCE_MS);
  }, [appendLog, settingsLoaded, refuseOnFailedLoad]);

  const patchSettings = useCallback((patch: Partial<Settings>) => {
    if (settingsLocked) return;
    setSaveError(null);
    setSettings((prev) => applyProtocolScopedPatch(prev, patch));
  }, [settingsLocked]);

  useEffect(() => {
    const prev = settingsRef.current;
    settingsRef.current = settings;
    if (!settingsLoaded || prev === settings) return;
    setDirty(true);
    persistSettings(settings);
  }, [settings, settingsLoaded, persistSettings]);

  const toggleConnection = useCallback(async () => {
    if (busyRef.current || busy) return;
    if (!running && !settingsLoaded) {
      refuseOnFailedLoad();
      return;
    }
    busyRef.current = true;
    setBusy(true);
    setTestResult(null);
    try {
      if (running) {
        await safeDisconnect();
      } else {
        setRuntime(uiState("connecting", "Starting official core"));
        await invoke("connect", { settings });
      }
    } catch (error) {
      const detail = errorMessage(error);
      setRuntime(uiState("error", detail));
      appendLog({ level: "error", message: detail });
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, [busy, running, settings, settingsLoaded, appendLog, safeDisconnect, refuseOnFailedLoad]);

  const registerIdentities = useCallback(
    async (which: RegisterTarget): Promise<string | null> => {
      if (running || registerBusy) return null;
      setRegisterBusy(true);
      try {
        const res = await invoke<{ detail?: string }>("register_identities", { which });
        const msg = typeof res?.detail === "string" ? res.detail : `Registered ${which} identity`;
        appendLog({ level: "info", message: msg });
        return msg;
      } catch (error) {
        const msg = errorMessage(error);
        appendLog({ level: "error", message: `Registration failed: ${msg}` });
        throw error;
      } finally {
        setRegisterBusy(false);
      }
    },
    [running, registerBusy, appendLog],
  );

  const runTest = useCallback(async () => {
    setTestBusy(true);
    setTestResult(null);
    try {
      const result = await invoke<string>("test_connection", { settings });
      setTestResult(result);
      appendLog({ level: "info", message: result });
    } catch (error) {
      const msg = errorMessage(error);
      setTestResult(msg);
      appendLog({ level: "error", message: msg });
    } finally {
      setTestBusy(false);
    }
  }, [settings, appendLog]);

  const dismissError = useCallback(async () => {
    try { await invoke("disconnect"); } catch { /* already stopped */ }
    setStats(null);
    setRuntime(initialRuntime);
  }, []);

  const retrySettings = useCallback(async () => {
    try {
      const loaded = await invoke<Settings>("get_settings");
      if (loaded) {
        const { settings: merged, corrected } = parseSettings(loaded);
        syncProtocolProfile(merged);
        settingsRef.current = merged;
        setSettings(merged);
        setSettingsLoadError(false);
        setSettingsLoaded(true);
        loadFailureWarnedRef.current = false;
        if (corrected.length > 0) {
          appendLog({
            level: "warn",
            message: `Settings from disk were incomplete or out of range (${corrected.join(", ")}); the defaults are in use for those.`,
          });
        } else {
          appendLog({ level: "info", message: "Settings loaded from disk." });
        }
      }
    } catch (error) {
      setSettingsLoadError(true);
      appendLog({ level: "error", message: `Retry load settings failed: ${errorMessage(error)}` });
    }
  }, [appendLog]);

  const resetSettings = useCallback(async () => {
    if (running) return;
    if (saveDebounceRef.current) {
      clearTimeout(saveDebounceRef.current);
      saveDebounceRef.current = null;
      pendingSaveRef.current = null;
    }
    try {
      const reset = await invoke<Settings>("reset_settings");
      const { settings: merged } = parseSettings(reset);
      clearProtocolProfiles();
      syncProtocolProfile(merged);
      settingsRef.current = merged;
      setSettings(merged);
      setSaveError(null);
      setSettingsLoadError(false);
      setSettingsLoaded(true);
      setDirty(false);
      setSaved(true);
      if (savedTimerRef.current) clearTimeout(savedTimerRef.current);
      savedTimerRef.current = setTimeout(() => setSaved(false), 1200);
      appendLog({ level: "info", message: "Settings reset to factory defaults." });
    } catch (error) {
      const err = ipcError(error);
      setSaveError(err);
      appendLog({ level: "error", message: `Reset settings failed: ${err.message}` });
    }
  }, [running, appendLog]);

  return {
    settings,
    setSettings,
    runtime,
    stats,
    setRuntime,
    busy,
    setBusy,
    testBusy,
    registerBusy,
    saved,
    dirty,
    saveError,
    testResult,
    appVersion: appVersion ?? "…",
    coreVersion: coreInfo?.version ?? null,
    coreAvailable: coreInfo?.available ?? true,
    updateAvailable: updater.updateInfo?.available
      ? { version: `v${updater.updateInfo.latestVersion}`, url: updater.updateInfo.releaseUrl }
      : null,
    updateInfo: updater.updateInfo,
    updateProgress: updater.updateProgress,
    updateChecking: updater.updateChecking,
    updateCheckError: updater.updateCheckError,
    checkForUpdates: updater.checkForUpdates,
    installUpdate: updater.installUpdate,
    dismissUpdate: updater.dismissUpdate,
    coreUpdateInfo: updater.coreUpdateInfo,
    coreUpdateChecking: updater.coreUpdateChecking,
    coreUpdateError: updater.coreUpdateError,
    checkCoreUpdates: updater.checkCoreUpdates,
    dismissCoreUpdate: updater.dismissCoreUpdate,
    connected,
    running,
    settingsLocked,
    settingsLoaded,
    settingsLoadError,
    retrySettings,
    resetSettings,
    patchSettings,
    toggleConnection,
    registerIdentities,
    runTest,
    dismissError,
  };
}
