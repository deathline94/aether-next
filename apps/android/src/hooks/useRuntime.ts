import { useCallback, useEffect, useRef, useState } from "react";
import { invoke, listen } from "../bridge";
import { defaults, initialRuntime, parseRuntimeState } from "../types";
import { parseSettingsPayload } from "../settingsPayload";
import { parseTestOutcome } from "../nativeOutcome";
import { useSettingsHealth } from "./useSettingsHealth";
import type { SaveState } from "../saveState";
import type { CoreInfo, RuntimeState, Settings } from "../types";
import { errorMessage, ipcError } from "../ipcError";
import type { IpcError } from "../ipcError";
import {
  applyProtocolScopedPatch,
  clearProtocolProfiles,
  describeRejectedState,
  parseSessionStats,
  syncProtocolProfile,
  useInlineUpdater,
  type InstallOutcome,
  type RegisterTarget,
  type SessionStats,
} from "@aether/ui";

export type TestOutcome = {
  detail: string;
  latencyMs: number | null;
};

const FALLBACK_VERSION = "0.0.0";
const SAVE_DEBOUNCE_MS = 400;
const CONNECT_WATCHDOG_DEFAULT_MS = 90_000;
const CONNECT_WATCHDOG_CARRIER_MS = 240_000;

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
  const [saveState, setSaveState] = useState<SaveState>("idle");
  const [saveError, setSaveError] = useState<IpcError | null>(null);
  const [admin, setAdmin] = useState(false);
  const [testResult, setTestResult] = useState<TestOutcome | null>(null);
  const [appVersion, setAppVersion] = useState<string | null>(null);
  const [coreInfo, setCoreInfo] = useState<CoreInfo | null>(null);

  const profileIsNotTheUsers = useCallback(() => {
    setSettingsLoaded(false);
    setSettingsLoadError(true);
  }, []);
  const {
    settingsCorrupt,
    settingsCorruption,
    settingsCorruptionNotice,
    resetSettingsBusy,
    resetSettingsError,
    applyFrame,
    blocksHydration,
    resetCorruptReport,
  } = useSettingsHealth(appendLog, profileIsNotTheUsers);

  const rejectedStates = useRef(new Set<string>());
  const savedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const saveDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingSaveRef = useRef<Settings | null>(null);
  const settingsRef = useRef(settings);
  const watchdogRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const saveSeqRef = useRef(0);

  const connected = runtime.status === "connected";
  const running = runtime.status === "connecting" || connected;
  const settingsLocked = running || !settingsLoaded;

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

  const applyLoadedSettings = useCallback(
    (loaded: Settings | null) => {
      const parsed = loaded === null ? null : parseSettingsPayload(loaded);
      if (parsed?.ok) {
        const { settings: merged, corrected } = parsed;
        syncProtocolProfile(merged);
        settingsRef.current = merged;
        setSettings(merged);
        setSettingsLoadError(blocksHydration());
        setSaveState("idle");
        if (corrected.length > 0) {
          appendLog({
            level: "warn",
            message: `Settings from disk were incomplete or out of range (${corrected.join(", ")}); the defaults are in use for those until you change them.`,
          });
        }
        return;
      }
      setSettingsLoadError(true);
      appendLog({
        level: "error",
        message: parsed
          ? `Refused the settings the shell sent (${parsed.reason}). Keeping the profile already on screen.`
          : "Could not read the settings from disk.",
      });
    },
    [appendLog, blocksHydration],
  );

  const reportUnknownEngineState = useCallback(
    (reason: string) => {
      const detail = `Engine status unreadable (${reason}); no tunnel state is shown.`;
      setRuntime({
        status: "error",
        detail,
        pid: null,
        endpoint: null,
        handshakeRttMs: null,
        exitInfo: null,
      });
      appendLog({ level: "error", message: detail });
    },
    [appendLog],
  );

  useEffect(() => {
    let disposed = false;
    const receivedRuntimeEvent = { current: false };
    const cleanup: Array<() => void> = [];

    async function initialize() {
      try {
        const unlistenState = await listen<unknown>("session://state", (event) => {
          receivedRuntimeEvent.current = true;
          applyFrame(event.payload);
          const next = parseRuntimeState(event.payload);
          if (next) {
            setRuntime(next);
            if (next.status !== "connected") setStats(null);
            return;
          }
          const key = describeRejectedState(event.payload);
          if (!rejectedStates.current.has(key)) {
            rejectedStates.current.add(key);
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

        const unlistenLogs = await listen<{
          entries?: { level: "info" | "warn" | "error"; message: string }[];
        }>("session://logs", (event) => {
          const entries = Array.isArray(event.payload?.entries) ? event.payload.entries : [];
          for (const entry of entries) {
            if (entry && typeof entry.message === "string") appendLog(entry);
          }
        });
        if (disposed) { unlistenLogs(); return; }
        cleanup.push(unlistenLogs);
      } catch (error) {
        appendLog({ level: "warn", message: errorMessage(error) });
      }

      try {
        const [loadedSettings, state, isAdmin, info, core] = await Promise.all([
          invoke<Settings>("get_settings").catch((e) => {
            appendLog({ level: "warn", message: `Load settings failed: ${String(e)}` });
            return null;
          }),
          invoke<RuntimeState>("get_state").catch(() => null),
          invoke<boolean>("is_admin").catch(() => false),
          invoke<{ version?: string }>("app_info").catch(() => null),
          invoke<CoreInfo>("get_core_info").catch(() => null),
        ]);
        if (disposed) return;
        if (state !== null) applyFrame(state);
        applyLoadedSettings(loadedSettings);
        const parsed = state ? parseRuntimeState(state) : null;
        if (state && !parsed) {
          reportUnknownEngineState(describeRejectedState(state));
        } else if (parsed && !receivedRuntimeEvent.current) {
          setRuntime(parsed);
        }
        setAdmin(Boolean(isAdmin));
        setAppVersion(info?.version ? String(info.version) : FALLBACK_VERSION);
        if (core) setCoreInfo(core);
      } finally {
        if (!disposed) setSettingsLoaded(!blocksHydration());
      }
    }
    void initialize();
    return () => { disposed = true; cleanup.forEach((fn) => fn()); };
  }, [appendLog, applyFrame, applyLoadedSettings, blocksHydration, reportUnknownEngineState]);

  useEffect(() => () => {
    if (savedTimerRef.current) clearTimeout(savedTimerRef.current);
    if (saveDebounceRef.current) {
      clearTimeout(saveDebounceRef.current);
      saveDebounceRef.current = null;
      const pending = pendingSaveRef.current;
      pendingSaveRef.current = null;
      if (pending) void invoke("save_settings", { settings: pending }).catch(() => {});
    }
    if (watchdogRef.current) clearTimeout(watchdogRef.current);
  }, []);

  const watchdogBudgetMs = connectWatchdogBudgetMs(settings);
  useEffect(() => {
    if (watchdogRef.current) { clearTimeout(watchdogRef.current); watchdogRef.current = null; }
    if (runtime.status !== "connecting") return;
    watchdogRef.current = setTimeout(() => {
      setRuntime((prev) =>
        prev.status === "connecting"
          ? {
              status: "error",
              detail: "Connection timed out — no reachable route found. Try another protocol or network.",
              pid: null,
              endpoint: null,
              handshakeRttMs: null,
              exitInfo: null,
            }
          : prev,
      );
      void invoke("disconnect").catch(() => {});
      appendLog({
        level: "error",
        message: `Connection timed out after ${watchdogBudgetMs / 1000}s; engine stopped.`,
      });
    }, watchdogBudgetMs);
    return () => {
      if (watchdogRef.current) { clearTimeout(watchdogRef.current); watchdogRef.current = null; }
    };
  }, [runtime.status, watchdogBudgetMs, appendLog]);

  const safeDisconnect = useCallback(async () => {
    try {
      await invoke("disconnect");
    } catch (error) {
      const detail = errorMessage(error);
      appendLog({ level: "error", message: `Disconnect reported a problem: ${detail}` });
    }
  }, [appendLog]);

  const persistSettings = useCallback((next: Settings) => {
    pendingSaveRef.current = next;
    if (saveDebounceRef.current) clearTimeout(saveDebounceRef.current);
    saveDebounceRef.current = setTimeout(async () => {
      saveDebounceRef.current = null;
      const toSave = pendingSaveRef.current;
      pendingSaveRef.current = null;
      if (!toSave) return;
      const mine = ++saveSeqRef.current;
      setSaveState("saving");
      try {
        await invoke("save_settings", { settings: toSave });
        if (mine !== saveSeqRef.current) return;
        setSaveError(null);
        setSaveState("saved");
        if (savedTimerRef.current) clearTimeout(savedTimerRef.current);
        savedTimerRef.current = setTimeout(() => setSaveState("idle"), 1200);
      } catch (error) {
        if (mine !== saveSeqRef.current) return;
        const err = ipcError(error);
        setSaveError(err);
        setSaveState("dirty");
        appendLog({ level: "error", message: `Save settings failed: ${err.message}` });
      }
    }, SAVE_DEBOUNCE_MS);
  }, [appendLog]);

  const patchSettings = useCallback((patch: Partial<Settings>) => {
    if (settingsLocked) return;
    setSaveError(null);
    setSettings((prev) => applyProtocolScopedPatch(prev, patch));
  }, [settingsLocked]);

  useEffect(() => {
    const prev = settingsRef.current;
    settingsRef.current = settings;
    if (!settingsLoaded || prev === settings) return;
    setSaveState("dirty");
    persistSettings(settings);
  }, [settings, settingsLoaded, persistSettings]);

  const toggleConnection = useCallback(async () => {
    if (busyRef.current || busy) return;
    if (!running && !settingsLoaded) return;
    busyRef.current = true;
    setBusy(true);
    setTestResult(null);
    try {
      if (running) {
        await safeDisconnect();
      } else {
        setRuntime({
          status: "connecting",
          detail: "Starting official core",
          pid: null,
          endpoint: null,
          handshakeRttMs: null,
          exitInfo: null,
        });
        await invoke("connect", { settings });
      }
    } catch (error) {
      const detail = errorMessage(error);
      setRuntime({
        status: "error",
        detail,
        pid: null,
        endpoint: null,
        handshakeRttMs: null,
        exitInfo: null,
      });
      appendLog({ level: "error", message: detail });
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, [busy, running, settings, settingsLoaded, appendLog, safeDisconnect]);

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
      const outcome = parseTestOutcome(await invoke("test_connection", { settings }));
      if (!outcome) throw new Error("The connectivity check answered with something this build cannot read");
      setTestResult(outcome);
      appendLog({ level: "info", message: outcome.detail });
    } catch (error) {
      const msg = errorMessage(error);
      setTestResult({ detail: msg, latencyMs: null });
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
      applyLoadedSettings(loaded ?? null);
      if (loaded && !blocksHydration()) {
        setSettingsLoaded(true);
        appendLog({ level: "info", message: "Settings loaded from disk." });
      }
    } catch (error) {
      setSettingsLoadError(true);
      appendLog({ level: "error", message: `Retry load settings failed: ${errorMessage(error)}` });
    }
  }, [appendLog, applyLoadedSettings, blocksHydration]);

  const resetSettings = useCallback(async () => {
    if (await resetCorruptReport()) {
      clearProtocolProfiles();
      await retrySettings();
    }
  }, [resetCorruptReport, retrySettings]);

  return {
    settings,
    runtime,
    stats,
    busy,
    testBusy,
    registerBusy,
    saved: saveState,
    saveState,
    saveError,
    admin,
    testResult,
    appVersion: appVersion ?? "…",
    coreVersion: coreInfo?.version ?? null,
    coreAvailable: coreInfo?.available ?? true,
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
    settingsCorrupt,
    settingsCorruption,
    settingsCorruptionNotice,
    resetSettings,
    resetSettingsBusy,
    resetSettingsError,
    connected,
    running,
    settingsLocked,
    settingsLoaded,
    settingsLoadError,
    retrySettings,
    patchSettings,
    toggleConnection,
    registerIdentities,
    runTest,
    dismissError,
  };
}
