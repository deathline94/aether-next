import { useCallback, useEffect, useRef, useState } from "react";
import {
  parseCoreUpdateInfo,
  parseUpdateInfo,
  parseUpdateProgress,
  type CoreUpdateInfo,
  type InstallOutcome,
  type UpdateInfo,
  type UpdateProgress,
} from "../update";

export interface InlineUpdaterDeps {
  appVersion: string | null;
  fallbackVersion: string;
  connected: boolean;
  routingMode: string;
  httpPort: number;
  httpProxyEnabled?: boolean;
  checkUpdateCmd: (args: { httpPort: number | null; useLocalProxy: boolean }) => Promise<unknown>;
  checkCoreUpdateCmd?: (args: { httpPort: number | null; useLocalProxy: boolean }) => Promise<unknown>;
  downloadInstallCmd: (args: {
    assetUrl: string;
    assetName: string;
    sha256: string | null;
    httpPort: number;
    useLocalProxy: boolean;
  }) => Promise<InstallOutcome>;
  listenEvent: <T>(event: string, handler: (event: { payload: T }) => void) => Promise<() => void>;
  formatError: (err: unknown) => string;
  appendLog: (entry: { level: "info" | "warn" | "error"; message: string }) => void;
}

export interface InlineUpdaterState {
  updateInfo: UpdateInfo | null;
  updateProgress: UpdateProgress | null;
  updateChecking: boolean;
  updateDismissed: boolean;
  updateCheckError: string | null;
  coreUpdateInfo: CoreUpdateInfo | null;
  coreUpdateChecking: boolean;
  coreUpdateDismissed: boolean;
  coreUpdateError: string | null;
  checkForUpdates: () => Promise<void>;
  checkCoreUpdates: () => Promise<void>;
  installUpdate: () => Promise<void>;
  dismissUpdate: () => void;
  dismissCoreUpdate: () => void;
}

/**
 * Shared startup and manual update checker for Desktop and Android.
 * Checks both the Aether Next GUI release (inline install) and the official
 * CluvexStudio/Aether core release (informational notice only; never auto-updates core).
 */
export function useInlineUpdater({
  appVersion,
  fallbackVersion,
  connected,
  routingMode,
  httpPort,
  httpProxyEnabled = true,
  checkUpdateCmd,
  checkCoreUpdateCmd,
  downloadInstallCmd,
  listenEvent,
  formatError,
  appendLog,
}: InlineUpdaterDeps): InlineUpdaterState {
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgress | null>(null);
  const [updateChecking, setUpdateChecking] = useState(false);
  const [updateDismissed, setUpdateDismissed] = useState(false);
  const [updateCheckError, setUpdateCheckError] = useState<string | null>(null);

  const [coreUpdateInfo, setCoreUpdateInfo] = useState<CoreUpdateInfo | null>(null);
  const [coreUpdateChecking, setCoreUpdateChecking] = useState(false);
  const [coreUpdateDismissed, setCoreUpdateDismissed] = useState(false);
  const [coreUpdateError, setCoreUpdateError] = useState<string | null>(null);

  const startupCheckedRef = useRef(false);
  const succeededGuiCheckRef = useRef(false);
  const succeededCoreCheckRef = useRef(false);
  const connectedRetryRef = useRef(false);
  const checkingGuiRef = useRef(false);
  const checkingCoreRef = useRef(false);
  const installingRef = useRef(false);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void listenEvent<unknown>("update-progress", (event) => {
      if (disposed) return;
      const parsed = parseUpdateProgress(event.payload);
      if (parsed) setUpdateProgress(parsed);
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [listenEvent]);

  const runGuiCheck = useCallback(
    async (silent: boolean) => {
      if (checkingGuiRef.current) return;
      checkingGuiRef.current = true;
      setUpdateChecking(true);
      if (!silent) setUpdateCheckError(null);
      try {
        const useLocalProxy = connected && routingMode !== "tun" && httpProxyEnabled;
        const raw = await checkUpdateCmd({
          httpPort: useLocalProxy ? httpPort : null,
          useLocalProxy,
        });
        const parsed = parseUpdateInfo(raw);
        if (!parsed) {
          throw new Error("Update check returned an unexpected payload.");
        }
        setUpdateInfo(parsed);
        setUpdateCheckError(null);
        succeededGuiCheckRef.current = true;
        if (parsed.available) {
          setUpdateDismissed(false);
          appendLog({
            level: "info",
            message: `GUI update available: v${parsed.latestVersion} (${parsed.assetName})`,
          });
        } else if (!silent) {
          appendLog({
            level: "info",
            message: `Aether Next v${parsed.currentVersion} is up to date.`,
          });
        }
      } catch (err) {
        const msg = formatError(err);
        if (!silent) {
          setUpdateCheckError(msg);
          appendLog({ level: "warn", message: `GUI update check failed: ${msg}` });
        }
      } finally {
        checkingGuiRef.current = false;
        setUpdateChecking(false);
      }
    },
    [appendLog, checkUpdateCmd, connected, formatError, httpPort, httpProxyEnabled, routingMode],
  );

  const runCoreCheck = useCallback(
    async (silent: boolean) => {
      if (!checkCoreUpdateCmd || checkingCoreRef.current) return;
      checkingCoreRef.current = true;
      setCoreUpdateChecking(true);
      if (!silent) setCoreUpdateError(null);
      try {
        const useLocalProxy = connected && routingMode !== "tun" && httpProxyEnabled;
        const raw = await checkCoreUpdateCmd({
          httpPort: useLocalProxy ? httpPort : null,
          useLocalProxy,
        });
        const parsed = parseCoreUpdateInfo(raw);
        if (!parsed) {
          throw new Error("Core update check returned an unexpected payload.");
        }
        setCoreUpdateInfo(parsed);
        setCoreUpdateError(null);
        succeededCoreCheckRef.current = true;
        if (parsed.available) {
          setCoreUpdateDismissed(false);
          appendLog({
            level: "info",
            message: `Official CluvexStudio/Aether core v${parsed.latestVersion} is out (bundled v${parsed.currentVersion}).`,
          });
        } else if (!silent) {
          appendLog({
            level: "info",
            message: `Official Aether core v${parsed.currentVersion} matches latest upstream.`,
          });
        }
      } catch (err) {
        const msg = formatError(err);
        if (!silent) {
          setCoreUpdateError(msg);
          appendLog({ level: "warn", message: `Core update check failed: ${msg}` });
        }
      } finally {
        checkingCoreRef.current = false;
        setCoreUpdateChecking(false);
      }
    },
    [appendLog, checkCoreUpdateCmd, connected, formatError, httpPort, httpProxyEnabled, routingMode],
  );

  // Auto-check both GUI and Core once on startup once real appVersion is hydrated,
  // and retry once after tunnel connects if initial checks failed pre-tunnel.
  useEffect(() => {
    if (!appVersion || appVersion === fallbackVersion) return;
    if (!startupCheckedRef.current) {
      startupCheckedRef.current = true;
      void Promise.allSettled([runGuiCheck(true), runCoreCheck(true)]);
      return;
    }
    if (
      connected &&
      !connectedRetryRef.current &&
      (!succeededGuiCheckRef.current || (Boolean(checkCoreUpdateCmd) && !succeededCoreCheckRef.current))
    ) {
      connectedRetryRef.current = true;
      void Promise.allSettled([
        !succeededGuiCheckRef.current ? runGuiCheck(true) : Promise.resolve(),
        checkCoreUpdateCmd && !succeededCoreCheckRef.current ? runCoreCheck(true) : Promise.resolve(),
      ]);
    }
  }, [appVersion, checkCoreUpdateCmd, connected, fallbackVersion, runCoreCheck, runGuiCheck]);

  const checkForUpdates = useCallback(async () => {
    await Promise.allSettled([runGuiCheck(false), runCoreCheck(false)]);
  }, [runCoreCheck, runGuiCheck]);

  const checkCoreUpdates = useCallback(() => runCoreCheck(false), [runCoreCheck]);

  const installUpdate = useCallback(async () => {
    if (installingRef.current || !updateInfo || !updateInfo.available || !updateInfo.assetUrl) return;
    installingRef.current = true;
    setUpdateProgress({
      stage: "downloading",
      downloadedBytes: 0,
      totalBytes: updateInfo.assetSize,
      percent: 0,
      message: "Starting update download...",
    });
    try {
      const useLocalProxy = connected && routingMode !== "tun" && httpProxyEnabled;
      const outcome = await downloadInstallCmd({
        assetUrl: updateInfo.assetUrl,
        assetName: updateInfo.assetName,
        sha256: updateInfo.sha256,
        httpPort,
        useLocalProxy,
      });
      if (outcome?.status === "permission_required") {
        setUpdateProgress({
          stage: "permission_required",
          downloadedBytes: 100,
          totalBytes: 100,
          percent: 100,
          message: "Allow 'Install unknown apps', then tap Install update.",
        });
      } else if (outcome?.status === "restarting") {
        setUpdateProgress({
          stage: "installing",
          downloadedBytes: 100,
          totalBytes: 100,
          percent: 100,
          message: "Applying update and restarting...",
        });
      } else {
        setUpdateProgress({
          stage: "installing",
          downloadedBytes: 100,
          totalBytes: 100,
          percent: 100,
          message: "Installer launched.",
        });
      }
    } catch (err) {
      const msg = formatError(err);
      setUpdateProgress({
        stage: "error",
        downloadedBytes: 0,
        totalBytes: 0,
        percent: 0,
        message: msg,
      });
      appendLog({ level: "error", message: `Update install failed: ${msg}` });
    } finally {
      installingRef.current = false;
    }
  }, [appendLog, connected, downloadInstallCmd, formatError, httpPort, httpProxyEnabled, routingMode, updateInfo]);

  const dismissUpdate = useCallback(() => setUpdateDismissed(true), []);
  const dismissCoreUpdate = useCallback(() => setCoreUpdateDismissed(true), []);

  return {
    updateInfo: updateDismissed ? null : updateInfo,
    updateProgress,
    updateChecking,
    updateDismissed,
    updateCheckError,
    coreUpdateInfo: coreUpdateDismissed ? null : coreUpdateInfo,
    coreUpdateChecking,
    coreUpdateDismissed,
    coreUpdateError,
    checkForUpdates,
    checkCoreUpdates,
    installUpdate,
    dismissUpdate,
    dismissCoreUpdate,
  };
}
