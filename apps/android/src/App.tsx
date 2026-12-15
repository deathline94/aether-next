import { Activity, AlertTriangle, KeyRound, Settings as SettingsIcon } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useOnline, useTheme } from "@aether/ui";
import { shouldClearLogs } from "@aether/ui/logs";
import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "@aether/ui/shared.css";
import "./App.css";
import { invoke } from "./bridge";
import { ActivityTab } from "./components/ActivityTab";
import { ConnectionTab } from "./components/ConnectionTab";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { SettingsTab } from "./components/SettingsTab";
import { redactExport, useLogs } from "./hooks/useLogs";
import { useRuntime } from "./hooks/useRuntime";
import type { LogFilter, RuntimeState, Settings, View } from "./types";

function tabResetKeys(view: View, runtime: RuntimeState, settings: Settings, logFilter: LogFilter) {
  switch (view) {
    case "home":
      return [
        runtime.status,
        runtime.detail,
        runtime.endpoint,
        runtime.exitInfo,
        settings.protocol,
        settings.transport,
        settings.routingMode,
      ];
    case "settings":
      return [
        settings.protocol,
        settings.transport,
        settings.routingMode,
        settings.httpPort,
        settings.socksPort,
        runtime.status,
      ];
    case "logs":
      return [logFilter, runtime.status];
  }
}

const navigation: { id: View; label: string; icon: typeof KeyRound }[] = [
  { id: "home", label: "Connection", icon: KeyRound },
  { id: "logs", label: "Activity", icon: Activity },
  { id: "settings", label: "Settings", icon: SettingsIcon },
];

function App() {
  const [view, setView] = useState<View>("home");
  const online = useOnline();
  const { isDark, toggleTheme } = useTheme();

  useEffect(() => {
    void invoke("set_theme", { theme: isDark ? "dark" : "light" }).catch(() => {});
  }, [isDark]);

  const {
    logs,
    logFilter,
    setLogFilter,
    appendLog,
    clearLogs,
    visibleLogs,
    hasMore,
    filterCounts,
    logEndRef,
    autoScroll,
    setAutoScroll,
  } = useLogs();

  const {
    settings,
    runtime,
    stats,
    busy,
    testBusy,
    registerBusy,
    saved,
    saveError,
    admin,
    testResult,
    appVersion,
    coreVersion,
    coreAvailable,
    updateInfo,
    updateProgress,
    updateChecking,
    updateCheckError,
    checkForUpdates,
    installUpdate,
    dismissUpdate,
    coreUpdateInfo,
    coreUpdateChecking,
    coreUpdateError,
    checkCoreUpdates,
    dismissCoreUpdate,
    settingsCorrupt,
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
  } = useRuntime(appendLog);

  const prevStatusRef = useRef(runtime.status);
  useEffect(() => {
    const prev = prevStatusRef.current;
    if (shouldClearLogs(prev, runtime.status)) clearLogs();
    prevStatusRef.current = runtime.status;
  }, [runtime.status, clearLogs]);

  const exportLogs = useCallback(async (): Promise<boolean> => {
    if (logs.length === 0) return false;
    let engineDiag = "";
    try {
      const diag = await invoke<{ summary?: string }>("diagnostics");
      engineDiag = typeof diag?.summary === "string" ? diag.summary : JSON.stringify(diag ?? "");
    } catch {
      engineDiag = "(diagnostics unavailable)";
    }
    const headerLines = [
      `Aether Next ${appVersion} (Core ${coreVersion ?? "unknown"}) — Diagnostics`,
      `Status: ${runtime.status}${runtime.endpoint ? ` (${runtime.endpoint})` : ""}${runtime.exitInfo ? ` | Exit: ${runtime.exitInfo}` : ""}`,
      `Protocol: ${settings.protocol}/${settings.transport} | Routing: ${settings.routingMode}`,
    ];
    const logLines = logs.map((l) => `${new Date(l.ts).toISOString()}\t${l.level}\t${l.message}`);
    const text = redactExport(
      [...headerLines, ...(engineDiag ? [engineDiag] : []), "--- Log ---", ...logLines].join("\n"),
    );
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fallback below
      }
    }
    try {
      const textarea = document.createElement("textarea");
      textarea.value = text;
      textarea.style.position = "fixed";
      textarea.style.top = "0";
      textarea.style.left = "0";
      textarea.style.opacity = "0";
      textarea.style.pointerEvents = "none";
      document.body.appendChild(textarea);
      textarea.focus();
      textarea.select();
      const success = document.execCommand("copy");
      document.body.removeChild(textarea);
      if (success) return true;
    } catch {
      // Fallback failed
    }
    appendLog({ level: "warn", message: "Clipboard copy failed" });
    return false;
  }, [logs, appVersion, coreVersion, runtime, settings, appendLog]);

  const handleRetrySettings = useCallback(() => void retrySettings(), [retrySettings]);
  const handleResetSettings = useCallback(() => void resetSettings(), [resetSettings]);
  const corruptProp = useMemo(
    () =>
      settingsCorrupt
        ? {
            notice: settingsCorruptionNotice ?? "",
            busy: resetSettingsBusy,
            onReset: handleResetSettings,
          }
        : undefined,
    [settingsCorrupt, settingsCorruptionNotice, resetSettingsBusy, handleResetSettings],
  );

  return (
    <div className="android-shell">
      <main className="mobile-workspace">
        <h1 className="sr-only">{navigation.find((n) => n.id === view)?.label ?? "Connection"}</h1>
        {settingsCorrupt && (
          <div className="error-banner" role="alert">
            <div className="error-banner-content">
              <AlertTriangle size={16} aria-hidden="true" />
              <div>
                <strong>Saved Settings Corrupt</strong>
                <span>{settingsCorruptionNotice}</span>
                {resetSettingsError && <span>Reset refused — {resetSettingsError.message}</span>}
              </div>
            </div>
            <button
              type="button"
              className="banner-action"
              onClick={() => void resetSettings()}
              disabled={resetSettingsBusy}
            >
              {resetSettingsBusy ? "Resetting…" : "Reset settings"}
            </button>
          </div>
        )}

        {view === "home" && (
          <ErrorBoundary label="Connection tab" resetKeys={tabResetKeys("home", runtime, settings, logFilter)}>
            <ConnectionTab
              settings={settings}
              runtime={runtime}
              stats={stats}
              busy={busy}
              testBusy={testBusy}
              connected={connected}
              running={running}
              settingsLocked={settingsLocked}
              settingsLoaded={settingsLoaded}
              admin={admin}
              online={online}
              testResult={testResult}
              appVersion={appVersion}
              coreVersion={coreVersion}
              coreAvailable={coreAvailable}
              isDark={isDark}
              onToggleTheme={toggleTheme}
              updateInfo={updateInfo}
              updateProgress={updateProgress}
              installUpdate={installUpdate}
              dismissUpdate={dismissUpdate}
              coreUpdateInfo={coreUpdateInfo}
              dismissCoreUpdate={dismissCoreUpdate}
              toggleConnection={toggleConnection}
              patchSettings={patchSettings}
              runTest={runTest}
              dismissError={dismissError}
              appendLog={appendLog}
            />
          </ErrorBoundary>
        )}

        {view === "logs" && (
          <ErrorBoundary label="Activity tab" resetKeys={tabResetKeys("logs", runtime, settings, logFilter)}>
            <ActivityTab
              visibleLogs={visibleLogs}
              hasMore={hasMore}
              filterCounts={filterCounts}
              logFilter={logFilter}
              setLogFilter={setLogFilter}
              logEndRef={logEndRef}
              autoScroll={autoScroll}
              setAutoScroll={setAutoScroll}
              exportLogs={exportLogs}
              clearLogs={clearLogs}
              status={runtime.status}
            />
          </ErrorBoundary>
        )}

        {view === "settings" && (
          <ErrorBoundary
            label="Settings tab"
            resetKeys={tabResetKeys("settings", runtime, settings, logFilter)}
            onRetry={handleRetrySettings}
          >
            <SettingsTab
              settings={settings}
              settingsLocked={settingsLocked}
              settingsLoaded={settingsLoaded}
              settingsLoadError={settingsLoadError}
              retrySettings={retrySettings}
              saved={saved}
              saveError={saveError}
              admin={admin}
              appVersion={appVersion}
              coreVersion={coreVersion}
              isDark={isDark}
              onToggleTheme={toggleTheme}
              updateInfo={updateInfo}
              updateProgress={updateProgress}
              updateChecking={updateChecking}
              updateCheckError={updateCheckError}
              onCheckUpdates={checkForUpdates}
              onInstallUpdate={installUpdate}
              coreUpdateInfo={coreUpdateInfo}
              coreUpdateChecking={coreUpdateChecking}
              coreUpdateError={coreUpdateError}
              onCheckCoreUpdates={checkCoreUpdates}
              registerBusy={registerBusy}
              onRegisterIdentities={registerIdentities}
              patchSettings={patchSettings}
              corrupt={corruptProp}
            />
          </ErrorBoundary>
        )}
      </main>

      <nav className="mobile-bottom-nav" aria-label="Primary navigation">
        {navigation.map(({ id, label, icon: Icon }) => {
          const active = view === id;
          return (
            <button
              key={id}
              type="button"
              className={`bottom-nav-tab ${active ? "active" : ""}`}
              aria-current={active ? "page" : undefined}
              onClick={() => setView(id)}
            >
              <span className="bottom-nav-pill">
                <Icon size={18} strokeWidth={2} aria-hidden="true" />
                {id === "logs" && logs.length > 0 && (
                  <span className="nav-dot-badge" aria-label={`${logs.length} log entries`} />
                )}
              </span>
              <span className="bottom-nav-label">{label}</span>
            </button>
          );
        })}
      </nav>
    </div>
  );
}

export default App;
