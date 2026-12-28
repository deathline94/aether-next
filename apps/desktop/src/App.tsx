import { Radio, ScrollText, Settings as SettingsIcon } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useOnline, useTheme } from "@aether/ui";
import { AetherMark, ThemeToggleButton } from "@aether/ui/components/ui";
import { shouldClearLogs } from "@aether/ui/logs";
import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "@aether/ui/shared.css";
import "./App.css";
import { ActivityTab } from "./components/ActivityTab";
import { ConnectionTab } from "./components/ConnectionTab";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { SettingsTab } from "./components/SettingsTab";
import { useDesktopWindow } from "./hooks/useDesktopWindow";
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

const navigation: { id: View; label: string; icon: typeof Radio }[] = [
  { id: "home", label: "Connection", icon: Radio },
  { id: "logs", label: "Activity", icon: ScrollText },
  { id: "settings", label: "Settings", icon: SettingsIcon },
];

export function App() {
  const [view, setView] = useState<View>("home");
  const online = useOnline();
  const { theme, isDark, setTheme, toggleTheme } = useTheme();
  const { maximized, minimize: winMinimize, toggleMaximize: winMaximize, close: winClose } = useDesktopWindow();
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
    dirty,
    saveError,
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
  } = useRuntime(appendLog);

  const prevStatusRef = useRef(runtime.status);
  useEffect(() => {
    const prev = prevStatusRef.current;
    if (shouldClearLogs(prev, runtime.status)) clearLogs();
    prevStatusRef.current = runtime.status;
  }, [runtime.status, clearLogs]);

  const viewHeadingRef = useRef<HTMLHeadingElement>(null);
  const previousViewRef = useRef(view);
  useEffect(() => {
    if (previousViewRef.current === view) return;
    previousViewRef.current = view;
    viewHeadingRef.current?.focus();
  }, [view]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.ctrlKey || event.altKey || event.metaKey || event.shiftKey) return;
      const tag = (event.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      const targetView = navigation[Number(event.key) - 1]?.id;
      if (targetView) setView(targetView);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const exportLogs = useCallback(async (): Promise<boolean> => {
    if (logs.length === 0) return false;
    const headerLines = [
      `Aether Next ${appVersion} (Core ${coreVersion ?? "unknown"}) — Diagnostics`,
      `Status: ${runtime.status}${runtime.endpoint ? ` (${runtime.endpoint})` : ""}${runtime.exitInfo ? ` | Exit: ${runtime.exitInfo}` : ""}`,
      `Protocol: ${settings.protocol}/${settings.transport} | Routing: ${settings.routingMode}`,
    ];
    let engineDiag = "";
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      const rawDiag = await invoke<unknown>("diagnostics");
      engineDiag = typeof rawDiag === "string" ? rawDiag : JSON.stringify(rawDiag ?? "");
    } catch {
      engineDiag = "(diagnostics unavailable)";
    }
    const logLines = logs.map((l) => `${new Date(l.ts).toISOString()}\t${l.level}\t${l.message}`);
    const full = [
      ...headerLines,
      ...(engineDiag ? ["# engine diagnostics", engineDiag] : []),
      "--- Log ---",
      ...logLines,
    ].join("\n");
    const redacted = redactExport(full);
    try {
      await navigator.clipboard.writeText(redacted);
      return true;
    } catch {
      appendLog({ level: "warn", message: "Clipboard copy failed" });
      return false;
    }
  }, [logs, appVersion, coreVersion, runtime, settings, appendLog]);

  return (
    <div className="desktop-frame">
      <header className="titlebar-strip" data-tauri-drag-region>
        <div className="titlebar-drag" data-tauri-drag-region />
        <div className="window-controls">
          <button type="button" className="window-ctrl-btn" onClick={winMinimize} aria-label="Minimize window">
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
              <path d="M1 5h8" stroke="currentColor" strokeWidth="1" />
            </svg>
          </button>
          <button
            type="button"
            className="window-ctrl-btn"
            onClick={winMaximize}
            aria-label={maximized ? "Restore window" : "Maximize window"}
          >
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
              {maximized ? (
                <path d="M3 3V1.5h5.5V7H7M1.5 3H7v5.5H1.5z" fill="none" stroke="currentColor" strokeWidth="1" />
              ) : (
                <rect x="1.5" y="1.5" width="7" height="7" fill="none" stroke="currentColor" strokeWidth="1" />
              )}
            </svg>
          </button>
          <button type="button" className="window-ctrl-btn close" onClick={winClose} aria-label="Close window">
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
              <path d="M1.5 1.5l7 7M8.5 1.5l-7 7" stroke="currentColor" strokeWidth="1.1" strokeLinecap="round" />
            </svg>
          </button>
        </div>
      </header>

      <main className="app-shell">
        <aside className="sidebar">
          <div className="brand">
            <AetherMark size={28} />
            <strong className="brand-title">Aether Next</strong>
          </div>

          <nav aria-label="Main" className="nav-group">
            {navigation.map(({ id, label, icon: Icon }) => {
              const active = view === id;
              return (
                <button
                  key={id}
                  type="button"
                  className={`nav-pill ${active ? "active" : ""}`}
                  aria-current={active ? "page" : undefined}
                  onClick={() => setView(id)}
                >
                  <span className="nav-pill-icon">
                    <Icon size={15} strokeWidth={2} aria-hidden="true" />
                  </span>
                  <span className="nav-pill-label">{label}</span>
                  {id === "logs" && logs.length > 0 && (
                    <span className="log-count-badge tabular-nums" aria-label={`${logs.length} log entries`}>
                      {logs.length > 99 ? "99+" : logs.length}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="sidebar-footer">
            <span className="version-tag tabular-nums">
              v{appVersion}{coreVersion ? ` · Core v${coreVersion}` : ""}
            </span>
            <ThemeToggleButton isDark={isDark} onToggle={toggleTheme} />
          </div>
        </aside>

        <section className="workspace" aria-label={navigation.find((n) => n.id === view)?.label}>
          <h1 className="sr-only" ref={viewHeadingRef} tabIndex={-1}>
            {navigation.find((n) => n.id === view)?.label ?? "Connection"}
          </h1>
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
                online={online}
                testResult={testResult}
                coreVersion={coreVersion}
                coreAvailable={coreAvailable}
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
              onRetry={() => void retrySettings()}
            >
              <SettingsTab
                settings={settings}
                settingsLocked={settingsLocked}
                settingsLoaded={settingsLoaded}
                settingsLoadError={settingsLoadError}
                retrySettings={retrySettings}
                resetSettings={resetSettings}
                saved={saved}
                dirty={dirty}
                saveError={saveError}
                appVersion={appVersion}
                coreVersion={coreVersion}
                theme={theme}
                onChangeTheme={setTheme}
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
              />
            </ErrorBoundary>
          )}
        </section>
      </main>
    </div>
  );
}

export default App;
