import { invoke } from "@tauri-apps/api/core";
import {
  AlertTriangle,
  Check,
  FolderGit2,
  HardDrive,
  Lock,
  Radio,
  RotateCcw,
  Settings2,
  Wifi,
  X,
} from "lucide-react";
import { memo, useEffect, useState } from "react";
import {
  CoreSettingsSections,
  CoreUpdateSettingsRow,
  coreReleasePageUrl,
  UpdateSettingsRow,
  type CoreUpdateInfo,
  type RegisterTarget,
  type ThemeMode,
  type UpdateInfo,
  type UpdateProgress,
} from "@aether/ui";
import {
  BIND_HOST_OPTIONS,
  BIND_HOSTS,
  IP_FAMILY_OPTIONS,
  SCAN_MODE_OPTIONS,
  TRANSPORT_OPTIONS,
  TUNNEL_PROTOCOL_OPTIONS,
  oneOf,
} from "@aether/ui/enums";
import type { IpcError } from "../ipcError";
import type { Settings } from "../types";
import { NumberField, Segmented, Toggle } from "./ui";

export function commitPath(draft: string, persisted: string): string | null {
  const trimmed = draft.trim();
  return trimmed === persisted ? null : trimmed;
}

const DESKTOP_ROUTING_OPTIONS = [
  { value: "system-proxy", label: "System Proxy (WinINET)" },
  { value: "proxy-only", label: "Proxy Only (Local Listeners)" },
] as const;

const THEME_MODES = ["system", "light", "dark"] as const;
const THEME_OPTIONS = [
  { value: "system", label: "System" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
] as const;

interface SettingsTabProps {
  settings: Settings;
  settingsLocked: boolean;
  settingsLoaded: boolean;
  settingsLoadError?: boolean;
  retrySettings?: () => void | Promise<void>;
  resetSettings?: () => void | Promise<void>;
  saved: boolean;
  dirty?: boolean;
  saveError?: IpcError | null;
  appVersion?: string;
  coreVersion?: string | null;
  theme?: ThemeMode;
  onChangeTheme?: (theme: ThemeMode) => void;
  updateInfo?: UpdateInfo | null;
  updateProgress?: UpdateProgress | null;
  updateChecking?: boolean;
  updateCheckError?: string | null;
  onCheckUpdates?: () => void | Promise<void>;
  onInstallUpdate?: () => void | Promise<void>;
  coreUpdateInfo?: CoreUpdateInfo | null;
  coreUpdateChecking?: boolean;
  coreUpdateError?: string | null;
  onCheckCoreUpdates?: () => void | Promise<void>;
  registerBusy?: boolean;
  onRegisterIdentities?: (which: RegisterTarget) => Promise<string | null>;
  patchSettings: (patch: Partial<Settings>) => void;
}

function SettingsTabImpl({
  settings,
  settingsLocked,
  settingsLoaded,
  settingsLoadError,
  retrySettings,
  resetSettings,
  saved,
  dirty = false,
  saveError,
  appVersion = "1.3.28",
  coreVersion = null,
  theme = "system",
  onChangeTheme,
  updateInfo = null,
  updateProgress = null,
  updateChecking = false,
  updateCheckError = null,
  onCheckUpdates,
  onInstallUpdate,
  coreUpdateInfo = null,
  coreUpdateChecking = false,
  coreUpdateError = null,
  onCheckCoreUpdates,
  registerBusy = false,
  onRegisterIdentities,
  patchSettings,
}: SettingsTabProps) {
  const portsCollide = settings.httpProxyEnabled && settings.httpPort === settings.socksPort;
  const rejected = (field: string) => saveError?.field === field;
  const [pathDraft, setPathDraft] = useState(settings.enginePath);
  useEffect(() => {
    setPathDraft(settings.enginePath);
  }, [settings.enginePath]);

  return (
    <div className="settings-view">
      {settingsLoadError && (
        <div className="error-banner" role="alert">
          <div className="error-banner-content">
            <AlertTriangle size={16} aria-hidden="true" />
            <div>
              <strong>SETTINGS HYDRATION FAILED</strong>
              <span>Could not read settings from disk; defaults are shown read-only until Retry succeeds.</span>
            </div>
          </div>
          {retrySettings && (
            <button type="button" onClick={() => void retrySettings()} className="banner-action">
              Retry
            </button>
          )}
        </div>
      )}

      {!settingsLoaded ? (
        <div className="locked-notice" role="status" aria-live="polite">
          <Lock size={14} aria-hidden="true" />
          <span>{settingsLoadError ? "Configuration locked — retry loading settings to edit" : "Loading configuration…"}</span>
        </div>
      ) : settingsLocked ? (
        <div className="locked-notice" role="status" aria-live="polite">
          <Lock size={14} aria-hidden="true" />
          <span>Configuration locked while official Aether core is active — disconnect to modify settings</span>
        </div>
      ) : null}

      <section className="nordic-card">
        <div className="section-heading">
          <div>
            <p className="panel-eyebrow">TUNNEL &amp; DISCOVERY</p>
            <h2 className="nordic-card-title">Protocol Parameters</h2>
          </div>
          <Radio size={18} className="panel-head-icon" aria-hidden="true" />
        </div>

        <div className="setting-row">
          <div>
            <strong>Carrier Protocol</strong>
            <span>Official CluvexStudio/Aether tunnel mode (--protocol / --tor / --psiphon)</span>
          </div>
          <Segmented
            label="Carrier protocol"
            disabled={settingsLocked}
            value={settings.protocol}
            options={TUNNEL_PROTOCOL_OPTIONS}
            onChange={(protocol) => patchSettings({ protocol })}
          />
        </div>

        {(settings.protocol === "masque" || settings.protocol === "mim") && (
          <div className="setting-row">
            <div>
              <strong>MASQUE Framing</strong>
              <span>HTTP/3 (QUIC) or HTTP/2 over TLS where UDP is blocked</span>
            </div>
            <Segmented
              label="MASQUE transport"
              disabled={settingsLocked}
              value={settings.transport}
              options={TRANSPORT_OPTIONS}
              onChange={(transport) => patchSettings({ transport })}
            />
          </div>
        )}

        <div className="setting-row">
          <label htmlFor="field-scan-mode" className="port-field-block">
            <strong>Endpoint Scan Mode</strong>
            <span className="field-hint">Official gateway discovery depth (--scan)</span>
          </label>
          <select
            id="field-scan-mode"
            disabled={settingsLocked}
            aria-label="Endpoint scan mode"
            className="tactical-select"
            value={settings.scanMode}
            onChange={(e) =>
              patchSettings({
                scanMode: oneOf(
                  e.target.value,
                  ["turbo", "balanced", "thorough", "verified", "ironclad"] as const,
                  "balanced",
                ),
              })
            }
          >
            {SCAN_MODE_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div className="setting-row">
          <div>
            <strong>IP Address Family</strong>
            <span>Cloudflare edge candidate IP pool (--ip)</span>
          </div>
          <Segmented
            label="IP pool family"
            disabled={settingsLocked}
            value={settings.ipVersion}
            options={IP_FAMILY_OPTIONS}
            onChange={(ipVersion) => patchSettings({ ipVersion })}
          />
        </div>

        <div className="setting-row">
          <div>
            <strong>Quick Reconnect Cache</strong>
            <span>Try the last working gateway first on reconnect (--quick-reconnect)</span>
          </div>
          <Toggle
            label="Quick reconnect cache"
            checked={settings.quickReconnect}
            disabled={settingsLocked}
            onChange={(quickReconnect) => patchSettings({ quickReconnect })}
          />
        </div>
      </section>

      <section className="nordic-card">
        <div className="section-heading">
          <div>
            <p className="panel-eyebrow">ROUTING &amp; SHELL</p>
            <h2 className="nordic-card-title">System Routing &amp; Listeners</h2>
          </div>
          <Wifi size={18} className="panel-head-icon" aria-hidden="true" />
        </div>

        <div className="setting-row">
          <label htmlFor="field-routing-mode" className="port-field-block">
            <strong>Routing Mode</strong>
            <span className="field-hint">Configure Windows System Proxy (WinINET) or local ports only</span>
          </label>
          <select
            id="field-routing-mode"
            disabled={settingsLocked}
            aria-label="Routing mode"
            className="tactical-select"
            value={settings.routingMode === "proxy-only" ? "proxy-only" : "system-proxy"}
            onChange={(e) =>
              patchSettings({
                routingMode: oneOf(e.target.value, ["system-proxy", "proxy-only"] as const, "system-proxy"),
              })
            }
          >
            {DESKTOP_ROUTING_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div className="setting-row">
          <div>
            <strong>Bypass Local Network (LAN)</strong>
            <span>Allow direct access to routers, printers, NAS, and local devices while connected</span>
          </div>
          <Toggle
            label="Bypass local network (LAN)"
            checked={settings.bypassLan}
            disabled={settingsLocked}
            onChange={(bypassLan) => patchSettings({ bypassLan })}
          />
        </div>

        <div className="setting-row">
          <div>
            <strong>Listener Bind Host</strong>
            <span>Loopback only (127.0.0.1) or all interfaces for LAN sharing (0.0.0.0)</span>
          </div>
          <Segmented
            label="Listener bind host"
            disabled={settingsLocked}
            value={settings.bindHost}
            options={BIND_HOST_OPTIONS}
            onChange={(bindHost) => patchSettings({ bindHost: oneOf(bindHost, BIND_HOSTS, "127.0.0.1") })}
          />
        </div>

        <div className="setting-row">
          <div>
            <strong>Enable HTTP Proxy Listener</strong>
            <span>Expose local HTTP/HTTPS CONNECT listener alongside SOCKS5 (--http-proxy)</span>
          </div>
          <Toggle
            label="Enable HTTP proxy listener"
            checked={settings.httpProxyEnabled}
            disabled={settingsLocked}
            onChange={(httpProxyEnabled) => patchSettings({ httpProxyEnabled })}
          />
        </div>

        <div className="setting-row input-row">
          {settings.httpProxyEnabled && (
            <div className="port-field-block">
              <label htmlFor="field-http-proxy-port">
                <strong>HTTP Proxy Port</strong>
                <span className="field-hint">1024–65535</span>
              </label>
              <NumberField
                id="field-http-proxy-port"
                label="HTTP proxy port"
                min={1024}
                max={65535}
                step={1}
                disabled={settingsLocked}
                value={settings.httpPort}
                invalid={rejected("httpPort")}
                onCommit={(httpPort) => patchSettings({ httpPort })}
              />
            </div>
          )}
          <div className="port-field-block">
            <label htmlFor="field-socks5-proxy-port">
              <strong>SOCKS5 Proxy Port</strong>
              <span className="field-hint">1024–65535</span>
            </label>
            <NumberField
              id="field-socks5-proxy-port"
              label="SOCKS5 proxy port"
              min={1024}
              max={65535}
              step={1}
              disabled={settingsLocked}
              value={settings.socksPort}
              invalid={rejected("socksPort")}
              onCommit={(socksPort) => patchSettings({ socksPort })}
            />
          </div>
        </div>

        {portsCollide && (
          <div className="port-collision-alert" role="alert">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>HTTP and SOCKS5 ports cannot share port {settings.httpPort}.</span>
          </div>
        )}
      </section>

      <section className="nordic-card">
        <div className="section-heading">
          <div>
            <p className="panel-eyebrow">DESKTOP SHELL</p>
            <h2 className="nordic-card-title">Appearance, Startup &amp; Binary</h2>
          </div>
          <Settings2 size={18} className="panel-head-icon" aria-hidden="true" />
        </div>

        {onChangeTheme && (
          <div className="setting-row">
            <div>
              <strong>Appearance</strong>
              <span>Follow system theme automatically or force Light or Dark</span>
            </div>
            <Segmented
              label="Appearance"
              value={theme}
              options={THEME_OPTIONS}
              onChange={(next) => onChangeTheme(oneOf(next, THEME_MODES, "system"))}
            />
          </div>
        )}

        <div className="setting-row">
          <div>
            <strong>Launch at Windows Sign-In</strong>
            <span>Start Aether Next automatically when you sign in</span>
          </div>
          <Toggle
            label="Launch at Windows sign-in"
            checked={settings.launchAtLogin}
            disabled={settingsLocked}
            onChange={(launchAtLogin) => patchSettings({ launchAtLogin })}
          />
        </div>

        <div className="setting-row">
          <div>
            <strong>Start Minimized to Tray</strong>
            <span>Keep window hidden on startup until opened from the system tray</span>
          </div>
          <Toggle
            label="Start minimized to tray"
            checked={settings.startMinimized}
            disabled={settingsLocked}
            onChange={(startMinimized) => patchSettings({ startMinimized })}
          />
        </div>

        <div className="setting-row">
          <div>
            <strong>Connect on Startup</strong>
            <span>Automatically connect using your saved settings when Aether Next starts</span>
          </div>
          <Toggle
            label="Connect on startup"
            checked={settings.connectOnStartup}
            disabled={settingsLocked}
            onChange={(connectOnStartup) => patchSettings({ connectOnStartup })}
          />
        </div>

        <div className="setting-row">
          <label htmlFor="field-engine-path" className="port-field-block">
            <strong>Official Core Path Override</strong>
            <span className="field-hint">Optional path to aether.exe (blank uses bundled v2.5.0)</span>
          </label>
          <div className="tactical-input-wrapper">
            <FolderGit2 size={15} className="input-affix-icon" aria-hidden="true" />
            <input
              id="field-engine-path"
              disabled={settingsLocked}
              aria-label="Engine path"
              placeholder="Bundled official binary"
              className="tactical-text-input"
              value={pathDraft}
              onChange={(e) => setPathDraft(e.target.value)}
              onBlur={() => {
                const next = commitPath(pathDraft, settings.enginePath);
                if (next !== null) patchSettings({ enginePath: next });
              }}
              onKeyDown={(e) => {
                if (e.key !== "Enter") return;
                const next = commitPath(pathDraft, settings.enginePath);
                if (next !== null) patchSettings({ enginePath: next });
              }}
            />
          </div>
        </div>
      </section>

      <CoreSettingsSections
        settings={settings}
        settingsLocked={settingsLocked}
        rejected={rejected}
        registerBusy={registerBusy}
        onRegisterIdentities={onRegisterIdentities}
        patchSettings={patchSettings}
      />

      <section className="nordic-card">
        <div className="section-heading">
          <div>
            <p className="panel-eyebrow">UPDATES</p>
            <h2 className="nordic-card-title">GUI &amp; Official Core Version</h2>
          </div>
          <HardDrive size={18} className="panel-head-icon" aria-hidden="true" />
        </div>

        {onCheckUpdates && (
          <UpdateSettingsRow
            appVersion={appVersion}
            updateInfo={updateInfo}
            updateProgress={updateProgress}
            updateChecking={updateChecking}
            updateCheckError={updateCheckError}
            onCheck={onCheckUpdates}
            onInstall={onInstallUpdate}
          />
        )}

        {onCheckCoreUpdates && (
          <CoreUpdateSettingsRow
            coreVersion={coreVersion}
            coreUpdateInfo={coreUpdateInfo}
            coreUpdateChecking={coreUpdateChecking}
            coreUpdateError={coreUpdateError}
            onCheck={onCheckCoreUpdates}
            onOpenRelease={(url) => void invoke("plugin:opener|open_url", { url: coreReleasePageUrl(url) })}
          />
        )}
      </section>

      {saveError && (
        <div className="error-banner" role="alert">
          <div className="error-banner-content">
            <X size={16} aria-hidden="true" />
            <span>AUTO-SAVE REJECTED — {saveError.message}</span>
          </div>
        </div>
      )}

      <div className="tactical-save-dock">
        <div className="save-bar-status" role="status" aria-live="polite">
          <span className="save-status-text">
            {!settingsLoaded
              ? "Reading configuration profile from disk…"
              : settingsLocked
                ? "Interface locked — disconnect tunnel to commit changes"
                : portsCollide
                  ? "Save blocked — resolve HTTP/SOCKS port collision"
                  : saveError
                    ? "Last save was rejected — see the message above"
                    : saved
                      ? "All parameters synchronized with runtime daemon"
                      : dirty
                        ? "Synchronizing changes…"
                        : "No changes pending — the form matches the profile on disk"}
          </span>
        </div>

        <div className="save-dock-actions">
          {resetSettings && (
            <button
              type="button"
              className="banner-action"
              disabled={settingsLocked}
              onClick={() => void resetSettings()}
            >
              <RotateCcw size={13} aria-hidden="true" />
              <span>Reset defaults</span>
            </button>
          )}
          <div className={`save-indicator ${portsCollide || saveError ? "blocked" : dirty ? "" : "idle"}`}>
            {portsCollide ? (
              <span>Collision Conflict</span>
            ) : saveError ? (
              <span>Save Rejected</span>
            ) : saved ? (
              <>
                <Check size={14} aria-hidden="true" />
                <span>Synchronized</span>
              </>
            ) : dirty ? (
              <span>Auto-Saving</span>
            ) : (
              <span>Idle</span>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export const SettingsTab = memo(SettingsTabImpl);
