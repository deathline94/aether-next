import {
  AlertTriangle,
  Check,
  HardDrive,
  Lock,
  Radio,
  RotateCcw,
  Wifi,
  X,
} from "lucide-react";
import { memo, useCallback } from "react";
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
  TUNNEL_PROTOCOLS,
  TUNNEL_PROTOCOL_OPTIONS,
  oneOf,
} from "@aether/ui/enums";
import type { IpcError } from "../ipcError";
import { saveDockCopy, saveStateOf, type SaveState } from "../saveState";
import { defaults, type Settings } from "../types";
import { androidRoutingOptions, SelectSheet } from "./SelectSheet";
import { NumberField, Segmented, Toggle } from "./ui";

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
  saved: SaveState | boolean;
  saveError?: IpcError | null;
  corrupt?: { notice: string; busy: boolean; onReset: () => void };
  admin: boolean;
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
  saved,
  saveError,
  corrupt,
  admin,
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
  const dock = saveDockCopy(saveStateOf(saved));
  const rejected = (field: string) => saveError?.field === field;
  const renderCoreSelect = useCallback(
    ({
      id,
      title,
      value,
      disabled,
      options,
      onChange,
    }: {
      id: string;
      title: string;
      value: string;
      disabled: boolean;
      options: readonly { value: string; label: string }[];
      onChange: (next: string) => void;
    }) => (
      <SelectSheet
        id={id}
        label={title}
        title={title}
        value={value}
        disabled={disabled}
        options={options}
        onChange={onChange}
      />
    ),
    [],
  );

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

      {corrupt && (
        <div className="error-banner" role="alert">
          <div className="error-banner-content">
            <AlertTriangle size={16} aria-hidden="true" />
            <div>
              <strong>SAVED SETTINGS CORRUPT</strong>
              <span>{corrupt.notice}</span>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void corrupt.onReset()}
            disabled={corrupt.busy}
            className="banner-action"
          >
            {corrupt.busy ? "Resetting…" : "Reset settings"}
          </button>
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
          <label htmlFor="field-android-protocol" className="port-field-block">
            <strong>Carrier Protocol</strong>
            <span className="field-hint">Official CluvexStudio/Aether tunnel mode (--protocol / --tor / --psiphon)</span>
          </label>
          <SelectSheet
            id="field-android-protocol"
            label="Carrier protocol"
            title="Carrier Protocol"
            disabled={settingsLocked}
            value={settings.protocol}
            options={TUNNEL_PROTOCOL_OPTIONS}
            onChange={(protocol) =>
              patchSettings({
                protocol: oneOf(protocol, TUNNEL_PROTOCOLS, "masque"),
              })
            }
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
          <label htmlFor="field-android-scan-mode" className="port-field-block">
            <strong>Endpoint Scan Mode</strong>
            <span className="field-hint">Official gateway discovery depth (--scan)</span>
          </label>
          <SelectSheet
            id="field-android-scan-mode"
            label="Endpoint scan mode"
            title="Endpoint Scan Mode"
            disabled={settingsLocked}
            value={settings.scanMode}
            options={SCAN_MODE_OPTIONS}
            onChange={(scanMode) =>
              patchSettings({
                scanMode: oneOf(
                  scanMode,
                  ["turbo", "balanced", "thorough", "verified", "ironclad"] as const,
                  "balanced",
                ),
              })
            }
          />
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
            <p className="panel-eyebrow">ROUTING &amp; ANDROID SHELL</p>
            <h2 className="nordic-card-title">VPN, Appearance &amp; Boot</h2>
          </div>
          <Wifi size={18} className="panel-head-icon" aria-hidden="true" />
        </div>

        <div className="setting-row">
          <div>
            <strong>Routing Mode</strong>
            <span>
              {admin
                ? "Android VPN permission granted for full-device routing"
                : "Android prompts for VPN permission on Full VPN connect"}
            </span>
          </div>
          <SelectSheet
            label="Routing mode"
            title="Routing Mode"
            disabled={settingsLocked}
            value={settings.routingMode}
            options={androidRoutingOptions(settings.routingMode)}
            onChange={(routingMode) =>
              patchSettings({
                routingMode: oneOf(routingMode, ["tun", "proxy-only"] as const, "tun"),
              })
            }
          />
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
            <strong>Resume After Reboot (Notification)</strong>
            <span>Posts a tap-to-connect notification after device boot</span>
          </div>
          <Toggle
            label="Resume after reboot"
            checked={settings.launchAtLogin}
            disabled={settingsLocked}
            onChange={(launchAtLogin) => patchSettings({ launchAtLogin })}
          />
        </div>
      </section>

      <CoreSettingsSections
        settings={settings}
        settingsLocked={settingsLocked}
        rejected={rejected}
        registerBusy={registerBusy}
        onRegisterIdentities={onRegisterIdentities}
        renderSelect={renderCoreSelect}
        patchSettings={patchSettings}
      />

      <section className="nordic-card">
        <div className="section-heading">
          <div>
            <p className="panel-eyebrow">UPDATES &amp; VERSION</p>
            <h2 className="nordic-card-title">GUI &amp; Official Core</h2>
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
            onOpenRelease={(url) => window.open(coreReleasePageUrl(url), "_blank", "noopener,noreferrer")}
          />
        )}
      </section>

      {saveError && (
        <div className="error-banner" role="alert">
          <div className="error-banner-content">
            <X size={16} aria-hidden="true" />
            <span>Save rejected — {saveError.message}</span>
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
                    : dock.text}
          </span>
        </div>

        <div className="save-dock-actions">
          <button
            type="button"
            className="banner-action"
            disabled={settingsLocked}
            onClick={() => patchSettings({ ...defaults })}
          >
            <RotateCcw size={13} aria-hidden="true" />
            <span>Reset defaults</span>
          </button>

          <div className={`save-indicator ${portsCollide || saveError ? "blocked" : dock.icon === "pulse" ? "" : "idle"}`}>
            {portsCollide ? (
              <span>Conflict</span>
            ) : saveError ? (
              <span>Rejected</span>
            ) : dock.icon === "check" ? (
              <>
                <Check size={14} aria-hidden="true" />
                <span>Saved</span>
              </>
            ) : dock.icon === "pulse" ? (
              <span>Saving…</span>
            ) : dock.icon === "pending" ? (
              <span>Pending</span>
            ) : (
              <span>Synced</span>
            )}
          </div>
        </div>
      </div>

      <footer className="mobile-about-footer">
        <span>Aether Next{coreVersion ? ` · Core v${coreVersion}` : ""}</span>
        <span className="tabular-nums">v{appVersion}</span>
      </footer>
    </div>
  );
}

export const SettingsTab = memo(SettingsTabImpl);
