import { type ReactNode, useEffect, useId, useState } from "react";
import {
  CARRIER_MODE_OPTIONS,
  CORE_LOG_LEVEL_OPTIONS,
  NOIZE_OPTIONS,
  OPENER_OPTIONS,
  PERF_PROFILE_OPTIONS,
  PSIPHON_TRANSPORT_OPTIONS,
  REGISTER_TARGET_OPTIONS,
  TOR_BRIDGE_OPTIONS,
  TOR_RELAY_PORT_OPTIONS,
  type CarrierMode,
  type CoreLogLevel,
  type NoizeProfile,
  type OpenerMode,
  type PerfProfile,
  type PsiphonTransport,
  type RegisterTarget,
  type TorBridgeMode,
  type TorRelayPorts,
  type Transport,
  type TunnelProtocol,
} from "../enums";
import { noiseIsInert } from "../index";
import { NumberField, Toggle } from "./ui";

export interface CoreConfigurableSettings {
  protocol: TunnelProtocol;
  transport: Transport;
  peer: string;
  h2Peer: string;
  wgPeer: string;
  goolPeer: string;
  wiwOuter: string;
  wiwInner: string;
  mimOuter: string;
  mimInner: string;
  handshakeVia: string;
  nat64: "auto" | "on" | "off";
  exitLoc: string;
  exitLocSecs: number;
  noize: NoizeProfile;
  opener: OpenerMode;
  noQuicV2: boolean;
  fragment: boolean;
  fragmentSize: string;
  fragmentDelay: string;
  masqueSni: string;
  ech: string;
  echDns: string;
  echDomain: string;
  tlsVerify: boolean;
  insecure: boolean;
  tlsCiphers: string;
  tls13Ciphers: string;
  tlsGroups: string;
  tlsKeyShares: string;
  tlsSigalgs: string;
  tlsCertCompression: string;
  tlsAlps: string;
  tlsTrustAnchors: string;
  tlsServerPadding: number | null;
  disableGrease: boolean;
  enableGreaseSigalgs: boolean;
  enableEchGrease: boolean;
  disableOcspStapling: boolean;
  disableSct: boolean;
  disableSessionTicket: boolean;
  disableExtensionPermutation: boolean;
  torMode: CarrierMode;
  torBindPort: number;
  torHttpPort: number | null;
  torBridges: TorBridgeMode;
  torCustomBridges: string;
  torRelays: string;
  torRelayPorts: TorRelayPorts;
  psiphonMode: CarrierMode;
  psiphonBindPort: number;
  psiphonHttpPort: number | null;
  psiphonRegion: string;
  psiphonTransport: PsiphonTransport;
  psiphonCdnIps: string;
  psiphonCdnSni: string;
  psiphonCdnSets: string;
  psiphonConfigPath: string;
  psiphonServerEntriesPath: string;
  routeBlock: string;
  routeDirect: string;
  routeSniff: boolean;
  upstream: string;
  team: string;
  accessEmail: string;
  accessToken: string;
  accessClientId: string;
  accessClientSecret: string;
  gateway: boolean;
  apiAddress: string;
  apiHost: string;
  apiSni: string;
  dns: string;
  keepaliveSecs: number;
  noProfileRetry: boolean;
  noDataCheck: boolean;
  validateSecs: number;
  startupSecs: number;
  reconnectSecs: number;
  perfProfile: PerfProfile;
  logLevel: CoreLogLevel;
}

function TextRow({
  title,
  hint,
  value,
  placeholder,
  disabled,
  invalid,
  secret = false,
  multiline = false,
  onCommit,
}: {
  title: string;
  hint: string;
  value: string;
  placeholder?: string;
  disabled: boolean;
  invalid?: boolean;
  secret?: boolean;
  multiline?: boolean;
  onCommit: (next: string) => void;
}) {
  const id = useId();
  const [draft, setDraft] = useState(value);
  useEffect(() => {
    setDraft(value);
  }, [value]);

  const flush = () => {
    const normalized = multiline ? draft : draft.trim();
    if (normalized !== value) onCommit(normalized);
  };

  return (
    <div className={multiline ? "setting-row input-row" : "setting-row"}>
      <label htmlFor={id} className="port-field-block">
        <strong>{title}</strong>
        <span className="field-hint">{hint}</span>
      </label>
      {multiline ? (
        <textarea
          id={id}
          aria-label={title}
          aria-invalid={invalid || undefined}
          className="tactical-textarea"
          disabled={disabled}
          placeholder={placeholder}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={flush}
        />
      ) : (
        <div className="tactical-input-wrapper">
          <input
            id={id}
            type={secret ? "password" : "text"}
            aria-label={title}
            aria-invalid={invalid || undefined}
            className="tactical-text-input"
            disabled={disabled}
            placeholder={placeholder}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onBlur={flush}
            onKeyDown={(e) => {
              if (e.key === "Enter") flush();
            }}
          />
        </div>
      )}
    </div>
  );
}

function OptionalIntRow({
  title,
  hint,
  value,
  min,
  max,
  placeholder,
  disabled,
  invalid,
  onCommit,
}: {
  title: string;
  hint: string;
  value: number | null;
  min: number;
  max: number;
  placeholder: string;
  disabled: boolean;
  invalid?: boolean;
  onCommit: (next: number | null) => void;
}) {
  const id = useId();
  const [draft, setDraft] = useState(value === null ? "" : String(value));
  useEffect(() => {
    setDraft(value === null ? "" : String(value));
  }, [value]);

  const flush = () => {
    const trimmed = draft.trim();
    if (trimmed === "") {
      if (value !== null) onCommit(null);
      return;
    }
    const parsed = Number.parseInt(trimmed, 10);
    if (Number.isInteger(parsed) && parsed >= min && parsed <= max) {
      if (parsed !== value) onCommit(parsed);
      return;
    }
    setDraft(value === null ? "" : String(value));
  };

  return (
    <div className="setting-row">
      <label htmlFor={id} className="port-field-block">
        <strong>{title}</strong>
        <span className="field-hint">{hint}</span>
      </label>
      <div className="tactical-input-wrapper">
        <input
          id={id}
          type="number"
          inputMode="numeric"
          aria-label={title}
          aria-invalid={invalid || undefined}
          className="tactical-text-input"
          disabled={disabled}
          min={min}
          max={max}
          placeholder={placeholder}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={flush}
          onKeyDown={(e) => {
            if (e.key === "Enter") flush();
          }}
        />
      </div>
    </div>
  );
}

function SelectRow<T extends string>({
  title,
  hint,
  value,
  options,
  disabled,
  renderSelect,
  onChange,
}: {
  title: string;
  hint: string;
  value: T;
  options: readonly { value: T; label: string }[];
  disabled: boolean;
  renderSelect?: (props: {
    id: string;
    title: string;
    value: string;
    disabled: boolean;
    options: readonly { value: string; label: string }[];
    onChange: (next: string) => void;
  }) => ReactNode;
  onChange: (next: T) => void;
}) {
  const id = useId();
  return (
    <div className="setting-row">
      <label htmlFor={id} className="port-field-block">
        <strong>{title}</strong>
        <span className="field-hint">{hint}</span>
      </label>
      {renderSelect ? (
        renderSelect({
          id,
          title,
          value,
          disabled,
          options,
          onChange: (next) => onChange(next as T),
        })
      ) : (
        <select
          id={id}
          aria-label={title}
          className="tactical-select"
          disabled={disabled}
          value={value}
          onChange={(e) => onChange(e.target.value as T)}
        >
          {options.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      )}
    </div>
  );
}

function CollapseSection({
  title,
  hint,
  children,
}: {
  title: string;
  hint: string;
  children: ReactNode;
}) {
  return (
    <details className="settings-collapse">
      <summary className="settings-collapse-summary">
        <div className="settings-collapse-copy">
          <span className="settings-collapse-title">{title}</span>
          <span className="settings-collapse-hint">{hint}</span>
        </div>
        <svg
          className="settings-collapse-chevron"
          width="16"
          height="16"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <path d="m6 9 6 6 6-6" />
        </svg>
      </summary>
      <div className="settings-collapse-body">{children}</div>
    </details>
  );
}

function ToggleRow({
  title,
  hint,
  checked,
  disabled,
  onChange,
}: {
  title: string;
  hint: string;
  checked: boolean;
  disabled: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <div className="setting-row">
      <div>
        <strong>{title}</strong>
        <span>{hint}</span>
      </div>
      <Toggle label={title} checked={checked} disabled={disabled} onChange={onChange} />
    </div>
  );
}

const NAT64_OPTIONS = [
  { value: "auto", label: "Auto" },
  { value: "on", label: "Force On" },
  { value: "off", label: "Off" },
] as const;

export function CoreSettingsSections<T extends CoreConfigurableSettings>({
  settings,
  settingsLocked,
  rejected,
  registerBusy = false,
  onRegisterIdentities,
  renderSelect,
  patchSettings,
}: {
  settings: T;
  settingsLocked: boolean;
  rejected: (field: string) => boolean;
  registerBusy?: boolean;
  onRegisterIdentities?: (which: RegisterTarget) => Promise<string | null>;
  renderSelect?: (props: {
    id: string;
    title: string;
    value: string;
    disabled: boolean;
    options: readonly { value: string; label: string }[];
    onChange: (next: string) => void;
  }) => ReactNode;
  patchSettings: (patch: Partial<T>) => void;
}) {
  const [regStatus, setRegStatus] = useState<string | null>(null);
  const patch = (next: Partial<CoreConfigurableSettings>) => patchSettings(next as Partial<T>);
  const noiseBlocked = noiseIsInert(settings.protocol, settings.transport);

  const handleRegister = async (target: RegisterTarget) => {
    if (!onRegisterIdentities) return;
    setRegStatus(null);
    try {
      const msg = await onRegisterIdentities(target);
      setRegStatus(msg ?? `Registered ${target}`);
    } catch (e) {
      setRegStatus(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <>
      {onRegisterIdentities && (
        <section className="nordic-card" aria-label="WARP Identity Registration">
          <div className="section-heading">
            <div>
              <p className="panel-eyebrow">ACCOUNTS</p>
              <h2 className="nordic-card-title">Identity Registration</h2>
            </div>
          </div>
          <div className="setting-row">
            <div>
              <strong>Pre-Register Official Core Identities</strong>
              <span>{regStatus ?? "Create or refresh Cloudflare WARP keys via `aether --register`"}</span>
            </div>
            <div className="banner-actions">
              {REGISTER_TARGET_OPTIONS.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  className="banner-action"
                  disabled={settingsLocked || registerBusy}
                  onClick={() => void handleRegister(opt.value)}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>
        </section>
      )}

      <CollapseSection
        title="Peers, Foreign Exit & NAT64"
        hint="Forced endpoints, multi-hop chains & egress exit"
      >
          <TextRow
            title="Primary Peer Override"
            hint="Optional ip:port or [ipv6]:port (--peer)"
            value={settings.peer}
            placeholder="Auto-discover"
            disabled={settingsLocked}
            invalid={rejected("peer")}
            onCommit={(peer) => patch({ peer })}
          />
          <TextRow
            title="MASQUE H2 Peer"
            hint="Override HTTP/2 MASQUE endpoint (--h2-peer)"
            value={settings.h2Peer}
            placeholder="Auto"
            disabled={settingsLocked}
            invalid={rejected("h2Peer")}
            onCommit={(h2Peer) => patch({ h2Peer })}
          />
          <TextRow
            title="WireGuard Peer"
            hint="Override WireGuard endpoint (--wg-peer)"
            value={settings.wgPeer}
            placeholder="Auto"
            disabled={settingsLocked}
            invalid={rejected("wgPeer")}
            onCommit={(wgPeer) => patch({ wgPeer })}
          />
          <TextRow
            title="Gool NAT64 Inner Peer"
            hint="Override inner WireGuard peer (--gool-peer)"
            value={settings.goolPeer}
            placeholder="Auto"
            disabled={settingsLocked}
            invalid={rejected("goolPeer")}
            onCommit={(goolPeer) => patch({ goolPeer })}
          />
          <TextRow
            title="Gool Classic Outer Peer"
            hint="Outer WARP hop for --gool-classic (--wiw-outer)"
            value={settings.wiwOuter}
            placeholder="Auto"
            disabled={settingsLocked}
            invalid={rejected("wiwOuter")}
            onCommit={(wiwOuter) => patch({ wiwOuter })}
          />
          <TextRow
            title="Gool Classic Inner Peer"
            hint="Inner WARP hop for --gool-classic (--wiw-inner)"
            value={settings.wiwInner}
            placeholder="Auto"
            disabled={settingsLocked}
            invalid={rejected("wiwInner")}
            onCommit={(wiwInner) => patch({ wiwInner })}
          />
          <TextRow
            title="MIM Outer Peer"
            hint="Outer MASQUE hop for MASQUE-in-MASQUE (--mim-outer)"
            value={settings.mimOuter}
            placeholder="Auto"
            disabled={settingsLocked}
            invalid={rejected("mimOuter")}
            onCommit={(mimOuter) => patch({ mimOuter })}
          />
          <TextRow
            title="MIM Inner Peer"
            hint="Inner MASQUE hop for MASQUE-in-MASQUE (--mim-inner)"
            value={settings.mimInner}
            placeholder="Auto"
            disabled={settingsLocked}
            invalid={rejected("mimInner")}
            onCommit={(mimInner) => patch({ mimInner })}
          />
          <TextRow
            title="Foreign Exit Location"
            hint="Target Cloudflare colocation / exit country (--exit-loc)"
            value={settings.exitLoc}
            placeholder="Any (e.g. FRA, DE)"
            disabled={settingsLocked}
            onCommit={(exitLoc) => patch({ exitLoc })}
          />
          <div className="setting-row">
            <div>
              <strong>Exit Location Budget</strong>
              <span>Seconds to hunt for the requested exit location (--exit-loc-secs)</span>
            </div>
            <NumberField
              label="Exit location budget seconds"
              min={0}
              max={600}
              step={5}
              suffix="s"
              disabled={settingsLocked}
              value={settings.exitLocSecs}
              onCommit={(exitLocSecs) => patch({ exitLocSecs })}
            />
          </div>
          <TextRow
            title="Handshake Via"
            hint="Run WARP API handshake through Tor, Psiphon, or proxy URL (--handshake-via)"
            value={settings.handshakeVia}
            placeholder="Direct (or tor / psiphon / socks5://...)"
            disabled={settingsLocked}
            onCommit={(handshakeVia) => patch({ handshakeVia })}
          />
          <SelectRow
            title="NAT64 Synthesis"
            hint="Prefix IPv4 destinations for IPv6-only networks (--nat64)"
            value={settings.nat64}
            options={NAT64_OPTIONS}
            disabled={settingsLocked}
            renderSelect={renderSelect}
            onChange={(nat64) => patch({ nat64 })}
          />
      </CollapseSection>

      <CollapseSection
        title="Anti-DPI & Obfuscation"
        hint="Noise padding, QUIC openers, HTTP/2 fragmentation & SNI"
      >
          <SelectRow
            title="Noise Padding Profile"
            hint={noiseBlocked ? "Not used on current mode/transport" : "Pre-handshake packet obfuscation (--noize)"}
            value={settings.noize}
            options={NOIZE_OPTIONS}
            disabled={settingsLocked || noiseBlocked}
            renderSelect={renderSelect}
            onChange={(noize) => patch({ noize })}
          />
          <SelectRow
            title="Handshake Opener"
            hint="UDP NAT hole-punching opener before QUIC/WG (--opener)"
            value={settings.opener}
            options={OPENER_OPTIONS}
            disabled={settingsLocked}
            renderSelect={renderSelect}
            onChange={(opener) => patch({ opener })}
          />
          <ToggleRow
            title="Disable QUIC v2 Opener"
            hint="Skip QUIC v2 version negotiation packets (--no-quic-v2)"
            checked={settings.noQuicV2}
            disabled={settingsLocked}
            onChange={(noQuicV2) => patch({ noQuicV2 })}
          />
          <ToggleRow
            title="HTTP/2 ClientHello Fragmentation"
            hint="Split TLS ClientHello records on MASQUE H2 (--fragment)"
            checked={settings.fragment}
            disabled={settingsLocked}
            onChange={(fragment) => patch({ fragment })}
          />
          {settings.fragment && (
            <>
              <TextRow
                title="Fragment Size Range"
                hint="Bytes per TLS fragment, e.g. 8-16 (--fragment-size)"
                value={settings.fragmentSize}
                placeholder="8-16"
                disabled={settingsLocked}
                onCommit={(fragmentSize) => patch({ fragmentSize })}
              />
              <TextRow
                title="Fragment Delay Range (ms)"
                hint="Jitter between fragments, e.g. 2-10 (--fragment-delay)"
                value={settings.fragmentDelay}
                placeholder="2-10"
                disabled={settingsLocked}
                onCommit={(fragmentDelay) => patch({ fragmentDelay })}
              />
            </>
          )}
          <TextRow
            title="MASQUE SNI Override"
            hint="Custom Server Name Indication or auto (--masque-sni)"
            value={settings.masqueSni}
            placeholder="auto"
            disabled={settingsLocked}
            onCommit={(masqueSni) => patch({ masqueSni })}
          />
      </CollapseSection>

      <CollapseSection
        title="Tor & Psiphon Carriers"
        hint="Chain, reverse-carry, bridges, relays & CDN fronting"
      >
          <SelectRow
            title="Tor Carrier Mode"
            hint="Off, Inside Tunnel (chain), or Carry Tunnel (reverse) (--tor)"
            value={settings.torMode}
            options={CARRIER_MODE_OPTIONS}
            disabled={settingsLocked}
            renderSelect={renderSelect}
            onChange={(torMode) => patch({ torMode })}
          />
          <div className="setting-row">
            <div>
              <strong>Tor SOCKS5 Port</strong>
              <span>Local Tor listener port (--tor-bind)</span>
            </div>
            <NumberField
              label="Tor SOCKS5 port"
              min={1024}
              max={65535}
              step={1}
              disabled={settingsLocked}
              invalid={rejected("torBindPort")}
              value={settings.torBindPort}
              onCommit={(torBindPort) => patch({ torBindPort })}
            />
          </div>
          <OptionalIntRow
            title="Tor HTTP Proxy Port"
            hint="Optional HTTP listener for Tor (--tor-http)"
            value={settings.torHttpPort}
            min={1024}
            max={65535}
            placeholder="Disabled"
            disabled={settingsLocked}
            invalid={rejected("torHttpPort")}
            onCommit={(torHttpPort) => patch({ torHttpPort })}
          />
          <SelectRow
            title="Tor Bridges"
            hint="Pluggable transport bridge fallback policy"
            value={settings.torBridges}
            options={TOR_BRIDGE_OPTIONS}
            disabled={settingsLocked}
            renderSelect={renderSelect}
            onChange={(torBridges) => patch({ torBridges })}
          />
          <TextRow
            title="Custom Tor Bridge Lines"
            hint="One obfs4/webtunnel bridge line per line (--tor-bridge-file)"
            value={settings.torCustomBridges}
            placeholder="obfs4 ..."
            disabled={settingsLocked}
            multiline
            onCommit={(torCustomBridges) => patch({ torCustomBridges })}
          />
          <TextRow
            title="Tor Custom Relays"
            hint="Auto or pinned relay fingerprints/CIDRs (--tor-relays)"
            value={settings.torRelays}
            placeholder="auto"
            disabled={settingsLocked}
            onCommit={(torRelays) => patch({ torRelays })}
          />
          <SelectRow
            title="Tor Relay Port Filter"
            hint="Prefer web ports (80/443) or allow any port (--tor-relay-ports)"
            value={settings.torRelayPorts}
            options={TOR_RELAY_PORT_OPTIONS}
            disabled={settingsLocked}
            renderSelect={renderSelect}
            onChange={(torRelayPorts) => patch({ torRelayPorts })}
          />

          <SelectRow
            title="Psiphon Carrier Mode"
            hint="Off, Inside Tunnel (chain), or Carry Tunnel (reverse) (--psiphon)"
            value={settings.psiphonMode}
            options={CARRIER_MODE_OPTIONS}
            disabled={settingsLocked}
            renderSelect={renderSelect}
            onChange={(psiphonMode) => patch({ psiphonMode })}
          />
          <div className="setting-row">
            <div>
              <strong>Psiphon SOCKS5 Port</strong>
              <span>Local Psiphon listener port (--psiphon-bind)</span>
            </div>
            <NumberField
              label="Psiphon SOCKS5 port"
              min={1024}
              max={65535}
              step={1}
              disabled={settingsLocked}
              invalid={rejected("psiphonBindPort")}
              value={settings.psiphonBindPort}
              onCommit={(psiphonBindPort) => patch({ psiphonBindPort })}
            />
          </div>
          <OptionalIntRow
            title="Psiphon HTTP Proxy Port"
            hint="Optional HTTP listener for Psiphon (--psiphon-http)"
            value={settings.psiphonHttpPort}
            min={1024}
            max={65535}
            placeholder="Disabled"
            disabled={settingsLocked}
            invalid={rejected("psiphonHttpPort")}
            onCommit={(psiphonHttpPort) => patch({ psiphonHttpPort })}
          />
          <TextRow
            title="Psiphon Egress Region"
            hint="ISO country code, e.g. DE, NL, US (--psiphon-region)"
            value={settings.psiphonRegion}
            placeholder="Best available"
            disabled={settingsLocked}
            onCommit={(psiphonRegion) => patch({ psiphonRegion })}
          />
          <SelectRow
            title="Psiphon Transport"
            hint="Auto, CDN fronted, or Direct (--psiphon-mode)"
            value={settings.psiphonTransport}
            options={PSIPHON_TRANSPORT_OPTIONS}
            disabled={settingsLocked}
            renderSelect={renderSelect}
            onChange={(psiphonTransport) => patch({ psiphonTransport })}
          />
          <TextRow
            title="Psiphon CDN IPs"
            hint="Comma-separated CDN fronting IPs (--psiphon-cdn-ips)"
            value={settings.psiphonCdnIps}
            placeholder="Auto"
            disabled={settingsLocked}
            onCommit={(psiphonCdnIps) => patch({ psiphonCdnIps })}
          />
          <TextRow
            title="Psiphon CDN SNI"
            hint="Domain fronting SNI override (--psiphon-cdn-sni)"
            value={settings.psiphonCdnSni}
            placeholder="Auto"
            disabled={settingsLocked}
            onCommit={(psiphonCdnSni) => patch({ psiphonCdnSni })}
          />
          <TextRow
            title="Psiphon CDN Sets"
            hint="Comma-separated CDN preset identifiers (--psiphon-cdn-sets)"
            value={settings.psiphonCdnSets}
            placeholder="Default"
            disabled={settingsLocked}
            onCommit={(psiphonCdnSets) => patch({ psiphonCdnSets })}
          />
          <TextRow
            title="Psiphon Config Path"
            hint="Optional custom psiphon.config JSON file"
            value={settings.psiphonConfigPath}
            placeholder="Bundled default"
            disabled={settingsLocked}
            onCommit={(psiphonConfigPath) => patch({ psiphonConfigPath })}
          />
          <TextRow
            title="Psiphon Server Entries Path"
            hint="Optional custom server entries file"
            value={settings.psiphonServerEntriesPath}
            placeholder="Bundled default"
            disabled={settingsLocked}
            onCommit={(psiphonServerEntriesPath) => patch({ psiphonServerEntriesPath })}
          />
      </CollapseSection>

      <CollapseSection
        title="Routing Rules & Upstream Proxy"
        hint="Block/direct domain/CIDR split & chained upstream"
      >
          <TextRow
            title="Block Rules"
            hint="Domains or CIDRs to reject (written to [block] in routes.txt)"
            value={settings.routeBlock}
            placeholder="ads.example.com, *.tracker.net"
            disabled={settingsLocked}
            multiline
            onCommit={(routeBlock) => patch({ routeBlock })}
          />
          <TextRow
            title="Direct Rules"
            hint="Domains or CIDRs bypassing the tunnel ([direct] in routes.txt)"
            value={settings.routeDirect}
            placeholder="localhost, 192.168.0.0/16, *.local"
            disabled={settingsLocked}
            multiline
            onCommit={(routeDirect) => patch({ routeDirect })}
          />
          <ToggleRow
            title="TLS/HTTP Sniffing for Routing"
            hint="Inspect ClientHello SNI & Host headers to match domain rules (--route-sniff)"
            checked={settings.routeSniff}
            disabled={settingsLocked}
            onChange={(routeSniff) => patch({ routeSniff })}
          />
          <TextRow
            title="Upstream Proxy"
            hint="Chain Aether outbound traffic via socks5:// or http:// proxy (--upstream)"
            value={settings.upstream}
            placeholder="None (direct egress)"
            disabled={settingsLocked}
            onCommit={(upstream) => patch({ upstream })}
          />
      </CollapseSection>

      <CollapseSection
        title="Zero Trust & WARP API"
        hint="Cloudflare Teams enrollment & custom registration endpoints"
      >
          <TextRow
            title="Cloudflare Team Name"
            hint="Zero Trust organization slug (--team)"
            value={settings.team}
            placeholder="Optional organization"
            disabled={settingsLocked}
            onCommit={(team) => patch({ team })}
          />
          <TextRow
            title="Access Email"
            hint="Zero Trust user email (--access-email)"
            value={settings.accessEmail}
            placeholder="user@company.com"
            disabled={settingsLocked}
            onCommit={(accessEmail) => patch({ accessEmail })}
          />
          <TextRow
            title="Access JWT / Token"
            hint="Zero Trust access assertion token (--access-token)"
            value={settings.accessToken}
            placeholder="Optional token"
            disabled={settingsLocked}
            secret
            onCommit={(accessToken) => patch({ accessToken })}
          />
          <TextRow
            title="Service Token Client ID"
            hint="CF-Access-Client-Id header (--access-client-id)"
            value={settings.accessClientId}
            placeholder="Optional client ID"
            disabled={settingsLocked}
            onCommit={(accessClientId) => patch({ accessClientId })}
          />
          <TextRow
            title="Service Token Secret"
            hint="CF-Access-Client-Secret header (--access-client-secret)"
            value={settings.accessClientSecret}
            placeholder="Optional client secret"
            disabled={settingsLocked}
            secret
            onCommit={(accessClientSecret) => patch({ accessClientSecret })}
          />
          <ToggleRow
            title="Cloudflare Gateway Mode"
            hint="Enable Zero Trust Gateway DNS/filtering policy (--gateway)"
            checked={settings.gateway}
            disabled={settingsLocked}
            onChange={(gateway) => patch({ gateway })}
          />
          <TextRow
            title="API Override Address"
            hint="Custom IP:port for WARP registration API (--api-address)"
            value={settings.apiAddress}
            placeholder="api.cloudflareclient.com"
            disabled={settingsLocked}
            onCommit={(apiAddress) => patch({ apiAddress })}
          />
          <TextRow
            title="API HTTP Host"
            hint="Custom HTTP Host header for WARP API (--api-host)"
            value={settings.apiHost}
            placeholder="Default"
            disabled={settingsLocked}
            onCommit={(apiHost) => patch({ apiHost })}
          />
          <TextRow
            title="API TLS SNI"
            hint="Custom SNI hostname for WARP API (--api-sni)"
            value={settings.apiSni}
            placeholder="Default"
            disabled={settingsLocked}
            onCommit={(apiSni) => patch({ apiSni })}
          />
      </CollapseSection>

      <CollapseSection
        title="Advanced TLS & Engine Tuning"
        hint="ECH, custom cipher/extension profile, DNS, timeouts & perf"
      >
          <SelectRow
            title="Performance Profile"
            hint="Memory & concurrency budget for the core (--perf-profile)"
            value={settings.perfProfile}
            options={PERF_PROFILE_OPTIONS}
            disabled={settingsLocked}
            renderSelect={renderSelect}
            onChange={(perfProfile) => patch({ perfProfile })}
          />
          <SelectRow
            title="Core Log Level"
            hint="Official core stderr verbosity (AETHER_LOG_LEVEL)"
            value={settings.logLevel}
            options={CORE_LOG_LEVEL_OPTIONS}
            disabled={settingsLocked}
            renderSelect={renderSelect}
            onChange={(logLevel) => patch({ logLevel })}
          />
          <TextRow
            title="Tunnel DNS Servers"
            hint="Comma-separated upstream resolvers inside the tunnel (--dns)"
            value={settings.dns}
            placeholder="1.1.1.1,1.0.0.1"
            disabled={settingsLocked}
            onCommit={(dns) => patch({ dns })}
          />
          <TextRow
            title="ECH Config / Auto"
            hint="Encrypted ClientHello base64 config or 'auto' (--ech)"
            value={settings.ech}
            placeholder="Disabled"
            disabled={settingsLocked}
            onCommit={(ech) => patch({ ech })}
          />
          <TextRow
            title="ECH DoH Resolver"
            hint="DNS-over-HTTPS URL for fetching ECH keys (--ech-dns)"
            value={settings.echDns}
            placeholder="Default DoH"
            disabled={settingsLocked}
            onCommit={(echDns) => patch({ echDns })}
          />
          <TextRow
            title="ECH Outer Domain"
            hint="Public SNI / ECH domain override (--ech-domain)"
            value={settings.echDomain}
            placeholder="Default"
            disabled={settingsLocked}
            onCommit={(echDomain) => patch({ echDomain })}
          />
          <ToggleRow
            title="Strict TLS Verification"
            hint="Enforce strict certificate verification on MASQUE H2 (--tls-verify)"
            checked={settings.tlsVerify}
            disabled={settingsLocked}
            onChange={(tlsVerify) => patch({ tlsVerify })}
          />
          <ToggleRow
            title="Allow Insecure TLS"
            hint="Skip certificate verification (testing only) (--insecure)"
            checked={settings.insecure}
            disabled={settingsLocked}
            onChange={(insecure) => patch({ insecure })}
          />
          <TextRow
            title="TLS 1.2 Ciphers"
            hint="Custom BoringSSL cipher list (AETHER_TLS_CIPHERS)"
            value={settings.tlsCiphers}
            placeholder="Chrome default"
            disabled={settingsLocked}
            onCommit={(tlsCiphers) => patch({ tlsCiphers })}
          />
          <TextRow
            title="TLS 1.3 Ciphers"
            hint="Custom TLS 1.3 cipher suites (AETHER_TLS13_CIPHERS)"
            value={settings.tls13Ciphers}
            placeholder="Chrome default"
            disabled={settingsLocked}
            onCommit={(tls13Ciphers) => patch({ tls13Ciphers })}
          />
          <TextRow
            title="TLS Named Groups"
            hint="Custom key exchange curves (AETHER_TLS_GROUPS)"
            value={settings.tlsGroups}
            placeholder="Chrome default"
            disabled={settingsLocked}
            onCommit={(tlsGroups) => patch({ tlsGroups })}
          />
          <TextRow
            title="TLS Key Shares"
            hint="Pre-generated ClientHello key shares (AETHER_TLS_KEY_SHARES)"
            value={settings.tlsKeyShares}
            placeholder="Chrome default"
            disabled={settingsLocked}
            onCommit={(tlsKeyShares) => patch({ tlsKeyShares })}
          />
          <TextRow
            title="TLS Signature Algorithms"
            hint="Custom sigalgs list (AETHER_TLS_SIGALGS)"
            value={settings.tlsSigalgs}
            placeholder="Chrome default"
            disabled={settingsLocked}
            onCommit={(tlsSigalgs) => patch({ tlsSigalgs })}
          />
          <TextRow
            title="TLS Cert Compression"
            hint="brotli / zlib / zstd (AETHER_TLS_CERT_COMPRESSION)"
            value={settings.tlsCertCompression}
            placeholder="Default"
            disabled={settingsLocked}
            onCommit={(tlsCertCompression) => patch({ tlsCertCompression })}
          />
          <TextRow
            title="TLS ALPS"
            hint="Application-Layer Protocol Settings (AETHER_TLS_ALPS)"
            value={settings.tlsAlps}
            placeholder="Default"
            disabled={settingsLocked}
            onCommit={(tlsAlps) => patch({ tlsAlps })}
          />
          <TextRow
            title="TLS Delegated Trust Anchors"
            hint="Trust Anchor IDs extension (AETHER_TLS_TRUST_ANCHORS)"
            value={settings.tlsTrustAnchors}
            placeholder="Default"
            disabled={settingsLocked}
            onCommit={(tlsTrustAnchors) => patch({ tlsTrustAnchors })}
          />
          <OptionalIntRow
            title="TLS Padding Target (bytes)"
            hint="Pad ClientHello up to N bytes (AETHER_TLS_SERVER_PADDING)"
            value={settings.tlsServerPadding}
            min={0}
            max={65535}
            placeholder="Default"
            disabled={settingsLocked}
            onCommit={(tlsServerPadding) => patch({ tlsServerPadding })}
          />
          <ToggleRow
            title="Disable TLS GREASE"
            hint="Omit GREASE cipher/extension values"
            checked={settings.disableGrease}
            disabled={settingsLocked}
            onChange={(disableGrease) => patch({ disableGrease })}
          />
          <ToggleRow
            title="Enable GREASE Sigalgs"
            hint="Include GREASE codepoints in signature_algorithms"
            checked={settings.enableGreaseSigalgs}
            disabled={settingsLocked}
            onChange={(enableGreaseSigalgs) => patch({ enableGreaseSigalgs })}
          />
          <ToggleRow
            title="Enable ECH GREASE"
            hint="Send fake ECH extension when real ECH is unset"
            checked={settings.enableEchGrease}
            disabled={settingsLocked}
            onChange={(enableEchGrease) => patch({ enableEchGrease })}
          />
          <ToggleRow
            title="Disable OCSP Stapling"
            hint="Omit status_request extension"
            checked={settings.disableOcspStapling}
            disabled={settingsLocked}
            onChange={(disableOcspStapling) => patch({ disableOcspStapling })}
          />
          <ToggleRow
            title="Disable SCT Extension"
            hint="Omit signed_certificate_timestamp extension"
            checked={settings.disableSct}
            disabled={settingsLocked}
            onChange={(disableSct) => patch({ disableSct })}
          />
          <ToggleRow
            title="Disable Session Tickets"
            hint="Omit TLS session_ticket extension"
            checked={settings.disableSessionTicket}
            disabled={settingsLocked}
            onChange={(disableSessionTicket) => patch({ disableSessionTicket })}
          />
          <ToggleRow
            title="Disable Extension Permutation"
            hint="Keep ClientHello TLS extension order fixed"
            checked={settings.disableExtensionPermutation}
            disabled={settingsLocked}
            onChange={(disableExtensionPermutation) => patch({ disableExtensionPermutation })}
          />
          <div className="setting-row">
            <div>
              <strong>WireGuard Keepalive (s)</strong>
              <span>Persistent keepalive interval (0 = off)</span>
            </div>
            <NumberField
              label="WireGuard keepalive seconds"
              min={0}
              max={3600}
              step={1}
              suffix="s"
              disabled={settingsLocked}
              value={settings.keepaliveSecs}
              onCommit={(keepaliveSecs) => patch({ keepaliveSecs })}
            />
          </div>
          <div className="setting-row">
            <div>
              <strong>Tunnel Validate Interval (s)</strong>
              <span>Handshake validation timeout</span>
            </div>
            <NumberField
              label="Validate seconds"
              min={0}
              max={600}
              step={1}
              suffix="s"
              disabled={settingsLocked}
              value={settings.validateSecs}
              onCommit={(validateSecs) => patch({ validateSecs })}
            />
          </div>
          <div className="setting-row">
            <div>
              <strong>MASQUE Startup Timeout (s)</strong>
              <span>Overall MASQUE startup budget</span>
            </div>
            <NumberField
              label="Startup seconds"
              min={0}
              max={600}
              step={5}
              suffix="s"
              disabled={settingsLocked}
              value={settings.startupSecs}
              onCommit={(startupSecs) => patch({ startupSecs })}
            />
          </div>
          <div className="setting-row">
            <div>
              <strong>Reconnect Delay (s)</strong>
              <span>Backoff delay before auto-reconnecting</span>
            </div>
            <NumberField
              label="Reconnect seconds"
              min={0}
              max={600}
              step={1}
              suffix="s"
              disabled={settingsLocked}
              value={settings.reconnectSecs}
              onCommit={(reconnectSecs) => patch({ reconnectSecs })}
            />
          </div>
          <ToggleRow
            title="Disable WG Profile Retry"
            hint="Skip automatic WARP key rotation on repeated handshake failure"
            checked={settings.noProfileRetry}
            disabled={settingsLocked}
            onChange={(noProfileRetry) => patch({ noProfileRetry })}
          />
          <ToggleRow
            title="Skip Tunnel Data Check"
            hint="Trust handshake without running post-connect traffic validation"
            checked={settings.noDataCheck}
            disabled={settingsLocked}
            onChange={(noDataCheck) => patch({ noDataCheck })}
          />
      </CollapseSection>
    </>
  );
}
