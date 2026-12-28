import { parseRuntimeCore } from "@aether/ui";
import type { RuntimeStatus } from "@aether/ui";
import type {
  BindHost,
  CarrierMode,
  CoreLogLevel,
  IpFamily,
  LogLevel,
  NoizeProfile,
  OpenerMode,
  PerfProfile,
  PsiphonTransport,
  RoutingMode,
  ScanMode,
  TorBridgeMode,
  TorRelayPorts,
  Transport,
  TunnelProtocol,
} from "@aether/ui/enums";
import { SPEED_PROFILES, speedProfileHint } from "@aether/ui/enums";
import { parseSettingsError, type SettingsReport } from "./settingsPayload";

export type View = "home" | "settings" | "logs";
export type Status = RuntimeStatus;
export type LogFilter = "milestones" | "hits" | "errors" | "raw";

export type Settings = {
  // Protocol & Discovery
  protocol: TunnelProtocol;
  transport: Transport;
  scanMode: ScanMode;
  ipVersion: IpFamily;
  quickReconnect: boolean;

  // Peers
  peer: string;
  h2Peer: string;
  wgPeer: string;
  goolPeer: string;
  wiwOuter: string;
  wiwInner: string;
  mimOuter: string;
  mimInner: string;

  // Foreign exit & NAT64
  handshakeVia: string;
  nat64: "auto" | "on" | "off";
  exitLoc: string;
  exitLocSecs: number;

  // Anti-DPI & Obfuscation
  noize: NoizeProfile;
  opener: OpenerMode;
  noQuicV2: boolean;
  fragment: boolean;
  fragmentSize: string;
  fragmentDelay: string;
  masqueSni: string;

  // ECH & TLS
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

  // Tor
  torMode: CarrierMode;
  torBindPort: number;
  torHttpPort: number | null;
  torBridges: TorBridgeMode;
  torCustomBridges: string;
  torRelays: string;
  torRelayPorts: TorRelayPorts;

  // Psiphon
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

  // Routing rules & Upstream
  routeBlock: string;
  routeDirect: string;
  routeSniff: boolean;
  bypassLan: boolean;
  upstream: string;

  // Zero Trust & WARP API
  team: string;
  accessEmail: string;
  accessToken: string;
  accessClientId: string;
  accessClientSecret: string;
  gateway: boolean;
  apiAddress: string;
  apiHost: string;
  apiSni: string;

  // Local listeners & Engine tuning
  routingMode: RoutingMode;
  bindHost: BindHost;
  socksPort: number;
  httpProxyEnabled: boolean;
  httpPort: number;
  dns: string;
  keepaliveSecs: number;
  noProfileRetry: boolean;
  noDataCheck: boolean;
  validateSecs: number;
  startupSecs: number;
  reconnectSecs: number;
  perfProfile: PerfProfile;
  logLevel: CoreLogLevel;

  // Android shell
  launchAtLogin: boolean;
};

export type { SessionStats } from "@aether/ui";

export type RuntimeState = {
  status: Status;
  detail: string;
  pid: number | null;
  endpoint: string | null;
  handshakeRttMs: number | null;
  exitInfo: string | null;
};

export type CoreInfo = {
  version: string | null;
  repo: string;
  available: boolean;
  hasLyrebird?: boolean;
  hasPsiphon?: boolean;
  hasTun2Socks?: boolean;
};

export function parseRuntimeState(payload: unknown): RuntimeState | null {
  const core = parseRuntimeCore(payload);
  if (!core) return null;
  const raw = payload as Record<string, unknown>;
  const rtt =
    typeof raw.handshakeRttMs === "number" && Number.isFinite(raw.handshakeRttMs) && raw.handshakeRttMs > 0
      ? Math.round(raw.handshakeRttMs)
      : null;
  return { ...core, handshakeRttMs: rtt };
}

export function settingsReportOf(payload: unknown): SettingsReport {
  const frame = typeof payload === "object" && payload !== null ? (payload as Record<string, unknown>) : null;
  return parseSettingsError(frame ? frame.settingsError : undefined);
}

export type LogEntry = {
  id: number;
  level: LogLevel;
  message: string;
  ts: number;
  time: string;
  hitKey?: string;
};

export type LogInput = Pick<LogEntry, "level" | "message"> & { hitKey?: string };

export function formatLogTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

// Android default: full-device VPN (VpnService + hev tun2socks).
export const defaults: Settings = {
  protocol: "masque",
  transport: "h3",
  scanMode: "balanced",
  ipVersion: "v4",
  quickReconnect: true,

  peer: "",
  h2Peer: "",
  wgPeer: "",
  goolPeer: "",
  wiwOuter: "",
  wiwInner: "",
  mimOuter: "",
  mimInner: "",

  handshakeVia: "",
  nat64: "auto",
  exitLoc: "",
  exitLocSecs: 60,

  noize: "firewall",
  opener: "auto",
  noQuicV2: false,
  fragment: false,
  fragmentSize: "8-16",
  fragmentDelay: "2-10",
  masqueSni: "auto",

  ech: "",
  echDns: "",
  echDomain: "",
  tlsVerify: false,
  insecure: false,
  tlsCiphers: "",
  tls13Ciphers: "",
  tlsGroups: "",
  tlsKeyShares: "",
  tlsSigalgs: "",
  tlsCertCompression: "",
  tlsAlps: "",
  tlsTrustAnchors: "",
  tlsServerPadding: null,
  disableGrease: false,
  enableGreaseSigalgs: false,
  enableEchGrease: false,
  disableOcspStapling: false,
  disableSct: false,
  disableSessionTicket: false,
  disableExtensionPermutation: false,

  torMode: "off",
  torBindPort: 1821,
  torHttpPort: null,
  torBridges: "auto",
  torCustomBridges: "",
  torRelays: "auto",
  torRelayPorts: "web",

  psiphonMode: "off",
  psiphonBindPort: 1822,
  psiphonHttpPort: null,
  psiphonRegion: "",
  psiphonTransport: "auto",
  psiphonCdnIps: "",
  psiphonCdnSni: "",
  psiphonCdnSets: "",
  psiphonConfigPath: "",
  psiphonServerEntriesPath: "",

  routeBlock: "",
  routeDirect: "",
  routeSniff: true,
  bypassLan: true,
  upstream: "",

  team: "",
  accessEmail: "",
  accessToken: "",
  accessClientId: "",
  accessClientSecret: "",
  gateway: false,
  apiAddress: "",
  apiHost: "",
  apiSni: "",

  routingMode: "tun",
  bindHost: "127.0.0.1",
  socksPort: 1819,
  httpProxyEnabled: true,
  httpPort: 1820,
  dns: "1.1.1.1,1.0.0.1",
  keepaliveSecs: 5,
  noProfileRetry: false,
  noDataCheck: false,
  validateSecs: 10,
  startupSecs: 30,
  reconnectSecs: 2,
  perfProfile: "auto",
  logLevel: "info",

  launchAtLogin: false,
};

export const initialRuntime: RuntimeState = {
  status: "disconnected",
  detail: "Ready",
  pid: null,
  endpoint: null,
  handshakeRttMs: null,
  exitInfo: null,
};

export const speedProfiles: { id: string; label: string; hint: string; patch: Partial<Settings> }[] =
  SPEED_PROFILES.map((profile) => ({
    id: profile.id,
    label: profile.label,
    hint: speedProfileHint(profile, "full VPN"),
    patch: {
      protocol: profile.protocol,
      transport: profile.transport,
      noize: profile.protocol === "masque" ? "firewall" : "balanced",
      scanMode: "balanced",
      ipVersion: "v4",
      routingMode: "tun",
      peer: "",
    },
  }));
