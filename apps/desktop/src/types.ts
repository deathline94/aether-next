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
import {
  BIND_HOSTS,
  CARRIER_MODES,
  CORE_LOG_LEVELS,
  IP_FAMILIES,
  NOIZE_PROFILES,
  OPENER_MODES,
  PERF_PROFILES,
  PSIPHON_TRANSPORTS,
  SCAN_MODES,
  SPEED_PROFILES,
  TOR_BRIDGE_MODES,
  TOR_RELAY_PORTS,
  TRANSPORTS,
  TUNNEL_PROTOCOLS,
  speedProfileHint,
} from "@aether/ui/enums";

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

  // Desktop shell
  startMinimized: boolean;
  launchAtLogin: boolean;
  connectOnStartup: boolean;
  enginePath: string;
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
  binaryPath?: string;
};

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

  routingMode: "system-proxy",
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

  startMinimized: false,
  launchAtLogin: false,
  connectOnStartup: false,
  enginePath: "",
};

export const initialRuntime: RuntimeState = {
  status: "disconnected",
  detail: "Ready",
  pid: null,
  endpoint: null,
  handshakeRttMs: null,
  exitInfo: null,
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

const PROTOCOL_ALIASES: Record<string, TunnelProtocol> = {
  wireguard: "wg",
  warp: "wg",
  wiw: "gool",
  "masque-h2": "masque",
  "masque-h3": "masque",
};

const NOIZE_ALIASES: Record<string, NoizeProfile> = {
  none: "off",
  low: "light",
  default: "firewall",
  medium: "firewall",
  high: "gfw",
  heavy: "aggressive",
  max: "aggressive",
  custom: "aggressive",
  on: "light",
  random: "light",
  m1: "light",
  m2: "aggressive",
};

export function normalizeProtocol(raw: unknown): TunnelProtocol | null {
  if (typeof raw !== "string") return null;
  const v = raw.trim().toLowerCase();
  if ((TUNNEL_PROTOCOLS as readonly string[]).includes(v)) return v as TunnelProtocol;
  return PROTOCOL_ALIASES[v] ?? null;
}

export function normalizeNoize(raw: unknown): NoizeProfile | null {
  if (typeof raw !== "string") return null;
  const v = raw.trim().toLowerCase();
  if ((NOIZE_PROFILES as readonly string[]).includes(v)) return v as NoizeProfile;
  return NOIZE_ALIASES[v] ?? null;
}

export function parseSettings(raw: unknown): { settings: Settings; corrected: string[] } {
  const corrected: string[] = [];
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { settings: { ...defaults }, corrected: ["settings"] };
  }
  const src = raw as Record<string, unknown>;

  const pickEnum = <T extends string>(key: keyof Settings, allowed: readonly T[], fallback: T): T => {
    const val = src[key];
    if (typeof val === "string" && (allowed as readonly string[]).includes(val)) {
      return val as T;
    }
    if (val !== undefined) corrected.push(String(key));
    return fallback;
  };
  const pickStr = (key: keyof Settings, fallback: string): string => {
    const val = src[key];
    if (typeof val === "string") return val;
    if (val !== undefined) corrected.push(String(key));
    return fallback;
  };
  const pickBool = (key: keyof Settings, fallback: boolean): boolean => {
    const val = src[key];
    if (typeof val === "boolean") return val;
    if (val !== undefined) corrected.push(String(key));
    return fallback;
  };
  const pickInt = (key: keyof Settings, fallback: number, min: number, max: number): number => {
    const val = src[key];
    if (typeof val === "number" && Number.isInteger(val) && val >= min && val <= max) {
      return val;
    }
    if (val !== undefined) corrected.push(String(key));
    return fallback;
  };
  const pickOptInt = (key: keyof Settings, min: number, max: number): number | null => {
    const val = src[key];
    if (val === undefined || val === null) return null;
    if (typeof val === "number" && Number.isInteger(val) && val >= min && val <= max) {
      return val;
    }
    corrected.push(String(key));
    return null;
  };

  let protocol = defaults.protocol;
  if (src.protocol !== undefined) {
    const norm = normalizeProtocol(src.protocol);
    if (norm) protocol = norm;
    else corrected.push("protocol");
  }

  let noize = defaults.noize;
  if (src.noize !== undefined) {
    const norm = normalizeNoize(src.noize);
    if (norm) noize = norm;
    else corrected.push("noize");
  }

  // Desktop does not support TUN; migrate legacy saved "tun" to "system-proxy".
  let routingMode: RoutingMode = defaults.routingMode;
  if (src.routingMode === "system-proxy" || src.routingMode === "proxy-only") {
    routingMode = src.routingMode;
  } else if (src.routingMode === "tun") {
    routingMode = "system-proxy";
    corrected.push("routingMode");
  } else if (src.routingMode !== undefined) {
    corrected.push("routingMode");
  }

  const nat64Raw = src.nat64;
  const nat64: "auto" | "on" | "off" =
    nat64Raw === "auto" || nat64Raw === "on" || nat64Raw === "off"
      ? nat64Raw
      : (nat64Raw !== undefined && corrected.push("nat64"), defaults.nat64);

  return {
    corrected,
    settings: {
      protocol,
      transport: pickEnum("transport", TRANSPORTS, defaults.transport),
      scanMode: pickEnum("scanMode", SCAN_MODES, defaults.scanMode),
      ipVersion: pickEnum("ipVersion", IP_FAMILIES, defaults.ipVersion),
      quickReconnect: pickBool("quickReconnect", defaults.quickReconnect),

      peer: pickStr("peer", defaults.peer),
      h2Peer: pickStr("h2Peer", defaults.h2Peer),
      wgPeer: pickStr("wgPeer", defaults.wgPeer),
      goolPeer: pickStr("goolPeer", defaults.goolPeer),
      wiwOuter: pickStr("wiwOuter", defaults.wiwOuter),
      wiwInner: pickStr("wiwInner", defaults.wiwInner),
      mimOuter: pickStr("mimOuter", defaults.mimOuter),
      mimInner: pickStr("mimInner", defaults.mimInner),

      handshakeVia: pickStr("handshakeVia", defaults.handshakeVia),
      nat64,
      exitLoc: pickStr("exitLoc", defaults.exitLoc),
      exitLocSecs: pickInt("exitLocSecs", defaults.exitLocSecs, 0, 86400),

      noize,
      opener: pickEnum("opener", OPENER_MODES, defaults.opener),
      noQuicV2: pickBool("noQuicV2", defaults.noQuicV2),
      fragment: pickBool("fragment", defaults.fragment),
      fragmentSize: pickStr("fragmentSize", defaults.fragmentSize),
      fragmentDelay: pickStr("fragmentDelay", defaults.fragmentDelay),
      masqueSni: pickStr("masqueSni", defaults.masqueSni),

      ech: pickStr("ech", defaults.ech),
      echDns: pickStr("echDns", defaults.echDns),
      echDomain: pickStr("echDomain", defaults.echDomain),
      tlsVerify: pickBool("tlsVerify", defaults.tlsVerify),
      insecure: pickBool("insecure", defaults.insecure),
      tlsCiphers: pickStr("tlsCiphers", defaults.tlsCiphers),
      tls13Ciphers: pickStr("tls13Ciphers", defaults.tls13Ciphers),
      tlsGroups: pickStr("tlsGroups", defaults.tlsGroups),
      tlsKeyShares: pickStr("tlsKeyShares", defaults.tlsKeyShares),
      tlsSigalgs: pickStr("tlsSigalgs", defaults.tlsSigalgs),
      tlsCertCompression: pickStr("tlsCertCompression", defaults.tlsCertCompression),
      tlsAlps: pickStr("tlsAlps", defaults.tlsAlps),
      tlsTrustAnchors: pickStr("tlsTrustAnchors", defaults.tlsTrustAnchors),
      tlsServerPadding: pickOptInt("tlsServerPadding", 0, 65535),
      disableGrease: pickBool("disableGrease", defaults.disableGrease),
      enableGreaseSigalgs: pickBool("enableGreaseSigalgs", defaults.enableGreaseSigalgs),
      enableEchGrease: pickBool("enableEchGrease", defaults.enableEchGrease),
      disableOcspStapling: pickBool("disableOcspStapling", defaults.disableOcspStapling),
      disableSct: pickBool("disableSct", defaults.disableSct),
      disableSessionTicket: pickBool("disableSessionTicket", defaults.disableSessionTicket),
      disableExtensionPermutation: pickBool(
        "disableExtensionPermutation",
        defaults.disableExtensionPermutation,
      ),

      torMode: pickEnum("torMode", CARRIER_MODES, defaults.torMode),
      torBindPort: pickInt("torBindPort", defaults.torBindPort, 1024, 65535),
      torHttpPort: pickOptInt("torHttpPort", 1024, 65535),
      torBridges: pickEnum("torBridges", TOR_BRIDGE_MODES, defaults.torBridges),
      torCustomBridges: pickStr("torCustomBridges", defaults.torCustomBridges),
      torRelays: pickStr("torRelays", defaults.torRelays),
      torRelayPorts: pickEnum("torRelayPorts", TOR_RELAY_PORTS, defaults.torRelayPorts),

      psiphonMode: pickEnum("psiphonMode", CARRIER_MODES, defaults.psiphonMode),
      psiphonBindPort: pickInt("psiphonBindPort", defaults.psiphonBindPort, 1024, 65535),
      psiphonHttpPort: pickOptInt("psiphonHttpPort", 1024, 65535),
      psiphonRegion: pickStr("psiphonRegion", defaults.psiphonRegion),
      psiphonTransport: pickEnum("psiphonTransport", PSIPHON_TRANSPORTS, defaults.psiphonTransport),
      psiphonCdnIps: pickStr("psiphonCdnIps", defaults.psiphonCdnIps),
      psiphonCdnSni: pickStr("psiphonCdnSni", defaults.psiphonCdnSni),
      psiphonCdnSets: pickStr("psiphonCdnSets", defaults.psiphonCdnSets),
      psiphonConfigPath: pickStr("psiphonConfigPath", defaults.psiphonConfigPath),
      psiphonServerEntriesPath: pickStr(
        "psiphonServerEntriesPath",
        defaults.psiphonServerEntriesPath,
      ),

      routeBlock: pickStr("routeBlock", defaults.routeBlock),
      routeDirect: pickStr("routeDirect", defaults.routeDirect),
      routeSniff: pickBool("routeSniff", defaults.routeSniff),
      bypassLan: pickBool("bypassLan", defaults.bypassLan),
      upstream: pickStr("upstream", defaults.upstream),

      team: pickStr("team", defaults.team),
      accessEmail: pickStr("accessEmail", defaults.accessEmail),
      accessToken: pickStr("accessToken", defaults.accessToken),
      accessClientId: pickStr("accessClientId", defaults.accessClientId),
      accessClientSecret: pickStr("accessClientSecret", defaults.accessClientSecret),
      gateway: pickBool("gateway", defaults.gateway),
      apiAddress: pickStr("apiAddress", defaults.apiAddress),
      apiHost: pickStr("apiHost", defaults.apiHost),
      apiSni: pickStr("apiSni", defaults.apiSni),

      routingMode,
      bindHost: pickEnum("bindHost", BIND_HOSTS, defaults.bindHost),
      socksPort: pickInt("socksPort", defaults.socksPort, 1024, 65535),
      httpProxyEnabled: pickBool("httpProxyEnabled", defaults.httpProxyEnabled),
      httpPort: pickInt("httpPort", defaults.httpPort, 1024, 65535),
      dns: pickStr("dns", defaults.dns),
      keepaliveSecs: pickInt("keepaliveSecs", defaults.keepaliveSecs, 0, 3600),
      noProfileRetry: pickBool("noProfileRetry", defaults.noProfileRetry),
      noDataCheck: pickBool("noDataCheck", defaults.noDataCheck),
      validateSecs: pickInt("validateSecs", defaults.validateSecs, 0, 600),
      startupSecs: pickInt("startupSecs", defaults.startupSecs, 0, 600),
      reconnectSecs: pickInt("reconnectSecs", defaults.reconnectSecs, 0, 600),
      perfProfile: pickEnum("perfProfile", PERF_PROFILES, defaults.perfProfile),
      logLevel: pickEnum("logLevel", CORE_LOG_LEVELS, defaults.logLevel),

      startMinimized: pickBool("startMinimized", defaults.startMinimized),
      launchAtLogin: pickBool("launchAtLogin", defaults.launchAtLogin),
      connectOnStartup: pickBool("connectOnStartup", defaults.connectOnStartup),
      enginePath: pickStr("enginePath", defaults.enginePath),
    },
  };
}

export const speedProfiles: { id: string; label: string; hint: string; patch: Partial<Settings> }[] =
  SPEED_PROFILES.map((profile) => ({
    id: profile.id,
    label: profile.label,
    hint: speedProfileHint(profile, "system proxy"),
    patch: {
      protocol: profile.protocol,
      transport: profile.transport,
      noize: profile.protocol === "masque" ? "firewall" : "balanced",
      scanMode: "balanced",
      ipVersion: "v4",
      routingMode: "system-proxy",
      peer: "",
    },
  }));
