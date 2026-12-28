/**
 * The Android payload guard: validates `get_settings` payloads from Kotlin's
 * `SettingsStore` before any field reaches React state.
 */
import {
  BIND_HOSTS,
  CARRIER_MODES,
  CORE_LOG_LEVELS,
  IP_FAMILIES,
  NOIZE_PROFILES,
  OPENER_MODES,
  PERF_PROFILES,
  PSIPHON_TRANSPORTS,
  ROUTING_MODES,
  SCAN_MODES,
  TOR_BRIDGE_MODES,
  TOR_RELAY_PORTS,
  TRANSPORTS,
  TUNNEL_PROTOCOLS,
  type NoizeProfile,
  type TunnelProtocol,
} from "@aether/ui/enums";
import { defaults, type Settings } from "./types";

export const SETTINGS_BOUNDS = {
  portMin: 1024,
  portMax: 65535,
  exitLocSecsMax: 86400,
  tlsServerPaddingMax: 65535,
  keepaliveSecsMax: 3600,
  timeoutSecsMax: 600,
} as const;

export const NOIZE_ALIASES: Record<string, NoizeProfile> = {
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

const PROTOCOL_ALIASES: Record<string, TunnelProtocol> = {
  wireguard: "wg",
  warp: "wg",
  wiw: "gool",
  "masque-h2": "masque",
  "masque-h3": "masque",
};

export function normalizeNoize(raw: string): NoizeProfile | null {
  const value = raw.trim().toLowerCase();
  return (NOIZE_PROFILES as readonly string[]).includes(value)
    ? (value as NoizeProfile)
    : (NOIZE_ALIASES[value] ?? null);
}

export function normalizeProtocol(raw: string): TunnelProtocol | null {
  const value = raw.trim().toLowerCase();
  return (TUNNEL_PROTOCOLS as readonly string[]).includes(value)
    ? (value as TunnelProtocol)
    : (PROTOCOL_ALIASES[value] ?? null);
}

export type SettingsParse =
  | { ok: true; settings: Settings; corrected: string[] }
  | { ok: false; field: string; reason: string };

export function parseSettingsPayload(payload: unknown): SettingsParse {
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    return { ok: false, field: "settings", reason: "expected an object of settings" };
  }
  const src = payload as Record<string, unknown>;
  const corrected: string[] = [];
  const refusal: { current: { field: string; reason: string } | null } = { current: null };
  const refuse = (field: string, detail: string) => {
    if (!refusal.current) refusal.current = { field, reason: `${field} ${detail}` };
  };

  const enumeration = <T extends string>(
    field: keyof Settings,
    allowed: readonly T[],
    fallback: T,
  ): T => {
    const value = src[field];
    if (value === undefined) {
      corrected.push(String(field));
      return fallback;
    }
    if (typeof value === "string" && (allowed as readonly string[]).includes(value)) {
      return value as T;
    }
    refuse(String(field), `is ${JSON.stringify(value)}, not one of ${allowed.join(" | ")}`);
    return fallback;
  };
  const ranged = (field: keyof Settings, fallback: number, min: number, max: number): number => {
    const value = src[field];
    if (value === undefined) {
      corrected.push(String(field));
      return fallback;
    }
    if (typeof value === "number" && Number.isFinite(value) && value >= min && value <= max) {
      return value;
    }
    refuse(String(field), `is ${JSON.stringify(value)}, outside ${min}-${max}`);
    return fallback;
  };
  const optPort = (field: keyof Settings, fallback: number | null): number | null => {
    const value = src[field];
    if (value === undefined) {
      corrected.push(String(field));
      return fallback;
    }
    if (value === null) return null;
    if (
      typeof value === "number" &&
      Number.isInteger(value) &&
      value >= SETTINGS_BOUNDS.portMin &&
      value <= SETTINGS_BOUNDS.portMax
    ) {
      return value;
    }
    refuse(
      String(field),
      `is ${JSON.stringify(value)}, outside ${SETTINGS_BOUNDS.portMin}-${SETTINGS_BOUNDS.portMax}`,
    );
    return fallback;
  };
  const optRange = (field: keyof Settings, fallback: number | null, min: number, max: number): number | null => {
    const value = src[field];
    if (value === undefined) {
      corrected.push(String(field));
      return fallback;
    }
    if (value === null) return null;
    if (typeof value === "number" && Number.isInteger(value) && value >= min && value <= max) {
      return value;
    }
    refuse(String(field), `is ${JSON.stringify(value)}, outside ${min}-${max}`);
    return fallback;
  };
  const flag = (field: keyof Settings, fallback: boolean): boolean => {
    const value = src[field];
    if (value === undefined) {
      corrected.push(String(field));
      return fallback;
    }
    if (typeof value === "boolean") return value;
    refuse(String(field), `is ${typeof value}, expected true or false`);
    return fallback;
  };
  const text = (field: keyof Settings, fallback: string): string => {
    const value = src[field];
    if (value === undefined) {
      corrected.push(String(field));
      return fallback;
    }
    if (typeof value === "string") return value;
    refuse(String(field), `is ${typeof value}, expected text`);
    return fallback;
  };
  const noise = (): NoizeProfile => {
    const value = src.noize;
    if (value === undefined) {
      corrected.push("noize");
      return defaults.noize;
    }
    if (typeof value === "string") {
      const canonical = normalizeNoize(value);
      if (canonical) {
        if (canonical !== value) corrected.push("noize");
        return canonical;
      }
      refuse("noize", `is ${JSON.stringify(value)}, which the engine has no name for`);
      return defaults.noize;
    }
    refuse("noize", `is ${typeof value}, expected text`);
    return defaults.noize;
  };
  const proto = (): TunnelProtocol => {
    const value = src.protocol;
    if (value === undefined) {
      corrected.push("protocol");
      return defaults.protocol;
    }
    if (typeof value === "string") {
      const canonical = normalizeProtocol(value);
      if (canonical) {
        if (canonical !== value) corrected.push("protocol");
        return canonical;
      }
      refuse("protocol", `is ${JSON.stringify(value)}, not a supported protocol`);
      return defaults.protocol;
    }
    refuse("protocol", `is ${typeof value}, expected text`);
    return defaults.protocol;
  };

  const settings: Settings = {
    protocol: proto(),
    transport: enumeration("transport", TRANSPORTS, defaults.transport),
    scanMode: enumeration("scanMode", SCAN_MODES, defaults.scanMode),
    ipVersion: enumeration("ipVersion", IP_FAMILIES, defaults.ipVersion),
    quickReconnect: flag("quickReconnect", defaults.quickReconnect),

    peer: text("peer", defaults.peer),
    h2Peer: text("h2Peer", defaults.h2Peer),
    wgPeer: text("wgPeer", defaults.wgPeer),
    goolPeer: text("goolPeer", defaults.goolPeer),
    wiwOuter: text("wiwOuter", defaults.wiwOuter),
    wiwInner: text("wiwInner", defaults.wiwInner),
    mimOuter: text("mimOuter", defaults.mimOuter),
    mimInner: text("mimInner", defaults.mimInner),

    handshakeVia: text("handshakeVia", defaults.handshakeVia),
    nat64: enumeration("nat64", ["auto", "on", "off"] as const, defaults.nat64),
    exitLoc: text("exitLoc", defaults.exitLoc),
    exitLocSecs: ranged("exitLocSecs", defaults.exitLocSecs, 0, SETTINGS_BOUNDS.exitLocSecsMax),

    noize: noise(),
    opener: enumeration("opener", OPENER_MODES, defaults.opener),
    noQuicV2: flag("noQuicV2", defaults.noQuicV2),
    fragment: flag("fragment", defaults.fragment),
    fragmentSize: text("fragmentSize", defaults.fragmentSize),
    fragmentDelay: text("fragmentDelay", defaults.fragmentDelay),
    masqueSni: text("masqueSni", defaults.masqueSni),

    ech: text("ech", defaults.ech),
    echDns: text("echDns", defaults.echDns),
    echDomain: text("echDomain", defaults.echDomain),
    tlsVerify: flag("tlsVerify", defaults.tlsVerify),
    insecure: flag("insecure", defaults.insecure),
    tlsCiphers: text("tlsCiphers", defaults.tlsCiphers),
    tls13Ciphers: text("tls13Ciphers", defaults.tls13Ciphers),
    tlsGroups: text("tlsGroups", defaults.tlsGroups),
    tlsKeyShares: text("tlsKeyShares", defaults.tlsKeyShares),
    tlsSigalgs: text("tlsSigalgs", defaults.tlsSigalgs),
    tlsCertCompression: text("tlsCertCompression", defaults.tlsCertCompression),
    tlsAlps: text("tlsAlps", defaults.tlsAlps),
    tlsTrustAnchors: text("tlsTrustAnchors", defaults.tlsTrustAnchors),
    tlsServerPadding: optRange("tlsServerPadding", defaults.tlsServerPadding, 0, SETTINGS_BOUNDS.tlsServerPaddingMax),
    disableGrease: flag("disableGrease", defaults.disableGrease),
    enableGreaseSigalgs: flag("enableGreaseSigalgs", defaults.enableGreaseSigalgs),
    enableEchGrease: flag("enableEchGrease", defaults.enableEchGrease),
    disableOcspStapling: flag("disableOcspStapling", defaults.disableOcspStapling),
    disableSct: flag("disableSct", defaults.disableSct),
    disableSessionTicket: flag("disableSessionTicket", defaults.disableSessionTicket),
    disableExtensionPermutation: flag(
      "disableExtensionPermutation",
      defaults.disableExtensionPermutation,
    ),

    torMode: enumeration("torMode", CARRIER_MODES, defaults.torMode),
    torBindPort: ranged("torBindPort", defaults.torBindPort, SETTINGS_BOUNDS.portMin, SETTINGS_BOUNDS.portMax),
    torHttpPort: optPort("torHttpPort", defaults.torHttpPort),
    torBridges: enumeration("torBridges", TOR_BRIDGE_MODES, defaults.torBridges),
    torCustomBridges: text("torCustomBridges", defaults.torCustomBridges),
    torRelays: text("torRelays", defaults.torRelays),
    torRelayPorts: enumeration("torRelayPorts", TOR_RELAY_PORTS, defaults.torRelayPorts),

    psiphonMode: enumeration("psiphonMode", CARRIER_MODES, defaults.psiphonMode),
    psiphonBindPort: ranged("psiphonBindPort", defaults.psiphonBindPort, SETTINGS_BOUNDS.portMin, SETTINGS_BOUNDS.portMax),
    psiphonHttpPort: optPort("psiphonHttpPort", defaults.psiphonHttpPort),
    psiphonRegion: text("psiphonRegion", defaults.psiphonRegion),
    psiphonTransport: enumeration("psiphonTransport", PSIPHON_TRANSPORTS, defaults.psiphonTransport),
    psiphonCdnIps: text("psiphonCdnIps", defaults.psiphonCdnIps),
    psiphonCdnSni: text("psiphonCdnSni", defaults.psiphonCdnSni),
    psiphonCdnSets: text("psiphonCdnSets", defaults.psiphonCdnSets),
    psiphonConfigPath: text("psiphonConfigPath", defaults.psiphonConfigPath),
    psiphonServerEntriesPath: text(
      "psiphonServerEntriesPath",
      defaults.psiphonServerEntriesPath,
    ),

    routeBlock: text("routeBlock", defaults.routeBlock),
    routeDirect: text("routeDirect", defaults.routeDirect),
    routeSniff: flag("routeSniff", defaults.routeSniff),
    bypassLan: flag("bypassLan", defaults.bypassLan),
    upstream: text("upstream", defaults.upstream),

    team: text("team", defaults.team),
    accessEmail: text("accessEmail", defaults.accessEmail),
    accessToken: text("accessToken", defaults.accessToken),
    accessClientId: text("accessClientId", defaults.accessClientId),
    accessClientSecret: text("accessClientSecret", defaults.accessClientSecret),
    gateway: flag("gateway", defaults.gateway),
    apiAddress: text("apiAddress", defaults.apiAddress),
    apiHost: text("apiHost", defaults.apiHost),
    apiSni: text("apiSni", defaults.apiSni),

    routingMode: enumeration("routingMode", ROUTING_MODES, defaults.routingMode),
    bindHost: enumeration("bindHost", BIND_HOSTS, defaults.bindHost),
    socksPort: ranged("socksPort", defaults.socksPort, SETTINGS_BOUNDS.portMin, SETTINGS_BOUNDS.portMax),
    httpProxyEnabled: flag("httpProxyEnabled", defaults.httpProxyEnabled),
    httpPort: ranged("httpPort", defaults.httpPort, SETTINGS_BOUNDS.portMin, SETTINGS_BOUNDS.portMax),
    dns: text("dns", defaults.dns),
    keepaliveSecs: ranged("keepaliveSecs", defaults.keepaliveSecs, 0, SETTINGS_BOUNDS.keepaliveSecsMax),
    noProfileRetry: flag("noProfileRetry", defaults.noProfileRetry),
    noDataCheck: flag("noDataCheck", defaults.noDataCheck),
    validateSecs: ranged("validateSecs", defaults.validateSecs, 0, SETTINGS_BOUNDS.timeoutSecsMax),
    startupSecs: ranged("startupSecs", defaults.startupSecs, 0, SETTINGS_BOUNDS.timeoutSecsMax),
    reconnectSecs: ranged("reconnectSecs", defaults.reconnectSecs, 0, SETTINGS_BOUNDS.timeoutSecsMax),
    perfProfile: enumeration("perfProfile", PERF_PROFILES, defaults.perfProfile),
    logLevel: enumeration("logLevel", CORE_LOG_LEVELS, defaults.logLevel),

    launchAtLogin: flag("launchAtLogin", defaults.launchAtLogin),
  };

  if (refusal.current) {
    return { ok: false, field: refusal.current.field, reason: refusal.current.reason };
  }
  return { ok: true, corrected, settings };
}

export type SettingsCorruption = {
  state: "corrupt";
  reason: string;
  field: string | null;
  detectedAt: number;
  action: "reset";
};

export type SettingsReport =
  | { verdict: "healthy" }
  | { verdict: "corrupt"; corruption: SettingsCorruption }
  | { verdict: "unreadable"; reason: string };

export function parseSettingsError(raw: unknown): SettingsReport {
  if (raw === undefined || raw === null) return { verdict: "healthy" };
  if (typeof raw !== "object" || Array.isArray(raw)) {
    return {
      verdict: "unreadable",
      reason: `expected an object, found ${Array.isArray(raw) ? "a list" : typeof raw}`,
    };
  }
  const o = raw as Record<string, unknown>;
  const unreadable = (detail: string): SettingsReport => ({
    verdict: "unreadable",
    reason: `cannot read ${JSON.stringify(detail)}`,
  });
  if (o.state !== "corrupt") return unreadable(`state ${JSON.stringify(o.state)}`);
  if (typeof o.reason !== "string" || o.reason.length === 0) return unreadable("reason");
  if (o.field !== null && typeof o.field !== "string") return unreadable("field");
  if (typeof o.detectedAt !== "number" || !Number.isFinite(o.detectedAt)) return unreadable("detectedAt");
  if (o.action !== "reset") return unreadable(`action ${JSON.stringify(o.action)}`);
  return {
    verdict: "corrupt",
    corruption: {
      state: "corrupt",
      reason: o.reason,
      field: typeof o.field === "string" ? o.field : null,
      detectedAt: o.detectedAt,
      action: "reset",
    },
  };
}

export function describeSettingsReport(report: SettingsReport): string | null {
  if (report.verdict === "healthy") return null;
  if (report.verdict === "unreadable") {
    return (
      `The shell reported a problem with the settings stored on this device that this ` +
      `build cannot read (${report.reason}). Nothing was overwritten, and nothing can be ` +
      `saved until it is resolved. Choose Reset settings to accept the built-in defaults; ` +
      `the unreadable profile stays on the device.`
    );
  }
  const { corruption } = report;
  const where = corruption.field ? ` (${corruption.field})` : "";
  const when = new Date(corruption.detectedAt).toLocaleString();
  return (
    `Your saved settings could not be read at ${when}: ${corruption.reason}${where}. They were ` +
    `kept on the device, not overwritten, and this screen is showing the built-in defaults — so ` +
    `no edit here can be saved, and connecting is refused too. Choose Reset settings to accept ` +
    `the defaults; the profile that could not be read stays on the device to be restored.`
  );
}
