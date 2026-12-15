/*
 * Canonical wire enums for Desktop and Android, matching official
 * CluvexStudio/Aether v2.5.0 CLI/environment-variable vocabularies.
 */

export const IP_FAMILIES = ["v4", "v6", "both"] as const;
export type IpFamily = (typeof IP_FAMILIES)[number];
export const IP_FAMILY_OPTIONS: readonly { value: IpFamily; label: string }[] = [
  { value: "v4", label: "IPv4 Only" },
  { value: "v6", label: "IPv6 Only" },
  { value: "both", label: "Dual-Stack" },
];

const IP_FAMILY_DISPLAY: Record<IpFamily, string> = {
  v4: "IPv4",
  v6: "IPv6",
  both: "IPv4 + IPv6",
};

export function ipFamilyLabel(ipVersion: IpFamily): string {
  return IP_FAMILY_DISPLAY[ipVersion];
}

export const SCAN_MODES = ["turbo", "balanced", "thorough", "verified", "ironclad"] as const;
export type ScanMode = (typeof SCAN_MODES)[number];
export const SCAN_MODE_OPTIONS: readonly { value: ScanMode; label: string }[] = [
  { value: "turbo", label: "Turbo (Stop at first working gateway)" },
  { value: "balanced", label: "Balanced (Collect a few, keep fastest)" },
  { value: "thorough", label: "Thorough (Sweep whole candidate pools)" },
  { value: "verified", label: "Verified (Measured connect-ip edges only)" },
  { value: "ironclad", label: "Ironclad (Real HTTP round-trip per candidate)" },
];

export const TUNNEL_PROTOCOLS = [
  "masque",
  "wg",
  "gool",
  "gool-classic",
  "mim",
  "tor-only",
  "psiphon-only",
] as const;
export type TunnelProtocol = (typeof TUNNEL_PROTOCOLS)[number];
export const TUNNEL_PROTOCOL_OPTIONS: readonly { value: TunnelProtocol; label: string }[] = [
  { value: "masque", label: "MASQUE" },
  { value: "wg", label: "WireGuard" },
  { value: "gool", label: "Gool (NAT64)" },
  { value: "gool-classic", label: "Gool Classic" },
  { value: "mim", label: "MASQUE-in-MASQUE" },
  { value: "tor-only", label: "Tor Only" },
  { value: "psiphon-only", label: "Psiphon Only" },
];

export const TRANSPORTS = ["h3", "h2"] as const;
export type Transport = (typeof TRANSPORTS)[number];
export const TRANSPORT_OPTIONS: readonly { value: Transport; label: string }[] = [
  { value: "h3", label: "HTTP/3 (QUIC)" },
  { value: "h2", label: "HTTP/2 (TCP)" },
];

export const ROUTING_MODES = ["system-proxy", "proxy-only", "tun"] as const;
export type RoutingMode = (typeof ROUTING_MODES)[number];
export const ROUTING_MODE_OPTIONS: readonly { value: RoutingMode; label: string }[] = [
  { value: "system-proxy", label: "System Proxy" },
  { value: "proxy-only", label: "Proxy Only" },
  { value: "tun", label: "TUN (Full System)" },
];

export const NOIZE_PROFILES = [
  "off",
  "light",
  "firewall",
  "balanced",
  "gfw",
  "aggressive",
] as const;
export type NoizeProfile = (typeof NOIZE_PROFILES)[number];
export const NOIZE_OPTIONS: readonly { value: NoizeProfile; label: string }[] = [
  { value: "off", label: "Off — no padding" },
  { value: "light", label: "Light — minimal padding" },
  { value: "firewall", label: "Firewall — default MASQUE" },
  { value: "balanced", label: "Balanced — default WG/Gool" },
  { value: "gfw", label: "GFW — strict networks" },
  { value: "aggressive", label: "Aggressive — maximum padding" },
];

export const OPENER_MODES = ["auto", "stun", "quic-v2", "off"] as const;
export type OpenerMode = (typeof OPENER_MODES)[number];
export const OPENER_OPTIONS: readonly { value: OpenerMode; label: string }[] = [
  { value: "auto", label: "Auto (STUN + QUIC v2)" },
  { value: "stun", label: "STUN (Call opener)" },
  { value: "quic-v2", label: "QUIC v2" },
  { value: "off", label: "Off" },
];

export const CARRIER_MODES = ["off", "chain", "reverse"] as const;
export type CarrierMode = (typeof CARRIER_MODES)[number];
export const CARRIER_MODE_OPTIONS: readonly { value: CarrierMode; label: string }[] = [
  { value: "off", label: "Off" },
  { value: "chain", label: "Inside Tunnel" },
  { value: "reverse", label: "Carry Tunnel" },
];

export const TOR_BRIDGE_MODES = ["auto", "force", "off"] as const;
export type TorBridgeMode = (typeof TOR_BRIDGE_MODES)[number];
export const TOR_BRIDGE_OPTIONS: readonly { value: TorBridgeMode; label: string }[] = [
  { value: "auto", label: "Auto (Direct then bridges)" },
  { value: "force", label: "Force Bridges (--tor-bridges)" },
  { value: "off", label: "Off (No bridges)" },
];

export const TOR_RELAY_PORTS = ["web", "any"] as const;
export type TorRelayPorts = (typeof TOR_RELAY_PORTS)[number];
export const TOR_RELAY_PORT_OPTIONS: readonly { value: TorRelayPorts; label: string }[] = [
  { value: "web", label: "Web (80 & 443)" },
  { value: "any", label: "Any Port" },
];

export const PSIPHON_TRANSPORTS = ["auto", "cdn", "direct"] as const;
export type PsiphonTransport = (typeof PSIPHON_TRANSPORTS)[number];
export const PSIPHON_TRANSPORT_OPTIONS: readonly { value: PsiphonTransport; label: string }[] = [
  { value: "auto", label: "Auto" },
  { value: "cdn", label: "CDN Fronted" },
  { value: "direct", label: "Direct" },
];

export const PERF_PROFILES = ["auto", "low", "medium", "high"] as const;
export type PerfProfile = (typeof PERF_PROFILES)[number];
export const PERF_PROFILE_OPTIONS: readonly { value: PerfProfile; label: string }[] = [
  { value: "auto", label: "Auto (Hardware detect)" },
  { value: "low", label: "Low (Small/embedded)" },
  { value: "medium", label: "Medium (Desktop/phone)" },
  { value: "high", label: "High (Server)" },
];

export const CORE_LOG_LEVELS = ["error", "warn", "info", "debug", "trace"] as const;
export type CoreLogLevel = (typeof CORE_LOG_LEVELS)[number];
export const CORE_LOG_LEVEL_OPTIONS: readonly { value: CoreLogLevel; label: string }[] = [
  { value: "error", label: "Error" },
  { value: "warn", label: "Warn" },
  { value: "info", label: "Info (Default)" },
  { value: "debug", label: "Debug" },
  { value: "trace", label: "Trace" },
];

export const BIND_HOSTS = ["127.0.0.1", "0.0.0.0"] as const;
export type BindHost = (typeof BIND_HOSTS)[number];
export const BIND_HOST_OPTIONS: readonly { value: BindHost; label: string }[] = [
  { value: "127.0.0.1", label: "Loopback (127.0.0.1)" },
  { value: "0.0.0.0", label: "LAN (0.0.0.0)" },
];

export const REGISTER_TARGETS = [
  "masque",
  "wg",
  "gool",
  "gool-classic",
  "mim",
  "all",
] as const;
export type RegisterTarget = (typeof REGISTER_TARGETS)[number];
export const REGISTER_TARGET_OPTIONS: readonly { value: RegisterTarget; label: string }[] = [
  { value: "masque", label: "MASQUE" },
  { value: "wg", label: "WireGuard" },
  { value: "gool", label: "Gool" },
  { value: "gool-classic", label: "Gool Classic" },
  { value: "mim", label: "MASQUE-in-MASQUE" },
  { value: "all", label: "All Identities" },
];

export function oneOf<T extends string>(
  value: unknown,
  allowed: readonly T[],
  fallback: T,
): T {
  return typeof value === "string" && (allowed as readonly string[]).includes(value)
    ? (value as T)
    : fallback;
}

export const LOG_LEVELS = ["info", "warn", "error"] as const;
export type LogLevel = (typeof LOG_LEVELS)[number];

export const SPEED_PROFILES = [
  {
    id: "masque-h3",
    label: "MASQUE H3",
    hintSubject: "MASQUE H3",
    protocol: "masque",
    transport: "h3",
  },
  {
    id: "masque-h2",
    label: "MASQUE H2",
    hintSubject: "MASQUE H2",
    protocol: "masque",
    transport: "h2",
  },
  {
    id: "wg",
    label: "WireGuard",
    hintSubject: "WireGuard",
    protocol: "wg",
    transport: "h3",
  },
  {
    id: "gool",
    label: "Gool (NAT64)",
    hintSubject: "Gool (NAT64)",
    protocol: "gool",
    transport: "h3",
  },
  {
    id: "mim",
    label: "MASQUE-in-MASQUE",
    hintSubject: "MASQUE-in-MASQUE",
    protocol: "mim",
    transport: "h3",
  },
] as const;

export type SpeedProfile = (typeof SPEED_PROFILES)[number];

export function speedProfileName(profile: SpeedProfile): string {
  return profile.hintSubject;
}

export function speedProfileHint(profile: SpeedProfile, routingLabel: string): string {
  return `${speedProfileName(profile)} · balanced scan · ${routingLabel}`;
}
