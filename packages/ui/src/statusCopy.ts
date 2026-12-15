import { isRuntimeStatus, noiseIsInert } from "./index";
import type { RuntimeStatus } from "./index";
import type { RoutingMode, Transport, TunnelProtocol } from "./enums";

export interface PlatformCapabilities {
  canSetSystemProxy: boolean;
  routeName: string;
  routeSubject: string;
  actionVerb: "Tap" | "Click";
}

export type HeroLines = { eyebrow: string; title: string; badge: string };

const HERO_COPY: Record<RuntimeStatus, HeroLines> = {
  disconnected: { eyebrow: "NOT CONNECTED", title: "Ready to connect", badge: "NOT CONNECTED" },
  connecting: { eyebrow: "CONNECTING", title: "Connecting…", badge: "CONNECTING" },
  connected: { eyebrow: "CONNECTED", title: "Connected", badge: "CONNECTED" },
  error: { eyebrow: "CONNECTION FAILED", title: "Connection failed", badge: "CONNECTION FAILED" },
};

const UNKNOWN_HERO: HeroLines = {
  eyebrow: "STATE UNKNOWN",
  title: "Status unavailable",
  badge: "STATE UNKNOWN",
};

export function heroCopy(status: string): HeroLines {
  return isRuntimeStatus(status) ? HERO_COPY[status] : UNKNOWN_HERO;
}

export type ConnectedCopy = { badge: string; body: string };

export function connectedCopy(mode: RoutingMode, platform: PlatformCapabilities): ConnectedCopy {
  if (mode === "tun") {
    return {
      badge: "CONNECTED · WHOLE DEVICE VPN",
      body: `Every app on this device is going through ${platform.routeName}.`,
    };
  }
  if (mode === "system-proxy" && platform.canSetSystemProxy) {
    return {
      badge: "CONNECTED · SYSTEM PROXY",
      body: "The system proxy is set to Aether's own ports, so applications that follow it are covered.",
    };
  }
  if (mode === "system-proxy") {
    return {
      badge: "CONNECTED · LOCAL PROXY",
      body:
        "This platform does not let an app set the system proxy, so the saved mode acts as the local one: " +
        "only apps you point at Aether's own ports go through it.",
    };
  }
  return {
    badge: "CONNECTED · LOCAL PROXY",
    body:
      "Aether's local proxy ports are open. Only apps you point at them go through it — every other app on this device is untouched.",
  };
}

export type ListenerState = { http: string; socks: string };

export function portStateCopy(
  connected: boolean,
  mode: RoutingMode,
  platform: PlatformCapabilities,
): ListenerState {
  if (!connected) return { http: "idle", socks: "idle" };
  if (mode === "tun") {
    return {
      http: "HTTP listener available (VPN routes)",
      socks: "SOCKS5 listener available (VPN routes)",
    };
  }
  if (mode === "system-proxy" && platform.canSetSystemProxy) {
    return { http: "HTTP proxy configured", socks: "SOCKS5 configured" };
  }
  return { http: "HTTP listener open", socks: "SOCKS5 listener open" };
}

export type CoverageClaim = { answer: string; detail: string };

export function coverageClaim(
  mode: RoutingMode,
  platform: PlatformCapabilities,
  httpPort: number,
  socksPort: number,
): CoverageClaim {
  if (mode === "tun") {
    return {
      answer: "Whole device",
      detail: `${platform.routeSubject} carries every app on this device.`,
    };
  }
  if (mode === "system-proxy" && platform.canSetSystemProxy) {
    return {
      answer: "Apps that follow the system proxy",
      detail: `The system proxy points at 127.0.0.1:${httpPort} (HTTP) and :${socksPort} (SOCKS5), so applications that read it are covered.`,
    };
  }
  if (mode === "system-proxy") {
    return {
      answer: "Apps you set up",
      detail: `This platform has no API for an app to set the system proxy, so point each app at 127.0.0.1:${httpPort} (HTTP) or :${socksPort} (SOCKS5) yourself.`,
    };
  }
  return {
    answer: "Apps you set up",
    detail: `Give an app the proxy 127.0.0.1:${httpPort} (HTTP) or :${socksPort} (SOCKS5). Other apps keep going directly.`,
  };
}

const STATE_ANSWER: Record<RuntimeStatus, string> = {
  disconnected: "Not connected",
  connecting: "Connecting",
  connected: "Connected",
  error: "Failed",
};

const STATE_DETAIL: Record<RuntimeStatus, string> = {
  disconnected: "Nothing is running yet.",
  connecting: "Starting the official Aether core…",
  connected: "Session is up.",
  error: "Last attempt failed.",
};

export function stateAnswer(status: string): string {
  return isRuntimeStatus(status) ? STATE_ANSWER[status] : "Unknown";
}

export function stateDetail(status: string, reported: string): string {
  const said = reported.trim();
  if (said) return said;
  return isRuntimeStatus(status) ? STATE_DETAIL[status] : "No detail reported.";
}

export type EndpointClaim = { answer: string; detail: string };

export function endpointClaim(endpoint: string | null, running: boolean): EndpointClaim {
  return {
    answer: endpoint || (running ? "Finding one…" : "Not connected"),
    detail: endpoint
      ? "The address this session is carrying traffic to."
      : "The address appears here once the session has one.",
  };
}

export function startHint(platform: PlatformCapabilities): string {
  return `${platform.actionVerb} the power button to connect. Official Aether core opens an encrypted tunnel; connection status shows what that covers on this device.`;
}

export function powerHint(running: boolean, platform: PlatformCapabilities): string {
  return `${platform.actionVerb.toUpperCase()} TO ${running ? "DISCONNECT" : "CONNECT"}`;
}

const CARRIER_COPY: Record<
  TunnelProtocol,
  { chip: (t: Transport) => string; transport: (t: Transport) => string; headline: string }
> = {
  masque: {
    chip: (t) => (t === "h3" ? "QUIC/UDP" : "H2/TLS"),
    transport: (t) => (t === "h3" ? "HTTP/3" : "HTTP/2"),
    headline: "MASQUE",
  },
  wg: {
    chip: () => "WIREGUARD",
    transport: () => "UDP WireGuard",
    headline: "WireGuard",
  },
  gool: {
    chip: (t) => (t === "h3" ? "MASQUE+WG" : "H2+WG"),
    transport: () => "WireGuard over MASQUE (NAT64)",
    headline: "Gool (NAT64)",
  },
  "gool-classic": {
    chip: () => "WG x2",
    transport: () => "WireGuard in WireGuard",
    headline: "Gool Classic",
  },
  mim: {
    chip: (t) => (t === "h3" ? "QUIC/UDP x2" : "H2/TLS x2"),
    transport: (t) => (t === "h3" ? "MASQUE H3 in MASQUE H3" : "MASQUE H2 in MASQUE H2"),
    headline: "MASQUE-in-MASQUE",
  },
  "tor-only": {
    chip: () => "TOR",
    transport: () => "Tor (arti + pluggable transports)",
    headline: "Tor Only",
  },
  "psiphon-only": {
    chip: () => "PSIPHON",
    transport: () => "Psiphon Tunnel Core",
    headline: "Psiphon Only",
  },
};

export function carrierChip(settings: { protocol: TunnelProtocol; transport: Transport }): string {
  return CARRIER_COPY[settings.protocol].chip(settings.transport);
}

export function transportName(settings: { protocol: TunnelProtocol; transport: Transport }): string {
  return CARRIER_COPY[settings.protocol].transport(settings.transport);
}

export function protocolHeadline(settings: { protocol: TunnelProtocol; transport: Transport }): string {
  return CARRIER_COPY[settings.protocol].headline;
}

export function noiseSettingCopy(settings: {
  protocol: TunnelProtocol;
  transport: Transport;
  noize: string;
}): string {
  if (noiseIsInert(settings.protocol, settings.transport)) return "Off (not used on this mode)";
  return settings.noize === "off" ? "Off" : `On — ${settings.noize} padding`;
}

export function cipherSettingCopy(protocol: TunnelProtocol): string {
  if (protocol === "wg" || protocol === "gool-classic") return "ChaCha20-Poly1305";
  if (protocol === "tor-only" || protocol === "psiphon-only") return "Managed by carrier";
  return "Chosen with the server";
}

export function trafficChip(connected: boolean, running: boolean, mode: RoutingMode): string {
  if (connected) return mode === "tun" ? "VPN ROUTING" : "PROXY PORTS OPEN";
  return running ? "STARTING" : "OFF";
}

export function engineStateCopy(connected: boolean, running: boolean): string {
  if (connected) return "Engine is up and carrying connections";
  return running ? "Engine is starting" : "Engine stopped — connect to start it";
}

export function processStateCopy(pid: number | null): { headline: string; chip: string } {
  return pid
    ? { headline: `Running (PID ${pid})`, chip: "RUNNING" }
    : { headline: "Stopped", chip: "STOPPED" };
}

export function roundTripLabel(ms: number | null | undefined): string {
  return typeof ms === "number" && Number.isFinite(ms) && ms > 0 ? `${Math.round(ms)} ms` : "not measured";
}

export function powerControlLabel(running: boolean): string {
  return running ? "Disconnect Aether" : "Connect Aether";
}

export function connectionTestCopy(
  connected: boolean,
  testBusy: boolean,
): { prompt: string; button: string } {
  return {
    prompt: connected
      ? "Send one request through Aether to measure the round trip."
      : "Connect first — then run this to check the path works.",
    button: testBusy ? "Testing…" : "Test connection",
  };
}

export const PINNED_PEER_LABEL = "Pinned to one server:";
export const PINNED_PEER_CLEAR_LABEL = "Clear (pick a server automatically)";

export function streamLabel(status: string): string {
  switch (status) {
    case "connected":
      return "Live session logs";
    case "connecting":
      return "Waiting for the engine to start";
    case "error":
      return "Stopped after an error";
    default:
      return "No session running";
  }
}

export type LogFilterId = "milestones" | "hits" | "errors" | "raw";

export const LOG_FILTER_LABELS: { id: LogFilterId; label: string }[] = [
  { id: "milestones", label: "Key events" },
  { id: "hits", label: "Servers found" },
  { id: "errors", label: "Errors" },
  { id: "raw", label: "All lines" },
];

export const LOG_FILTER_HINT =
  '"Key events" keeps only the lines that say something changed. Pick "All lines" to read every line the engine sent.';

export const TERMINAL_TITLE = "aether session log · read only";

export type NordicProtocolChoice = {
  id: string;
  title: string;
  subtitle: string;
  protocol: TunnelProtocol;
  transport: Transport;
};

export const NORDIC_PROTOCOL_CHOICES: readonly NordicProtocolChoice[] = [
  {
    id: "masque-h3",
    title: "MASQUE H3",
    subtitle: "QUIC · Fast modern UDP tunnel",
    protocol: "masque",
    transport: "h3",
  },
  {
    id: "masque-h2",
    title: "MASQUE H2",
    subtitle: "TCP · Best on restricted networks",
    protocol: "masque",
    transport: "h2",
  },
  {
    id: "wg",
    title: "WireGuard",
    subtitle: "UDP · Classic WARP tunnel",
    protocol: "wg",
    transport: "h3",
  },
  {
    id: "gool",
    title: "Gool (NAT64)",
    subtitle: "WireGuard in MASQUE · Foreign exit",
    protocol: "gool",
    transport: "h3",
  },
  {
    id: "gool-classic",
    title: "Gool Classic",
    subtitle: "Double WireGuard · WARP-in-WARP",
    protocol: "gool-classic",
    transport: "h3",
  },
  {
    id: "mim",
    title: "MASQUE-in-MASQUE",
    subtitle: "Dual-hop MASQUE · Changed exit",
    protocol: "mim",
    transport: "h3",
  },
  {
    id: "tor-only",
    title: "Tor Only",
    subtitle: "Built-in Tor with auto bridges",
    protocol: "tor-only",
    transport: "h3",
  },
  {
    id: "psiphon-only",
    title: "Psiphon Only",
    subtitle: "Built-in Psiphon with CDN fronting",
    protocol: "psiphon-only",
    transport: "h3",
  },
];

export function matchProtocolChoice(
  protocol: TunnelProtocol,
  transport: Transport,
): NordicProtocolChoice {
  if (protocol === "masque") {
    return (
      NORDIC_PROTOCOL_CHOICES.find((c) => c.protocol === "masque" && c.transport === transport) ??
      NORDIC_PROTOCOL_CHOICES[0]!
    );
  }
  return NORDIC_PROTOCOL_CHOICES.find((c) => c.protocol === protocol) ?? NORDIC_PROTOCOL_CHOICES[0]!;
}

export function nordicHeroHeadline(
  status: RuntimeStatus,
  routingMode: RoutingMode,
  canSetSystemProxy: boolean,
): string {
  if (status === "connected") {
    const systemWide = routingMode === "tun" || (canSetSystemProxy && routingMode === "system-proxy");
    return systemWide ? "Protected" : "Connected";
  }
  if (status === "connecting") return "Connecting…";
  if (status === "error") return "Connection Failed";
  return "Standby";
}

export function nordicRoutingSummary(mode: RoutingMode, platform: "desktop" | "android"): string {
  if (platform === "android") {
    return mode === "tun" ? "Full Device VPN" : "Local Proxy Only";
  }
  if (mode === "system-proxy") return "System Proxy (WinINET)";
  return "Local Proxy Only";
}
