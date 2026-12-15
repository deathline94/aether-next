import { beforeEach, describe, expect, it } from "vitest";
import {
  applyProtocolScopedPatch,
  clearProtocolProfiles,
  protocolProfileKey,
  syncProtocolProfile,
} from "./protocolProfiles";

const mem = new Map<string, string>();
Object.defineProperty(globalThis, "window", {
  configurable: true,
  value: {
    localStorage: {
      getItem: (k: string) => mem.get(k) ?? null,
      setItem: (k: string, v: string) => { mem.set(k, String(v)); },
      removeItem: (k: string) => { mem.delete(k); },
      clear: () => { mem.clear(); },
    },
  },
});

const base = {
  protocol: "masque" as const,
  transport: "h3" as const,
  noize: "firewall" as const,
  peer: "",
};

describe("protocolProfiles", () => {
  beforeEach(() => {
    mem.clear();
    clearProtocolProfiles();
  });

  it("isolates obfuscation and pinned peer settings per protocol and transport", () => {
    syncProtocolProfile(base);

    let current = applyProtocolScopedPatch(base, {
      noize: "gfw",
      peer: "162.159.198.1:443",
    });
    expect(current.noize).toBe("gfw");
    expect(current.peer).toBe("162.159.198.1:443");

    current = applyProtocolScopedPatch(current, { protocol: "wg" });
    expect(current.protocol).toBe("wg");
    expect(current.noize).toBe("balanced");
    expect(current.peer).toBe("");

    current = applyProtocolScopedPatch(current, { noize: "light" });
    expect(current.noize).toBe("light");

    current = applyProtocolScopedPatch(current, { protocol: "masque", transport: "h3" });
    expect(current.noize).toBe("gfw");
    expect(current.peer).toBe("162.159.198.1:443");

    current = applyProtocolScopedPatch(current, { protocol: "wg" });
    expect(current.noize).toBe("light");
  });

  it("keys masque and mim by transport while keying non-masque protocols by protocol", () => {
    expect(protocolProfileKey("masque", "h3")).toBe("masque:h3");
    expect(protocolProfileKey("masque", "h2")).toBe("masque:h2");
    expect(protocolProfileKey("mim", "h3")).toBe("mim:h3");
    expect(protocolProfileKey("wg", "h2")).toBe("wg");
    expect(protocolProfileKey("gool", "h3")).toBe("gool");
    expect(protocolProfileKey("tor-only", "h3")).toBe("tor-only");
  });
});
