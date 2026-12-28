// @vitest-environment jsdom
import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useTheme } from "@aether/ui";

function installMatchMedia(initialDark: boolean) {
  let matches = initialDark;
  const listeners = new Set<(event: MediaQueryListEvent) => void>();
  const mq = {
    media: "(prefers-color-scheme: dark)",
    get matches() {
      return matches;
    },
    onchange: null,
    addEventListener: (_type: string, cb: (event: MediaQueryListEvent) => void) => {
      listeners.add(cb);
    },
    removeEventListener: (_type: string, cb: (event: MediaQueryListEvent) => void) => {
      listeners.delete(cb);
    },
    addListener: (cb: (event: MediaQueryListEvent) => void) => {
      listeners.add(cb);
    },
    removeListener: (cb: (event: MediaQueryListEvent) => void) => {
      listeners.delete(cb);
    },
    dispatchEvent: () => false,
  } as unknown as MediaQueryList;

  vi.stubGlobal("matchMedia", vi.fn(() => mq));

  return {
    setDark(next: boolean) {
      matches = next;
      const event = { matches: next, media: mq.media } as MediaQueryListEvent;
      listeners.forEach((cb) => cb(event));
    },
  };
}

describe("useTheme", () => {
  beforeEach(() => {
    window.localStorage.clear();
    delete document.documentElement.dataset.theme;
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("defaults to system mode and follows live OS theme changes", () => {
    const media = installMatchMedia(false);
    const { result } = renderHook(() => useTheme());
    expect(result.current.theme).toBe("system");
    expect(result.current.resolvedTheme).toBe("light");
    expect(result.current.isDark).toBe(false);
    expect(document.documentElement.dataset.theme).toBe("light");

    act(() => {
      media.setDark(true);
    });

    expect(result.current.theme).toBe("system");
    expect(result.current.resolvedTheme).toBe("dark");
    expect(result.current.isDark).toBe(true);
    expect(document.documentElement.dataset.theme).toBe("dark");
  });

  it("persists explicit light/dark overrides and ignores system changes while overridden", () => {
    const media = installMatchMedia(true);
    const { result } = renderHook(() => useTheme());
    expect(result.current.isDark).toBe(true);

    act(() => {
      result.current.setTheme("light");
    });
    expect(result.current.theme).toBe("light");
    expect(result.current.isDark).toBe(false);
    expect(window.localStorage.getItem("aether-theme")).toBe("light");

    act(() => {
      media.setDark(false);
      media.setDark(true);
    });
    expect(result.current.theme).toBe("light");
    expect(result.current.isDark).toBe(false);

    act(() => {
      result.current.toggleTheme();
    });
    expect(result.current.theme).toBe("dark");
    expect(result.current.isDark).toBe(true);
    expect(window.localStorage.getItem("aether-theme")).toBe("dark");
  });

  it("restores stored light, dark, or system preference", () => {
    installMatchMedia(true);
    window.localStorage.setItem("aether-theme", "light");
    const first = renderHook(() => useTheme());
    expect(first.result.current.theme).toBe("light");
    expect(first.result.current.isDark).toBe(false);
    first.unmount();

    window.localStorage.setItem("aether-theme", "system");
    const second = renderHook(() => useTheme());
    expect(second.result.current.theme).toBe("system");
    expect(second.result.current.isDark).toBe(true);
  });
});
