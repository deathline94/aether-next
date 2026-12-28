// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { SettingsTab } from "./SettingsTab";
import { defaults } from "../types";

afterEach(() => cleanup());

const rejected = {
  code: "validation",
  message: "HTTP port must be 1024–65535 (got 80)",
  field: "httpPort",
};

function renderTab(props: { saveError?: unknown; dirty?: boolean; saved?: boolean } = {}) {
  const { saveError = null, dirty = false, saved = false } = props;
  render(
    <SettingsTab
      settings={{ ...defaults, httpPort: 80 }}
      settingsLocked={false}
      settingsLoaded
      saved={saved}
      dirty={dirty}
      saveError={saveError as never}
      patchSettings={vi.fn()}
    />,
  );
}

describe("SettingsTab save feedback", () => {
  it("shows the shell's rejection where the user can see it", () => {
    renderTab({ saveError: rejected });
    expect(screen.getByRole("alert").textContent).toContain("HTTP port must be 1024");
    expect(screen.getByText("Save Rejected")).toBeTruthy();
    expect(screen.getByText(/Last save was rejected/)).toBeTruthy();
  });

  it("marks the refused input, not the whole form", () => {
    renderTab({ saveError: rejected });
    const refused = screen.getByRole("spinbutton", { name: /^HTTP proxy port$/i });
    const untouched = screen.getByRole("spinbutton", { name: /^SOCKS5 proxy port$/i });
    expect(refused.getAttribute("aria-invalid")).toBe("true");
    expect(untouched.hasAttribute("aria-invalid")).toBe(false);
  });

  it("says nothing when the save was accepted", () => {
    renderTab();
    expect(screen.queryByText("Save Rejected")).toBeNull();
    expect(screen.queryByText(/AUTO-SAVE REJECTED/)).toBeNull();
  });

  it("does not claim it is saving when nothing is pending", () => {
    // The dock pulsed "Auto-Saving / Synchronizing changes…" for as long as the
    // 1.2 s "Synchronized" flash was not showing — including on first load, with
    // no edit made and nothing on its way to disk.
    renderTab();
    expect(screen.queryByText("Synchronizing changes…")).toBeNull();
    expect(screen.queryByText("Auto-Saving")).toBeNull();
    expect(screen.getByText(/no changes pending/i)).toBeTruthy();
    expect(screen.getByText("Idle")).toBeTruthy();
  });

  it("names the three real states distinctly", () => {
    renderTab({ dirty: true });
    expect(screen.getByText("Synchronizing changes…")).toBeTruthy();
    expect(screen.getByText("Auto-Saving")).toBeTruthy();

    cleanup();
    renderTab({ saved: true });
    expect(screen.getByText(/All parameters synchronized/)).toBeTruthy();
    expect(screen.getByText("Synchronized")).toBeTruthy();

    cleanup();
    render(
      <SettingsTab
        settings={defaults}
        settingsLocked={false}
        settingsLoaded={false}
        saved={false}
        dirty={false}
        saveError={null}
        patchSettings={vi.fn()}
      />,
    );
    expect(screen.getByText(/Reading configuration profile from disk/)).toBeTruthy();
  });

  it("renders official CluvexStudio/Aether collapsible configuration sections", () => {
    render(
      <SettingsTab
        settings={{ ...defaults, protocol: "wg", noize: "aggressive" }}
        settingsLocked={false}
        settingsLoaded
        saved={false}
        dirty={false}
        saveError={null}
        patchSettings={vi.fn()}
      />,
    );
    expect(screen.getByText(/Peers, Foreign Exit & NAT64/i)).toBeTruthy();
    expect(screen.getByText(/Anti-DPI & Obfuscation/i)).toBeTruthy();
    expect(screen.getByText(/Advanced TLS & Engine Tuning/i)).toBeTruthy();
  });

  it("exposes all three independent desktop startup switches", () => {
    const patchSettings = vi.fn();
    render(
      <SettingsTab
        settings={{ ...defaults }}
        settingsLocked={false}
        settingsLoaded
        saved={false}
        dirty={false}
        saveError={null}
        patchSettings={patchSettings}
      />,
    );
    expect(screen.getByRole("switch", { name: /launch at windows sign-in/i })).toBeTruthy();
    expect(screen.getByRole("switch", { name: /start minimized to tray/i })).toBeTruthy();
    const connectSwitch = screen.getByRole("switch", { name: /connect on startup/i });
    expect(connectSwitch.getAttribute("aria-checked")).toBe("false");
    fireEvent.click(connectSwitch);
    expect(patchSettings).toHaveBeenCalledWith({ connectOnStartup: true });
  });

  it("exposes Bypass Local Network (LAN) enabled by default and System/Light/Dark appearance", () => {
    const patchSettings = vi.fn();
    const onChangeTheme = vi.fn();
    render(
      <SettingsTab
        settings={{ ...defaults }}
        settingsLocked={false}
        settingsLoaded
        saved={false}
        dirty={false}
        saveError={null}
        theme="system"
        onChangeTheme={onChangeTheme}
        patchSettings={patchSettings}
      />,
    );
    const lanSwitch = screen.getByRole("switch", { name: /bypass local network \(lan\)/i });
    expect(lanSwitch.getAttribute("aria-checked")).toBe("true");
    fireEvent.click(lanSwitch);
    expect(patchSettings).toHaveBeenCalledWith({ bypassLan: false });

    const appearance = screen.getByRole("radiogroup", { name: /appearance/i });
    expect(appearance).toBeTruthy();
    fireEvent.click(screen.getByRole("radio", { name: /^Dark$/i }));
    expect(onChangeTheme).toHaveBeenCalledWith("dark");
  });
});
