import { afterEach, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { UiBridge, isNonPublicHostname, tokenlessBridgeUpgradeVerdict } from "../../services/ui-bridge.js";

// The tokenless loopback bridge must not admit WebSockets from arbitrary web pages:
// browsers apply no CORS to WebSockets, so before this guard any open page could
// connect and send `user_message` turns to the agent.

describe("tokenlessBridgeUpgradeVerdict", () => {
  const comfyuiOrigin = "http://192.168.1.50:8188";
  it.each([
    // [headers, ok]
    [{ host: "127.0.0.1:9101" }, true], // non-browser local client
    [{ host: "127.0.0.1:9101", origin: "http://127.0.0.1:8188" }, true],
    [{ host: "127.0.0.1:9101", origin: "http://localhost:8000" }, true], // Desktop dynamic port
    [{ host: "localhost:9101", origin: "http://[::1]:8188" }, true],
    [{ host: "127.0.0.1:9101", origin: "http://192.168.1.50:8188" }, true], // configured COMFYUI_URL
    [{ host: "127.0.0.1:9101", origin: "https://attacker.example" }, false],
    [{ host: "127.0.0.1:9101", origin: "null" }, false],
    [{ host: "127.0.0.1:9101", origin: "http://192.168.1.51:8188" }, true], // another LAN ComfyUI (#952)
    [{ host: "127.0.0.1:9101", origin: "http://desktop-pc:8188" }, true],
    [{ host: "127.0.0.1:9101", origin: "https://comfy.example.net" }, false], // public host, not configured
    [{ host: "127.0.0.1:9101", origin: "ws://127.0.0.1:8188" }, false], // browsers never send ws: origins
    [{ host: "attacker.example:9101", origin: "http://attacker.example:9101" }, false], // rebinding
    [{ origin: "http://127.0.0.1:8188" }, false], // no Host
  ])("%j → %s", (headers, ok) => {
    expect(tokenlessBridgeUpgradeVerdict(headers, { comfyuiOrigin }).ok).toBe(ok);
  });

  it("admits origins listed in COMFYUI_MCP_BRIDGE_ALLOWED_ORIGINS", () => {
    const headers = { host: "127.0.0.1:9101", origin: "https://comfy.example.net" };
    expect(tokenlessBridgeUpgradeVerdict(headers).ok).toBe(false);
    expect(
      tokenlessBridgeUpgradeVerdict(headers, { extraOrigins: "https://other.example, https://comfy.example.net/" }).ok,
    ).toBe(true);
  });
});

describe("isNonPublicHostname", () => {
  it.each([
    ["127.0.0.1", true], ["10.1.2.3", true], ["172.16.0.1", true], ["172.31.255.1", true],
    ["192.168.0.9", true], ["169.254.1.1", true], ["[::1]", true], ["fd12:3456::1", true],
    ["fe80::1", true], ["::ffff:192.168.1.2", true], ["localhost", true], ["desktop-pc", true],
    ["comfy.local", true], ["nas.lan", true], ["box.home.arpa", true],
    ["8.8.8.8", false], ["172.32.0.1", false], ["2001:db8::1", false], ["attacker.example", false],
    ["localhost.attacker.example", false], ["192.168.1.1.nip.io", false], ["", false],
  ])("%s → %s", (h, ok) => expect(isNonPublicHostname(h)).toBe(ok));
});

describe("tokenless UiBridge listener", () => {
  let bridge: UiBridge | undefined;
  afterEach(async () => {
    await bridge?.stop();
    bridge = undefined;
  });

  async function startBridge(): Promise<{ port: number; events: Array<{ type: string }> }> {
    const port = 21000 + Math.floor(Math.random() * 2000);
    bridge = new UiBridge(port, null, "127.0.0.1");
    const events: Array<{ type: string }> = [];
    bridge.onPanelMessage = (ev) => events.push(ev as { type: string });
    bridge.start();
    expect(await bridge.whenReady()).toBe(true);
    return { port, events };
  }

  function attempt(port: number, origin?: string): Promise<"open" | number> {
    return new Promise((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/`, origin ? { headers: { Origin: origin } } : {});
      ws.on("open", () => {
        ws.send(JSON.stringify({ type: "hello", tab_id: "t1", headless: false }));
        ws.send(JSON.stringify({ type: "user_message", text: "probe", mid: "m1" }));
        setTimeout(() => {
          ws.close();
          resolve("open");
        }, 200);
      });
      ws.on("unexpected-response", (_req, res) => resolve(res.statusCode ?? 0));
      ws.on("error", () => {});
    });
  }

  it("rejects a foreign web page and delivers nothing to the agent", async () => {
    const { port, events } = await startBridge();
    expect(await attempt(port, "https://attacker.example")).toBe(403);
    expect(events.some((e) => e.type === "user_message")).toBe(false);
  });

  it("still admits the local ComfyUI page", async () => {
    const { port, events } = await startBridge();
    expect(await attempt(port, "http://127.0.0.1:8188")).toBe("open");
    expect(events.some((e) => e.type === "user_message")).toBe(true);
  });
});
