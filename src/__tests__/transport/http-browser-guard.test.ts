import { afterEach, describe, expect, it } from "vitest";
import http, { type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { loopbackRequestVerdict, maxBodyBytes, startHttpServer } from "../../transport/http.js";

// Browser-reachability guard on the tokenless loopback MCP endpoint: DNS rebinding
// (foreign Host), cross-site browser requests (foreign Origin), and an unbounded body.

function stubServer(): McpServer {
  return new McpServer({ name: "guard-test", version: "0.0.0" }, { capabilities: { tools: {} } });
}

let server: Server | undefined;
afterEach(async () => {
  await new Promise<void>((r) => (server ? server.close(() => r()) : r()));
  server = undefined;
});

async function start(token?: string): Promise<number> {
  server = await startHttpServer({ host: "127.0.0.1", port: 0, token, createServer: stubServer });
  return (server.address() as AddressInfo).port;
}

function post(
  port: number,
  headers: Record<string, string>,
  body = '{"jsonrpc":"2.0","id":1,"method":"ping"}',
): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, path: "/mcp", method: "POST", headers: { "content-type": "application/json", ...headers } },
      (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

describe("loopbackRequestVerdict", () => {
  it.each([
    [{ host: "127.0.0.1:9000" }, true],
    [{ host: "localhost:9000" }, true],
    [{ host: "[::1]:9000" }, true],
    [{ host: "127.0.0.1:9000", origin: "http://localhost:8188" }, true],
    [{ host: "attacker.example:9000" }, false],
    [{ host: "127.0.0.1.attacker.example" }, false],
    [{}, false],
    [{ host: "127.0.0.1:9000", origin: "https://attacker.example" }, false],
    [{ host: "127.0.0.1:9000", origin: "null" }, false],
  ])("%j → %s", (headers, ok) => {
    expect(loopbackRequestVerdict(headers, false).ok).toBe(ok);
  });

  it("lets a token-configured server accept a foreign Host and Origin (token is the gate)", () => {
    // The verdict passes unconditionally with a token, and startHttpServer
    // applies it on every loopback bind — a tunnel forwards a public Host.
    expect(loopbackRequestVerdict({ host: "127.0.0.1:1", origin: "https://x.example" }, true).ok).toBe(true);
    expect(loopbackRequestVerdict({ host: "abc.trycloudflare.com", origin: "https://x.example" }, true).ok).toBe(true);
  });
});

describe("maxBodyBytes", () => {
  it("defaults to 32 MiB and honours COMFYUI_MCP_HTTP_MAX_BODY_MB", () => {
    expect(maxBodyBytes({})).toBe(32 * 1024 * 1024);
    expect(maxBodyBytes({ COMFYUI_MCP_HTTP_MAX_BODY_MB: "1" })).toBe(1024 * 1024);
    expect(maxBodyBytes({ COMFYUI_MCP_HTTP_MAX_BODY_MB: "bogus" })).toBe(32 * 1024 * 1024);
  });
});

describe("startHttpServer browser guard (tokenless loopback)", () => {
  it("refuses a DNS-rebinding request whose Host and Origin both name the attacker", async () => {
    const port = await start();
    const status = await post(port, {
      host: `attacker.example:${port}`,
      origin: `http://attacker.example:${port}`,
    });
    expect(status).toBe(403);
  });

  it("refuses a cross-site browser request", async () => {
    const port = await start();
    expect(await post(port, { origin: "https://attacker.example" })).toBe(403);
  });

  it("does not refuse a plain local client (no Origin)", async () => {
    const port = await start();
    expect(await post(port, {})).not.toBe(403);
  });

  it("returns 413 for an oversized body", async () => {
    const prev = process.env.COMFYUI_MCP_HTTP_MAX_BODY_MB;
    process.env.COMFYUI_MCP_HTTP_MAX_BODY_MB = "0.001"; // ~1 KB
    try {
      const port = await start();
      expect(await post(port, {}, JSON.stringify({ pad: "x".repeat(10_000) }))).toBe(413);
    } finally {
      if (prev === undefined) delete process.env.COMFYUI_MCP_HTTP_MAX_BODY_MB;
      else process.env.COMFYUI_MCP_HTTP_MAX_BODY_MB = prev;
    }
  });

  it("with a token, does not apply the Host guard (tunnels forward a public Host)", async () => {
    const port = await start("t0ken");
    const status = await post(port, { host: "abc.trycloudflare.com", authorization: "Bearer t0ken" });
    expect(status).not.toBe(403);
    expect(status).not.toBe(401);
  });
});
