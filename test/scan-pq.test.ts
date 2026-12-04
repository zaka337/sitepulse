import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Fetched } from "../src/net/fetcher.js";
import { scan } from "../src/scan.js";
import type { CheckResult } from "../src/types.js";
import { ScanError } from "../src/types.js";
import { GOOD_HTML } from "./fixtures/server.js";

/* How scan() uses the key-exchange probe: when it asks, whom it asks, with which limits, and what a refusal or a failure
   becomes in the report. The page fetch and the probe are both replaced here (the probe itself is tested against real
   sockets in pqprobe.test.ts), so every case is exact and nothing touches the network. */

const mocks = vi.hoisted(() => ({ probe: vi.fn(), fetchUrl: vi.fn() }));
vi.mock("../src/net/pqprobe.js", async (original) => ({ ...(await original<typeof import("../src/net/pqprobe.js")>()), probeKeyExchange: mocks.probe }));
vi.mock("../src/net/fetcher.js", async (original) => ({ ...(await original<typeof import("../src/net/fetcher.js")>()), fetchUrl: mocks.fetchUrl }));

/** What a site answers to any request: the good page, 404 for the three files a scan looks for */
function answer(url: string): Fetched {
  const u = new URL(url);
  const page: Fetched = {
    url,
    finalUrl: u.hostname === "example.org" ? "https://www.example.org/" : url, // example.org redirects to www
    status: 200,
    statusText: "OK",
    headers: { "content-type": "text/html; charset=utf-8" },
    setCookies: [],
    redirects: [],
    contentType: "text/html; charset=utf-8",
    encoding: "gzip",
    body: GOOD_HTML,
    bodyBytes: GOOD_HTML.length,
    truncated: false,
    ttfbMs: 20,
    totalMs: 30,
  };
  if (["/robots.txt", "/sitemap.xml", "/favicon.ico"].includes(u.pathname)) {
    return { ...page, status: 404, statusText: "Not Found", contentType: "text/plain", headers: { "content-type": "text/plain" }, body: "", bodyBytes: 0 };
  }
  return page;
}

beforeEach(() => {
  mocks.probe.mockReset();
  mocks.fetchUrl.mockReset();
  mocks.fetchUrl.mockImplementation(async (url: string) => answer(url));
});

const pq = (r: { results: CheckResult[] }) => r.results.find((x) => x.id === "sec-pq-kex");
const HYBRID = { verdict: "pq", group: 0x11ec, groupName: "X25519MLKEM768" } as const;

describe("scan() and the key-exchange probe", () => {
  it("probes the host of the final page, on 443, with the scan's own limits, and reports a pass", async () => {
    mocks.probe.mockResolvedValue(HYBRID);
    const r = await scan("https://example.com");
    expect(mocks.probe).toHaveBeenCalledTimes(1);
    const [host, port, options] = mocks.probe.mock.calls[0]!;
    expect(host).toBe("example.com");
    expect(port).toBe(443);
    expect(options.allowPrivate).toBeUndefined(); // never switched on for a normal scan
    expect(options.allowedPorts).toBeUndefined();
    expect(options.signal).toBeInstanceOf(AbortSignal);
    expect(options.timeoutMs).toBeGreaterThanOrEqual(1000);
    expect(options.timeoutMs).toBeLessThanOrEqual(5000);
    expect(pq(r)).toMatchObject({ status: "pass", category: "security", title: "Post-quantum key exchange", weight: 2 });
  });

  it("probes where the page ended up after redirects, not where the scan started", async () => {
    mocks.probe.mockResolvedValue(HYBRID);
    await scan("https://example.org");
    expect(mocks.probe.mock.calls[0]![0]).toBe("www.example.org");
  });

  it("keeps the port of the page and the caller's own rules about ports and private addresses", async () => {
    mocks.probe.mockResolvedValue(HYBRID);
    await scan("https://example.com:8443/", { allowedPorts: [8443] });
    expect(mocks.probe.mock.calls[0]![1]).toBe(8443);
    expect(mocks.probe.mock.calls[0]![2].allowedPorts).toEqual([8443]);
    mocks.probe.mockClear();
    await scan("https://localhost:3443/", { allowPrivate: true });
    expect(mocks.probe.mock.calls[0]![2].allowPrivate).toBe(true);
  });

  it("never gives the probe more time than the scan has left", async () => {
    mocks.probe.mockResolvedValue(HYBRID);
    await scan("https://example.com", { budgetMs: 2000 });
    expect(mocks.probe.mock.calls[0]![2].timeoutMs).toBeLessThanOrEqual(2000);
  });

  it.each([
    ["classic", { verdict: "classic", group: 0x1d, groupName: "x25519" }, "warn"],
    ["no-tls13", { verdict: "no-tls13" }, "warn"],
    ["mishandled", { verdict: "mishandled", group: 0x1d, groupName: "x25519" }, "warn"],
  ])("turns the verdict %s into a %s with a fix", async (_name, verdict, expected) => {
    mocks.probe.mockResolvedValue(verdict);
    const result = pq(await scan("https://example.com"));
    expect(result?.status).toBe(expected);
    expect(result?.fix).toBeTruthy();
  });

  it.each([
    ["the server did not answer like a TLS server", new Error("the server did not answer like a TLS server"), "did not answer like a TLS server"],
    ["a refusal by the guard", new ScanError("blocked-address", "That name resolves to a private or reserved address and cannot be checked"), "private or reserved address"],
    ["a refused connection", Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }), "refused the connection"],
    ["a timeout", new ScanError("timeout", "No answer within 3 seconds"), "No answer within 3 seconds"],
  ])("turns %s into a skipped check that says why, and the scan carries on", async (_name, error, reason) => {
    mocks.probe.mockRejectedValue(error);
    const r = await scan("https://example.com");
    expect(pq(r)?.status).toBe("skip");
    expect(pq(r)?.message).toContain(reason);
    expect(r.notes).toEqual([]);
    expect(r.results.filter((x) => x.status !== "skip").length).toBeGreaterThan(20); // every other check still ran
    expect(r.score).toBeGreaterThan(0);
  });

  it("does not count a skipped probe for or against the score", async () => {
    mocks.probe.mockRejectedValue(new Error("nope"));
    const without = await scan("https://example.com");
    mocks.probe.mockResolvedValue(HYBRID);
    const withPass = await scan("https://example.com");
    expect(withPass.score).toBeGreaterThanOrEqual(without.score); // a pass can only help
    mocks.probe.mockResolvedValue({ verdict: "no-tls13" });
    const withWarning = await scan("https://example.com");
    expect(without.score - withWarning.score).toBeLessThanOrEqual(1); // and one warning costs less than a point
  });

  it("makes no probe when the security checks are not asked for", async () => {
    mocks.probe.mockResolvedValue(HYBRID);
    const r = await scan("https://example.com", { categories: ["seo"] });
    expect(mocks.probe).not.toHaveBeenCalled();
    expect(pq(r)).toBeUndefined();
  });

  it("probes when only the security checks are asked for", async () => {
    mocks.probe.mockResolvedValue(HYBRID);
    const r = await scan("https://example.com", { categories: ["security"] });
    expect(mocks.probe).toHaveBeenCalledTimes(1);
    expect(pq(r)?.status).toBe("pass");
  });

  it("makes no probe for a page served over plain HTTP", async () => {
    mocks.probe.mockResolvedValue(HYBRID);
    const r = await scan("http://example.com");
    expect(mocks.probe).not.toHaveBeenCalled();
    expect(pq(r)?.status).toBe("skip");
  });
});
