import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import net from "node:net";
import tls from "node:tls";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Resolver } from "../src/net/guard.js";
import {
  BROWSER_HELLO_BYTES,
  GROUP,
  HELLO_RETRY_RANDOM,
  MLKEM768_ENCAPSULATION_KEY_BYTES,
  buildClientHello,
  groupName,
  mlkem768EncapsulationKey,
  parseServerFlight,
  probeKeyExchange,
  type ProbeOptions,
} from "../src/net/pqprobe.js";

/* The TLS key-exchange probe, tested from the inside out: the hello it builds (parsed back here by a second, independent
   reader), the replies it understands, then whole probes against fake servers on loopback that answer in every way a real
   server might, then against a real TLS stack (OpenSSL through node:tls), then the guard: nothing is ever sent to an
   address the scan may not reach. Nothing here touches the internet. */

/* ---------- a second reader for the hello, and builders for the replies ---------- */

const u8 = (n: number) => Buffer.from([n]);
const u16 = (n: number) => Buffer.from([n >> 8, n & 255]);
const u24 = (n: number) => Buffer.from([n >> 16, (n >> 8) & 255, n & 255]);
const vec16 = (b: Buffer) => Buffer.concat([u16(b.length), b]);
const ext = (type: number, data: Buffer) => Buffer.concat([u16(type), vec16(data)]);

interface ParsedHello {
  recordType: number;
  recordVersion: number;
  recordLength: number;
  handshakeType: number;
  handshakeLength: number;
  legacyVersion: number;
  random: Buffer;
  sessionId: Buffer;
  cipherSuites: number[];
  compression: number[];
  extensions: Map<number, Buffer>;
  extensionOrder: number[];
  /** How many bytes the hello took up: must equal the buffer's length (nothing missing, nothing left over) */
  consumed: number;
  serverName: string;
  groups: number[];
  shares: { group: number; key: Buffer }[];
  versions: number[];
  signatureAlgorithms: number[];
  pskModes: number[];
}

function parseClientHello(b: Buffer): ParsedHello {
  let at = 0;
  const get8 = () => b[at++]!;
  const get16 = () => { const v = b.readUInt16BE(at); at += 2; return v; };
  const get24 = () => { const v = (b[at]! << 16) | (b[at + 1]! << 8) | b[at + 2]!; at += 3; return v; };
  const take = (n: number) => { const s = b.subarray(at, at + n); at += n; return s; };
  const u16s = (data: Buffer, lengthBytes: 1 | 2) => {
    const n = lengthBytes === 1 ? data[0]! : data.readUInt16BE(0);
    const out: number[] = [];
    for (let i = lengthBytes; i < lengthBytes + n; i += 2) out.push(data.readUInt16BE(i));
    return out;
  };

  const recordType = get8();
  const recordVersion = get16();
  const recordLength = get16();
  const handshakeType = get8();
  const handshakeLength = get24();
  const legacyVersion = get16();
  const random = take(32);
  const sessionId = take(get8());
  const suites = take(get16());
  const cipherSuites: number[] = [];
  for (let i = 0; i < suites.length; i += 2) cipherSuites.push(suites.readUInt16BE(i));
  const compression = [...take(get8())];
  const extensionsEnd = get16() + at;
  const extensions = new Map<number, Buffer>();
  const extensionOrder: number[] = [];
  while (at < extensionsEnd) {
    const type = get16();
    extensions.set(type, take(get16()));
    extensionOrder.push(type);
  }

  const need = (type: number) => extensions.get(type) ?? Buffer.alloc(0);
  const sni = need(0x0000);
  const shareList = need(0x0033);
  const shares: { group: number; key: Buffer }[] = [];
  for (let i = 2; i < 2 + (shareList.length ? shareList.readUInt16BE(0) : 0); ) {
    const length = shareList.readUInt16BE(i + 2);
    shares.push({ group: shareList.readUInt16BE(i), key: shareList.subarray(i + 4, i + 4 + length) });
    i += 4 + length;
  }
  return {
    recordType, recordVersion, recordLength, handshakeType, handshakeLength, legacyVersion, random, sessionId, cipherSuites, compression,
    extensions, extensionOrder, consumed: at,
    serverName: sni.length ? sni.subarray(5, 5 + sni.readUInt16BE(3)).toString("ascii") : "",
    groups: u16s(need(0x000a), 2),
    shares,
    versions: u16s(need(0x002b), 1),
    signatureAlgorithms: u16s(need(0x000d), 2),
    pskModes: [...need(0x002d).subarray(1)],
  };
}

interface ServerHelloOptions {
  /** The group in the key share (default x25519) */
  group?: number;
  /** false: a TLS 1.2 style hello (no supported_versions, no key share) */
  tls13?: boolean;
  /** A HelloRetryRequest: the fixed random, and a key share that is only the group */
  retry?: boolean;
  /** Leave the extensions block out altogether */
  noExtensions?: boolean;
}

function serverHello(o: ServerHelloOptions = {}): Buffer {
  const tls13 = o.tls13 ?? true;
  const group = o.group ?? GROUP.x25519;
  const keyLength = group === GROUP.X25519MLKEM768 ? 1088 + 32 : 32; // ML-KEM ciphertext + X25519 key, or an X25519 key
  const extensions = tls13
    ? [ext(0x002b, u16(0x0304)), ext(0x0033, o.retry ? u16(group) : Buffer.concat([u16(group), vec16(randomBytes(keyLength))]))]
    : [ext(0xff01, u8(0))]; // renegotiation_info: all a TLS 1.2 server might say
  const body = Buffer.concat([
    u16(0x0303),
    o.retry ? HELLO_RETRY_RANDOM : randomBytes(32),
    u8(32),
    randomBytes(32), // the session id it echoes
    u16(tls13 ? 0x1301 : 0xc02f),
    u8(0),
    ...(o.noExtensions ? [] : [vec16(Buffer.concat(extensions))]),
  ]);
  const handshake = Buffer.concat([u8(2), u24(body.length), body]);
  return Buffer.concat([Buffer.from([0x16, 0x03, 0x03]), vec16(handshake)]);
}

const alert = (description: number, level = 2) => Buffer.from([0x15, 0x03, 0x03, 0x00, 0x02, level, description]);

/** The numbers inside an ML-KEM-768 encapsulation key (FIPS 203 ByteDecode12): two numbers per three bytes */
function mlkemNumbers(key: Buffer): number[] {
  const out: number[] = [];
  for (let i = 0; i < 1152; i += 3) {
    out.push(key[i]! | ((key[i + 1]! & 0x0f) << 8));
    out.push((key[i + 1]! >> 4) | (key[i + 2]! << 4));
  }
  return out;
}

/** A repeatable stand-in for random bytes */
const seeded = () => {
  let c = 7;
  return (n: number) => Buffer.from(Array.from({ length: n }, () => (c = (c * 73 + 41) % 251)));
};

/* ---------- the hello ---------- */

describe("buildClientHello", () => {
  const build = (o: { pq?: boolean; host?: string } = {}) => buildClientHello({ host: o.host ?? "example.com", pq: o.pq });

  it("is one well-formed TLS record holding one ClientHello, with nothing missing and nothing left over", () => {
    const bytes = build();
    const h = parseClientHello(bytes);
    expect(h.recordType).toBe(0x16); // handshake
    expect(h.recordVersion).toBe(0x0301); // what browsers put in the record header
    expect(h.recordLength).toBe(bytes.length - 5);
    expect(h.handshakeType).toBe(1); // ClientHello
    expect(h.handshakeLength).toBe(h.recordLength - 4);
    expect(h.legacyVersion).toBe(0x0303);
    expect(h.random).toHaveLength(32);
    expect(h.sessionId).toHaveLength(32);
    expect(h.cipherSuites).toEqual([0x1301, 0x1302, 0x1303]);
    expect(h.compression).toEqual([0]);
    expect(h.consumed).toBe(bytes.length);
  });

  it("asks for TLS 1.3 only, names the host, and offers the groups a browser offers, the hybrid first", () => {
    const h = parseClientHello(build());
    expect(h.versions).toEqual([0x0304]);
    expect(h.serverName).toBe("example.com");
    expect(h.groups).toEqual([GROUP.X25519MLKEM768, GROUP.x25519, GROUP.secp256r1, GROUP.secp384r1]);
    expect(h.signatureAlgorithms).toContain(0x0804); // rsa_pss_rsae_sha256: what most certificates need
    expect(h.signatureAlgorithms).toContain(0x0403); // ecdsa_secp256r1_sha256
    expect(h.pskModes).toEqual([1]);
    expect([...h.extensions.keys()].sort((a, b) => a - b)).toEqual([0x0000, 0x000a, 0x000d, 0x0015, 0x002b, 0x002d, 0x0033]); // 0x0015 is the padding
  });

  it("carries key shares for the hybrid group (1184 + 32 bytes) and x25519 (32 bytes), sharing one X25519 key", () => {
    const h = parseClientHello(build());
    expect(h.shares.map((s) => s.group)).toEqual([GROUP.X25519MLKEM768, GROUP.x25519]);
    const [hybrid, classic] = h.shares;
    expect(hybrid!.key).toHaveLength(1184 + 32);
    expect(classic!.key).toHaveLength(32);
    expect(hybrid!.key.subarray(1184).equals(classic!.key)).toBe(true); // the hybrid share ends with the same X25519 public key
  });

  it("puts a valid ML-KEM-768 encapsulation key in the hybrid share: every one of its 768 numbers is below 3329", () => {
    for (let i = 0; i < 25; i++) {
      const key = parseClientHello(build()).shares[0]!.key.subarray(0, 1184);
      const numbers = mlkemNumbers(key);
      expect(numbers).toHaveLength(768);
      expect(Math.max(...numbers)).toBeLessThan(3329);
    }
  });

  it("builds a smaller, classic-only hello for the second attempt", () => {
    const small = build({ pq: false });
    const h = parseClientHello(small);
    expect(h.consumed).toBe(small.length);
    expect(h.groups).toEqual([GROUP.x25519, GROUP.secp256r1, GROUP.secp384r1]);
    expect(h.shares.map((s) => s.group)).toEqual([GROUP.x25519]);
    expect(h.extensions.has(0x0015)).toBe(false); // no padding: this is the small hello, about 200 bytes
    expect(small.length).toBeLessThan(400);
  });

  it("makes the large hello the size of a browser's (1980 bytes, Chrome 158 sends 1981), so that it crosses two TCP packets", () => {
    expect(BROWSER_HELLO_BYTES).toBe(1980);
    for (const host of ["a.io", "example.com", "www.a-rather-long-subdomain.example-company.co.uk", `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(55)}.com`]) {
      const bytes = build({ host });
      expect(bytes).toHaveLength(BROWSER_HELLO_BYTES); // whatever the name, so the size does not give a name away or vary with it
      expect(bytes.length).toBeGreaterThan(1500); // more than one packet holds on an ordinary 1500-byte path (1460 or 1440 bytes of data)
      expect(bytes.length).toBeLessThan(16384); // but still one TLS record
      expect(parseClientHello(bytes).consumed).toBe(bytes.length);
    }
  });

  it("pads with the padding extension: the last extension, all zero bytes, filling the hello to that size", () => {
    const h = parseClientHello(build());
    expect(h.extensionOrder.at(-1)).toBe(0x0015); // RFC 7685 puts it last
    const padding = h.extensions.get(0x0015)!;
    expect(padding.length).toBeGreaterThan(0);
    expect(padding.every((b) => b === 0)).toBe(true);
    // and it is only padding: the six real extensions are the same with and without it
    expect(h.extensionOrder.slice(0, -1)).toEqual(parseClientHello(build({ pq: false })).extensionOrder);
  });

  it("leaves the trailing dot of a fully qualified name out of the server name", () => {
    expect(parseClientHello(build({ host: "example.com." })).serverName).toBe("example.com");
  });

  it("is different every time (random, session id, keys) unless the random source is fixed", () => {
    expect(build().equals(build())).toBe(false);
    const a = buildClientHello({ host: "example.com", random: seeded() });
    const b = buildClientHello({ host: "example.com", random: seeded() });
    expect(a.equals(b)).toBe(true);
  });
});

describe("mlkem768EncapsulationKey", () => {
  it("is 1184 bytes: 768 numbers of 12 bits, then a 32-byte seed", () => {
    expect(MLKEM768_ENCAPSULATION_KEY_BYTES).toBe(1184);
    const key = mlkem768EncapsulationKey();
    expect(key).toHaveLength(1184);
    const numbers = mlkemNumbers(key);
    expect(new Set(numbers).size).toBeGreaterThan(500); // spread over the range, not a few repeated values
    expect(key.subarray(1152).some((b) => b !== 0)).toBe(true);
  });

  it("packs the numbers the way FIPS 203 says (little-endian, 12 bits each) and skips values of 3329 or more", () => {
    // a random source that yields 0x0abc, 0x0fff (too big: skipped), 0x0cde (3294, fine), over and over:
    // the first two numbers are 0xabc and 0xcde, which pack into the bytes bc, ea, cd
    const values = [0x0abc, 0x0fff, 0x0cde];
    let i = 0;
    const source = (n: number) => {
      const out = Buffer.alloc(n);
      for (let k = 0; k + 1 < n; k += 2) out.writeUInt16LE(values[i++ % 3]!, k);
      return out;
    };
    const key = mlkem768EncapsulationKey(source);
    expect([...key.subarray(0, 3)]).toEqual([0xbc, 0xea, 0xcd]);
    expect(Math.max(...mlkemNumbers(key))).toBeLessThan(3329);
  });

  it("reports a useless random source as an error instead of looping forever", () => {
    expect(() => mlkem768EncapsulationKey((n) => Buffer.alloc(n, 0xff))).toThrow(/random source/);
  });
});

/* ---------- reading the reply ---------- */

describe("parseServerFlight", () => {
  it("reads a ServerHello that chose the hybrid post-quantum group", () => {
    expect(parseServerFlight(serverHello({ group: GROUP.X25519MLKEM768 }))).toMatchObject({ kind: "hello", tls13: true, retry: false, group: GROUP.X25519MLKEM768, cipher: 0x1301 });
  });

  it("reads a ServerHello that chose a classic group", () => {
    expect(parseServerFlight(serverHello({ group: GROUP.x25519 }))).toMatchObject({ kind: "hello", tls13: true, group: GROUP.x25519 });
    expect(parseServerFlight(serverHello({ group: GROUP.secp256r1 }))).toMatchObject({ kind: "hello", tls13: true, group: GROUP.secp256r1 });
  });

  it("reads a HelloRetryRequest by its fixed random, and the group it asks for", () => {
    expect(parseServerFlight(serverHello({ group: GROUP.secp384r1, retry: true }))).toMatchObject({ kind: "hello", tls13: true, retry: true, group: GROUP.secp384r1 });
  });

  it("recognises a TLS 1.2 ServerHello, with or without extensions, as not TLS 1.3 (and reports no group)", () => {
    expect(parseServerFlight(serverHello({ tls13: false }))).toMatchObject({ kind: "hello", tls13: false, group: null });
    expect(parseServerFlight(serverHello({ tls13: false, noExtensions: true }))).toMatchObject({ kind: "hello", tls13: false, group: null });
  });

  it("reads alerts", () => {
    expect(parseServerFlight(alert(70))).toEqual({ kind: "alert", level: 2, description: 70 });
    expect(parseServerFlight(alert(40))).toEqual({ kind: "alert", level: 2, description: 40 });
    expect(parseServerFlight(alert(112, 1))).toEqual({ kind: "alert", level: 1, description: 112 });
  });

  it("waits for more when the reply is cut short, at every possible cut", () => {
    for (const hello of [serverHello({ group: GROUP.X25519MLKEM768 }), serverHello({ retry: true }), serverHello({ tls13: false }), alert(70)]) {
      for (let cut = 0; cut < hello.length; cut++) expect(parseServerFlight(hello.subarray(0, cut)), `cut at ${cut} of ${hello.length}`).toEqual({ kind: "incomplete" });
      expect(parseServerFlight(hello).kind).not.toBe("incomplete");
    }
  });

  it("only reads the first record: what follows it (a ChangeCipherSpec, encrypted records) does not matter", () => {
    const rest = Buffer.concat([Buffer.from([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]), randomBytes(300)]);
    expect(parseServerFlight(Buffer.concat([serverHello({ group: GROUP.X25519MLKEM768 }), rest]))).toMatchObject({ kind: "hello", group: GROUP.X25519MLKEM768 });
  });

  it.each([
    ["an HTTP error page (a server that does not speak TLS here)", Buffer.from("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")],
    ["an SSH banner", Buffer.from("SSH-2.0-OpenSSH_9.6\r\n")],
    ["a ChangeCipherSpec record first", Buffer.from([0x14, 0x03, 0x03, 0x00, 0x01, 0x01])],
    ["application data first", Buffer.from([0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5])],
    ["a record with an impossible version", Buffer.from([0x16, 0x04, 0x01, 0x00, 0x05, 2, 0, 0, 1, 0])],
    ["a record with another major version", Buffer.from([0x16, 0x02, 0x00, 0x00, 0x05, 2, 0, 0, 1, 0])],
    ["a record of length zero", Buffer.from([0x16, 0x03, 0x03, 0x00, 0x00])],
    ["a record claiming to be larger than any TLS record", Buffer.from([0x16, 0x03, 0x03, 0xff, 0xff, 2])],
    ["a handshake message that is not a ServerHello (a Certificate)", Buffer.from([0x16, 0x03, 0x03, 0x00, 0x08, 0x0b, 0x00, 0x00, 0x04, 0, 0, 0, 0])],
    ["a one-byte alert", Buffer.from([0x15, 0x03, 0x03, 0x00, 0x01, 0x02])],
  ])("calls %s unreadable", (_name, bytes) => {
    expect(parseServerFlight(bytes).kind).toBe("unreadable");
  });

  it("calls a ServerHello whose parts do not add up unreadable instead of guessing", () => {
    const good = serverHello({ group: GROUP.x25519 });
    // the extensions block claims to be longer than the message
    const extensionsAt = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 1;
    const long = Buffer.from(good);
    long.writeUInt16BE(long.readUInt16BE(extensionsAt) + 50, extensionsAt);
    expect(parseServerFlight(long).kind).toBe("unreadable");
    // one extension claims to be longer than the block
    const wrongExtension = Buffer.from(good);
    wrongExtension.writeUInt16BE(500, extensionsAt + 2 + 2);
    expect(parseServerFlight(wrongExtension).kind).toBe("unreadable");
    // the session id claims to be longer than the message
    const wrongSession = Buffer.from(good);
    wrongSession[5 + 4 + 2 + 32] = 250;
    expect(parseServerFlight(wrongSession).kind).toBe("unreadable");
    // the message length says more than the record holds
    const wrongMessage = Buffer.from(good);
    wrongMessage.writeUIntBE(wrongMessage.readUIntBE(6, 3) + 100, 6, 3);
    expect(parseServerFlight(wrongMessage).kind).toBe("unreadable");
  });

  it("never throws, whatever the bytes", () => {
    const valid = [serverHello({ group: GROUP.X25519MLKEM768 }), serverHello({ retry: true }), serverHello({ tls13: false }), alert(70)];
    for (let i = 0; i < 4000; i++) {
      // random bytes, some made to look like the start of a record, and valid replies with a few bytes flipped
      const bytes = i % 2 ? randomBytes(Math.floor(Math.random() * 300)) : Buffer.from(valid[i % valid.length]!);
      if (i % 2) {
        if (bytes.length > 5) { bytes[0] = i % 4 === 1 ? 0x16 : 0x15; bytes[1] = 3; bytes[2] = 3; bytes.writeUInt16BE(bytes.length - 5, 3); }
      } else {
        for (let flips = 0; flips < 1 + (i % 3); flips++) bytes[Math.floor(Math.random() * bytes.length)] = Math.floor(Math.random() * 256);
      }
      expect(() => parseServerFlight(bytes)).not.toThrow();
    }
  });
});

describe("groupName", () => {
  it("names the groups it offers, and writes any other as a code", () => {
    expect(groupName(0x11ec)).toBe("X25519MLKEM768");
    expect(groupName(0x001d)).toBe("x25519");
    expect(groupName(0x0017)).toBe("secp256r1");
    expect(groupName(0x0018)).toBe("secp384r1");
    expect(groupName(0x6399)).toBe("0x6399");
  });
});

/* ---------- whole probes against fake servers ---------- */

interface Fake {
  port: number;
  /** Connections accepted so far, and the hello each one sent (if it sent one) */
  connections: number;
  hellos: Buffer[];
  /** Sockets still open on the server's side */
  open(): number;
  close(): Promise<void>;
}

type Reply = (socket: net.Socket, hello: Buffer) => void;
const running: Fake[] = [];

/** A TCP server that reads one whole TLS record (the hello) from each connection and hands it to `reply` */
async function fake(reply: Reply): Promise<Fake> {
  const sockets = new Set<net.Socket>();
  const hellos: Buffer[] = [];
  let connections = 0;
  const server = net.createServer((socket) => {
    connections++;
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    let buffered = Buffer.alloc(0);
    let handled = false;
    socket.on("data", (chunk: Buffer) => {
      if (handled) return;
      buffered = Buffer.concat([buffered, chunk]);
      if (buffered.length < 5 || buffered.length < 5 + buffered.readUInt16BE(3)) return; // wait for the whole record
      handled = true;
      hellos.push(buffered);
      reply(socket, buffered);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const f: Fake = {
    port: (server.address() as net.AddressInfo).port,
    get connections() { return connections; },
    hellos,
    open: () => sockets.size,
    close: () => new Promise<void>((resolve) => { for (const s of sockets) s.destroy(); server.close(() => resolve()); }),
  };
  running.push(f);
  return f;
}
afterEach(async () => { await Promise.all(running.splice(0).map((f) => f.close())); });

const loopback: Resolver = async () => [{ address: "127.0.0.1", family: 4 }];
/** Probe a fake server: it lives on loopback, so private addresses are allowed here (and only here) */
const ask = (server: { port: number }, o: ProbeOptions = {}) => probeKeyExchange("pq.test", server.port, { allowPrivate: true, resolver: loopback, ...o });

/** What a real server does: the hybrid group if it supports it and was offered it, else x25519 */
const realistic = (supportsPq: boolean): Reply => (socket, hello) => {
  const offered = parseClientHello(hello).groups;
  socket.write(serverHello({ group: supportsPq && offered.includes(GROUP.X25519MLKEM768) ? GROUP.X25519MLKEM768 : GROUP.x25519 }));
};
/** A server that cannot cope with a large hello (an old load balancer, a firewall that cuts packets) */
const largeHelloTrouble = (reaction: (socket: net.Socket) => void, otherwise: Buffer): Reply => (socket, hello) => (hello.length > 1000 ? reaction(socket) : void socket.write(otherwise));

describe("probeKeyExchange against fake servers", () => {
  it("says pq for a server that picks the hybrid group, with one connection, which it then closes", async () => {
    const srv = await fake(realistic(true));
    expect(await ask(srv)).toEqual({ verdict: "pq", group: GROUP.X25519MLKEM768, groupName: "X25519MLKEM768" });
    expect(srv.connections).toBe(1);
    const sent = parseClientHello(srv.hellos[0]!);
    expect(sent.serverName).toBe("pq.test");
    expect(sent.groups[0]).toBe(GROUP.X25519MLKEM768);
    await vi.waitFor(() => expect(srv.open()).toBe(0)); // the probe hung up after the first reply
  });

  it("sends with Nagle's algorithm off, as a browser does, so the two packets of the large hello leave together", async () => {
    const spy = vi.spyOn(net.Socket.prototype, "setNoDelay");
    try {
      const srv = await fake(realistic(true));
      await ask(srv);
      expect(spy).toHaveBeenCalledWith(true);
    } finally {
      spy.mockRestore();
    }
  });

  it("says classic for a server that picks x25519, with one connection", async () => {
    const srv = await fake(realistic(false));
    expect(await ask(srv)).toEqual({ verdict: "classic", group: GROUP.x25519, groupName: "x25519" });
    expect(srv.connections).toBe(1);
  });

  it("follows a HelloRetryRequest to the group the server wants", async () => {
    const srv = await fake((socket) => void socket.write(serverHello({ group: GROUP.secp384r1, retry: true })));
    expect(await ask(srv)).toMatchObject({ verdict: "classic", group: GROUP.secp384r1, groupName: "secp384r1" });
  });

  it("says no-tls13 on a protocol_version alert, without asking twice", async () => {
    const srv = await fake((socket) => void socket.write(alert(70)));
    expect(await ask(srv)).toEqual({ verdict: "no-tls13" });
    expect(srv.connections).toBe(1);
  });

  it("says no-tls13 for a server that answers with a TLS 1.2 ServerHello, without asking twice", async () => {
    const srv = await fake((socket) => void socket.write(serverHello({ tls13: false })));
    expect(await ask(srv)).toEqual({ verdict: "no-tls13" });
    expect(srv.connections).toBe(1);
  });

  it("says mishandled when the large hello is met with a hang-up but the small one is answered, and the second hello has no post-quantum group", async () => {
    const srv = await fake(largeHelloTrouble((socket) => socket.end(), serverHello({ group: GROUP.x25519 })));
    expect(await ask(srv)).toEqual({ verdict: "mishandled", group: GROUP.x25519, groupName: "x25519" });
    expect(srv.connections).toBe(2);
    expect(parseClientHello(srv.hellos[0]!).groups).toContain(GROUP.X25519MLKEM768);
    expect(parseClientHello(srv.hellos[1]!).groups).not.toContain(GROUP.X25519MLKEM768);
    expect(parseClientHello(srv.hellos[1]!).shares.map((s) => s.group)).toEqual([GROUP.x25519]);
  });

  it("says mishandled when the large hello is met with a connection reset", async () => {
    const srv = await fake(largeHelloTrouble((socket) => socket.resetAndDestroy(), serverHello()));
    expect(await ask(srv)).toMatchObject({ verdict: "mishandled" });
    expect(srv.connections).toBe(2);
  });

  it("says mishandled when the large hello is met with an error alert", async () => {
    const srv = await fake(largeHelloTrouble((socket) => void socket.write(alert(47)), serverHello()));
    expect(await ask(srv)).toMatchObject({ verdict: "mishandled" });
  });

  it("says mishandled when the large hello is silently dropped but the small one is answered", async () => {
    const srv = await fake(largeHelloTrouble(() => {}, serverHello()));
    expect(await ask(srv, { timeoutMs: 1500 })).toMatchObject({ verdict: "mishandled" });
    expect(srv.connections).toBe(2);
  });

  it("says no-tls13 when the large hello is dropped and the small one gets protocol_version", async () => {
    const srv = await fake(largeHelloTrouble((socket) => socket.end(), alert(70)));
    expect(await ask(srv)).toEqual({ verdict: "no-tls13" });
    expect(srv.connections).toBe(2);
  });

  it("cannot tell, and says why, when both hellos get an error alert", async () => {
    const srv = await fake((socket) => void socket.write(alert(40)));
    await expect(ask(srv)).rejects.toThrow(/TLS alert \(handshake_failure\)/);
    expect(srv.connections).toBe(2);
  });

  it("cannot tell when the server hangs up on both hellos", async () => {
    const srv = await fake((socket) => socket.end());
    await expect(ask(srv)).rejects.toThrow(/closed the connection/);
    expect(srv.connections).toBe(2);
  });

  it("cannot tell when the server speaks something other than TLS on the port", async () => {
    const srv = await fake((socket) => void socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"));
    await expect(ask(srv)).rejects.toThrow(/did not answer like a TLS server/);
  });

  it("cannot tell when the server picks a group nobody offered", async () => {
    const srv = await fake((socket) => void socket.write(serverHello({ group: 0x0019 }))); // secp521r1, not in the offer
    await expect(ask(srv)).rejects.toThrow(/not offered/);
  });

  it("gives up on a server that never answers, inside the time it was given, and hangs up", async () => {
    const srv = await fake(() => {});
    const started = Date.now();
    await expect(ask(srv, { timeoutMs: 600 })).rejects.toThrow(/did not answer a TLS 1.3 hello/);
    expect(Date.now() - started).toBeLessThan(3000);
    expect(srv.connections).toBe(2); // the large hello, then the small one
    await vi.waitFor(() => expect(srv.open()).toBe(0));
  });

  it("stops reading a reply that never ends, at the cap, and hangs up", async () => {
    const srv = await fake((socket) => {
      socket.write(Buffer.concat([Buffer.from([0x16, 0x03, 0x03, 0x40, 0x00]), Buffer.alloc(100)])); // a record that claims 16 KB and trickles in
      const timer = setInterval(() => socket.write(Buffer.alloc(100)), 5);
      socket.on("close", () => clearInterval(timer));
    });
    await expect(ask(srv, { maxBytes: 300 })).rejects.toThrow(/did not answer like a TLS server/);
    await vi.waitFor(() => expect(srv.open()).toBe(0));
  });

  it("reports a refused connection as the system error it is", async () => {
    const srv = await fake(() => {});
    await srv.close();
    await expect(ask(srv)).rejects.toMatchObject({ code: "ECONNREFUSED" });
  });

  it("does not connect at all if the scan was already cancelled", async () => {
    const srv = await fake(realistic(true));
    const controller = new AbortController();
    controller.abort();
    await expect(ask(srv, { signal: controller.signal })).rejects.toMatchObject({ code: "aborted" });
    expect(srv.connections).toBe(0);
  });

  it("stops at once when the scan is cancelled while it waits", async () => {
    const srv = await fake(() => {});
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 150);
    const started = Date.now();
    await expect(ask(srv, { signal: controller.signal, timeoutMs: 10_000 })).rejects.toMatchObject({ code: "aborted" });
    expect(Date.now() - started).toBeLessThan(3000);
    await vi.waitFor(() => expect(srv.open()).toBe(0));
  });
});

/* ---------- a real TLS stack ---------- */

describe("against a real TLS stack (OpenSSL through node:tls)", () => {
  const key = readFileSync(new URL("./fixtures/tls/key.pem", import.meta.url));
  const cert = readFileSync(new URL("./fixtures/tls/cert.pem", import.meta.url));
  const servers: tls.Server[] = [];
  afterEach(async () => { await Promise.all(servers.splice(0).map((s) => new Promise<void>((resolve) => s.close(() => resolve())))); });

  async function realServer(options: tls.TlsOptions) {
    const state = { completed: 0 };
    const server = tls.createServer({ key, cert, ...options }, (socket) => { state.completed++; socket.on("error", () => {}); });
    server.on("tlsClientError", () => {}); // the probe hangs up mid-handshake, which is the point
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    return { port: (server.address() as net.AddressInfo).port, state };
  }

  it("answers the browser-style hello with a normal TLS 1.3 reply, so the hello is one a real implementation accepts", async () => {
    const srv = await realServer({ minVersion: "TLSv1.3" });
    const r = await ask(srv);
    // OpenSSL older than 3.5 has no ML-KEM and picks x25519; a newer one picks the hybrid group. Either is a proper TLS 1.3 answer.
    expect(["pq", "classic"]).toContain(r.verdict);
    if (r.verdict === "classic") expect(r.group).toBe(GROUP.x25519);
    expect(srv.state.completed).toBe(0); // the handshake is never finished
  });

  it("sends a real protocol_version alert from a server that stops at TLS 1.2", async () => {
    const srv = await realServer({ maxVersion: "TLSv1.2" });
    expect(await ask(srv)).toEqual({ verdict: "no-tls13" });
  });
});

/* ---------- the guard ---------- */

describe("the guard: nothing is sent to an address the scan may not reach", () => {
  /** A resolver that records the names it was asked about */
  const spyResolver = (addresses: { address: string; family: number }[]) => {
    const asked: string[] = [];
    const resolver: Resolver = async (name) => { asked.push(name); return addresses; };
    return { resolver, asked };
  };

  it.each([
    ["loopback", [{ address: "127.0.0.1", family: 4 }]],
    ["the cloud metadata address", [{ address: "169.254.169.254", family: 4 }]],
    ["a private network", [{ address: "10.0.0.5", family: 4 }]],
    ["IPv6 loopback", [{ address: "::1", family: 6 }]],
    ["a public address together with a private one", [{ address: "93.184.216.34", family: 4 }, { address: "127.0.0.1", family: 4 }]],
  ])("refuses a name that resolves to %s, with no connection made", async (_name, addresses) => {
    const tripwire = await fake(realistic(true)); // listening on 127.0.0.1: any connection to it would be counted
    const { resolver } = spyResolver(addresses);
    // the caller opts the tripwire's port in, so the only thing standing between the probe and the tripwire is the address check
    await expect(probeKeyExchange("rebind.example", tripwire.port, { allowedPorts: [tripwire.port], resolver })).rejects.toMatchObject({ code: "blocked-address" });
    expect(tripwire.connections).toBe(0);
  });

  it.each(["127.0.0.1", "10.1.2.3", "93.184.216.34", "::1", "[::1]", "2606:2800:220:1:248:1893:25c8:1946"])("refuses an IP address (%s) as the host, before looking anything up", async (host) => {
    const { resolver, asked } = spyResolver([{ address: "93.184.216.34", family: 4 }]);
    await expect(probeKeyExchange(host, 443, { resolver })).rejects.toThrow(/IP number/);
    expect(asked).toEqual([]);
  });

  it.each(["localhost", "intranet.local", "db.internal", "printer.lan", "metadata"])("refuses the private name %s before looking anything up", async (host) => {
    const { resolver, asked } = spyResolver([{ address: "93.184.216.34", family: 4 }]);
    await expect(probeKeyExchange(host, 443, { resolver })).rejects.toMatchObject({ code: "blocked-host" });
    expect(asked).toEqual([]);
  });

  it.each([80, 22, 8443, 25, 3306])("refuses port %i unless the caller allows it, before looking anything up", async (port) => {
    const { resolver, asked } = spyResolver([{ address: "93.184.216.34", family: 4 }]);
    await expect(probeKeyExchange("example.com", port, { resolver })).rejects.toMatchObject({ code: "port-not-allowed" });
    expect(asked).toEqual([]);
  });

  it("refuses a host name no TLS hello can carry", async () => {
    const { resolver, asked } = spyResolver([{ address: "93.184.216.34", family: 4 }]);
    for (const host of ["", "exa mple.com", "example.com\r\nX: y", "bücher.example"]) await expect(probeKeyExchange(host, 443, { resolver })).rejects.toThrow();
    expect(asked).toEqual([]);
  });

  it("resolves a public name through the guarded lookup and connects to the checked address", async () => {
    const srv = await fake(realistic(true));
    // the fake lives on loopback, so this is only reachable because the caller allowed private addresses: the same call without it is refused (above)
    const { resolver, asked } = spyResolver([{ address: "127.0.0.1", family: 4 }]);
    expect(await probeKeyExchange("pq.test", srv.port, { allowPrivate: true, resolver })).toMatchObject({ verdict: "pq" });
    expect(asked).toEqual(["pq.test"]);
  });
});
