import net from "node:net";
import { randomBytes } from "node:crypto";
import { ScanError, type ScanOptions } from "../types.js";
import { assertAllowedUrl, createGuardedLookup, type Resolver } from "./guard.js";

/* Does this server use the key exchange that browsers now offer first?

   A TLS 1.3 handshake starts with the client's hello. It lists the key-exchange "groups" the client can do and carries
   a key share for the ones it expects to be chosen. Current browsers list X25519MLKEM768 first: the classic X25519
   combined with ML-KEM-768 (NIST FIPS 203), so that a recording of the traffic cannot be read later by a quantum
   computer ("harvest now, decrypt later"). The server's first reply (its ServerHello) names the group it picked, and
   that one reply is all this file looks at.

   Why raw sockets: Node's own tls module can only offer ML-KEM when it is built on OpenSSL 3.5 or newer, which most
   installations are not. A hello is a few hundred bytes of well-documented layout, so it is built here, with no
   dependency, and works the same on every Node the package supports.

   What it sends: what a browser sends (TLS 1.3, the groups X25519MLKEM768, x25519, secp256r1 and secp384r1, key shares
   for the first two, and a hello of a browser's size, about 2 KB, so that it also crosses two TCP packets), so the answer
   is "what a browser would get". The ML-KEM key in it is well formed (768 numbers below 3329, packed as FIPS 203 says,
   plus a seed) but made of random numbers: the handshake is never completed, so no private key is needed. If a server
   ever rejects it, this is the one place to change (see mlkem768EncapsulationKey).

   What it does to the server: one TCP connection, one hello, a read of the first reply, then the connection is closed.
   A second, smaller hello is sent only when the first one got no usable answer, to tell "does not answer at all" from
   "cannot cope with the larger hello". Nothing is written after the hello, nothing is stored.

   Safety (this connects to addresses strangers type, so it follows the same rules as the HTTP client in fetcher.ts):
   - the name is resolved by the guarded lookup of guard.ts at every connection: every address it returns must be public,
     and the socket connects to exactly an address that was checked (no DNS rebinding); a private name or address is
     refused before a single byte is sent;
   - never an IP address as the host (a hello needs a name to put in it), and only the ports the caller allows (443 unless
     allowedPorts or allowPrivate say otherwise);
   - a time limit for everything (both connections together), a cap on what is read, the socket destroyed after the first
     reply, and the scan's own abort signal honoured. */

/** IANA "TLS Supported Groups" code points for the groups this probe offers */
export const GROUP = { X25519MLKEM768: 0x11ec, x25519: 0x001d, secp256r1: 0x0017, secp384r1: 0x0018 } as const;

const GROUP_NAMES = new Map<number, string>([
  [GROUP.X25519MLKEM768, "X25519MLKEM768"],
  [GROUP.x25519, "x25519"],
  [GROUP.secp256r1, "secp256r1"],
  [GROUP.secp384r1, "secp384r1"],
]);
export const groupName = (group: number): string => GROUP_NAMES.get(group) ?? `0x${group.toString(16).padStart(4, "0")}`;

const OFFERED_WITH_PQ: ReadonlySet<number> = new Set([GROUP.X25519MLKEM768, GROUP.x25519, GROUP.secp256r1, GROUP.secp384r1]);
const OFFERED_CLASSIC: ReadonlySet<number> = new Set([GROUP.x25519, GROUP.secp256r1, GROUP.secp384r1]);

/** The "random" a server sends in place of a real one to say "send your hello again" (RFC 8446 section 4.1.3) */
export const HELLO_RETRY_RANDOM = Buffer.from("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c", "hex");

const RECORD_ALERT = 0x15;
const RECORD_HANDSHAKE = 0x16;
const HANDSHAKE_CLIENT_HELLO = 0x01;
const HANDSHAKE_SERVER_HELLO = 0x02;
const EXT_SERVER_NAME = 0x0000;
const EXT_SUPPORTED_GROUPS = 0x000a;
const EXT_SIGNATURE_ALGORITHMS = 0x000d;
const EXT_SUPPORTED_VERSIONS = 0x002b;
const EXT_PADDING = 0x0015;
const EXT_PSK_KEY_EXCHANGE_MODES = 0x002d;
const EXT_KEY_SHARE = 0x0033;
const TLS_1_2 = 0x0303;
const TLS_1_3 = 0x0304;
const ALERT_PROTOCOL_VERSION = 70;

/** TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 (the three TLS 1.3 suites) */
const CIPHER_SUITES = [0x1301, 0x1302, 0x1303];
/** ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256, ecdsa_secp384r1_sha384, rsa_pss_rsae_sha384, rsa_pkcs1_sha384, rsa_pss_rsae_sha512, rsa_pkcs1_sha512, ed25519 */
const SIGNATURE_ALGORITHMS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807];

const ALERT_NAMES: Record<number, string> = {
  10: "unexpected_message", 40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error", 70: "protocol_version",
  71: "insufficient_security", 80: "internal_error", 109: "missing_extension", 112: "unrecognized_name", 120: "no_application_protocol",
};
const alertName = (code: number): string => ALERT_NAMES[code] ?? `alert ${code}`;

/* ---------- building the hello ---------- */

const u8 = (n: number) => Buffer.from([n & 0xff]);
const u16 = (n: number) => Buffer.from([(n >> 8) & 0xff, n & 0xff]);
const u24 = (n: number) => Buffer.from([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
const vec8 = (b: Buffer) => Buffer.concat([u8(b.length), b]);
const vec16 = (b: Buffer) => Buffer.concat([u16(b.length), b]);
const extension = (type: number, data: Buffer) => Buffer.concat([u16(type), vec16(data)]);
const keyShare = (group: number, key: Buffer) => Buffer.concat([u16(group), vec16(key)]);

type Random = (size: number) => Buffer;

const MLKEM_Q = 3329;
export const MLKEM768_ENCAPSULATION_KEY_BYTES = 1184;

/**
 * How big the large hello is, in bytes (the whole record). A browser's hello with a post-quantum key share is about 2 KB:
 * Chrome 158 sends 1981 bytes, because besides the 1216-byte key share it carries a dozen extensions this probe has no use
 * for (encrypted client hello, ALPN, compressed certificates...). That is more than fits in one TCP segment on an ordinary
 * 1500-byte path, so the hello travels in two packets, and a server, firewall or load balancer that cannot put the two
 * back together fails for the browser. The probe has to meet the same trouble, so its large hello is brought to the same
 * size with the padding extension (RFC 7685: zero bytes that every server must ignore).
 */
export const BROWSER_HELLO_BYTES = 1980;

/**
 * A well-formed ML-KEM-768 encapsulation key (FIPS 203): 3 polynomials of 256 numbers, each below q = 3329 and packed 12
 * bits apiece (1152 bytes), then a 32-byte seed. The numbers are random, not derived from a private key: the probe never
 * finishes a handshake, so nothing is ever decapsulated. A server only checks the length and that every number is below q.
 */
export function mlkem768EncapsulationKey(random: Random = randomBytes): Buffer {
  const out = Buffer.alloc(MLKEM768_ENCAPSULATION_KEY_BYTES);
  let pool = random(4096);
  let at = 0;
  let refills = 0;
  const next = (): number => {
    for (;;) {
      if (at + 2 > pool.length) {
        if (++refills > 64) throw new Error("the random source produced no usable numbers");
        pool = random(4096);
        at = 0;
      }
      const v = ((pool[at] ?? 0) | ((pool[at + 1] ?? 0) << 8)) & 0x0fff; // 12 random bits; the 18.7% that are 3329 or more are skipped
      at += 2;
      if (v < MLKEM_Q) return v;
    }
  };
  for (let pair = 0; pair < 384; pair++) {
    const a = next();
    const b = next();
    out[pair * 3] = a & 0xff;
    out[pair * 3 + 1] = (a >> 8) | ((b & 0x0f) << 4);
    out[pair * 3 + 2] = b >> 4;
  }
  random(32).copy(out, 1152);
  return out;
}

export interface HelloOptions {
  /** The host name that goes into the hello (SNI), without a port */
  host: string;
  /** Offer X25519MLKEM768 (default true). false builds the smaller, classic-only hello used as a second attempt. */
  pq?: boolean;
  /** Tests can supply their own random bytes */
  random?: Random;
}

/**
 * The first bytes a TLS 1.3 client sends: one handshake record holding a ClientHello that looks like a browser's. With the
 * post-quantum group (the default) it is the large hello, BROWSER_HELLO_BYTES long; without, the small one (about 200 bytes).
 */
export function buildClientHello(o: HelloOptions): Buffer {
  const random: Random = o.random ?? ((size) => randomBytes(size));
  const pq = o.pq ?? true;
  const name = Buffer.from(o.host.replace(/\.$/, ""), "ascii"); // no trailing dot in a server name (RFC 6066)
  const x25519 = random(32); // a browser uses one X25519 key for both of its shares; so does this
  const groups = pq ? [GROUP.X25519MLKEM768, GROUP.x25519, GROUP.secp256r1, GROUP.secp384r1] : [GROUP.x25519, GROUP.secp256r1, GROUP.secp384r1];
  const shares = pq
    ? [keyShare(GROUP.X25519MLKEM768, Buffer.concat([mlkem768EncapsulationKey(random), x25519])), keyShare(GROUP.x25519, x25519)]
    : [keyShare(GROUP.x25519, x25519)];

  const extensions = [
    extension(EXT_SERVER_NAME, vec16(Buffer.concat([u8(0), vec16(name)]))),
    extension(EXT_SUPPORTED_GROUPS, vec16(Buffer.concat(groups.map((g) => u16(g))))),
    extension(EXT_SIGNATURE_ALGORITHMS, vec16(Buffer.concat(SIGNATURE_ALGORITHMS.map((s) => u16(s))))),
    extension(EXT_SUPPORTED_VERSIONS, vec8(u16(TLS_1_3))),
    extension(EXT_PSK_KEY_EXCHANGE_MODES, vec8(u8(1))), // psk_dhe_ke: what browsers send
    extension(EXT_KEY_SHARE, vec16(Buffer.concat(shares))),
  ];
  const helloRandom = random(32);
  const sessionId = random(32); // legacy_session_id: random, as browsers send it
  const record = (list: Buffer[]): Buffer => {
    const body = Buffer.concat([
      u16(TLS_1_2), // legacy_version: always 1.2 in a TLS 1.3 hello; the real version is in supported_versions
      helloRandom,
      vec8(sessionId),
      vec16(Buffer.concat(CIPHER_SUITES.map((c) => u16(c)))),
      vec8(u8(0)), // legacy_compression_methods: "null" only
      vec16(Buffer.concat(list)),
    ]);
    const handshake = Buffer.concat([u8(HANDSHAKE_CLIENT_HELLO), u24(body.length), body]);
    return Buffer.concat([u8(RECORD_HANDSHAKE), u16(0x0301), vec16(handshake)]); // 0x0301 in the record header: what browsers send
  };

  const plain = record(extensions);
  const room = BROWSER_HELLO_BYTES - plain.length - 4; // 4 bytes of extension header
  // the padding goes last, as RFC 7685 asks; a name long enough to leave no room (none that is valid does) gets none
  return pq && room >= 0 ? record([...extensions, extension(EXT_PADDING, Buffer.alloc(room))]) : plain;
}

/* ---------- reading the reply ---------- */

export type ServerFlight =
  /** Not enough bytes yet to tell */
  | { kind: "incomplete" }
  /** Bytes that are not a TLS reply we can read (an HTTP error page, garbage, a message split across records...) */
  | { kind: "unreadable"; reason: string }
  | { kind: "alert"; level: number; description: number }
  /** A ServerHello (or HelloRetryRequest). `group` is the key-exchange group it chose, only known for TLS 1.3. */
  | { kind: "hello"; tls13: boolean; retry: boolean; group: number | null; cipher: number };

/** Largest record a TLS 1.3 peer may send is 16384 bytes of content; this leaves room for older peers */
const MAX_RECORD = 18432;

const unreadable = (reason: string): ServerFlight => ({ kind: "unreadable", reason });

/** Reads the start of the server's reply: the first TLS record, which is a ServerHello or an alert. Never throws. */
export function parseServerFlight(buf: Buffer): ServerFlight {
  if (buf.length === 0) return { kind: "incomplete" };
  const type = buf[0]!;
  if (type !== RECORD_HANDSHAKE && type !== RECORD_ALERT) return unreadable("the first byte is not a TLS handshake or alert record");
  if (buf.length >= 2 && buf[1] !== 3) return unreadable("the record has no TLS version");
  if (buf.length >= 3 && buf[2]! > 4) return unreadable("the record has no TLS version");
  if (buf.length < 5) return { kind: "incomplete" };
  const length = buf.readUInt16BE(3);
  if (length === 0 || length > MAX_RECORD) return unreadable("the record length is not valid");
  if (buf.length < 5 + length) return { kind: "incomplete" };
  const body = buf.subarray(5, 5 + length);

  if (type === RECORD_ALERT) {
    if (body.length < 2) return unreadable("the alert is cut short");
    return { kind: "alert", level: body[0]!, description: body[1]! };
  }

  if (body.length < 4 || body[0] !== HANDSHAKE_SERVER_HELLO) return unreadable("the first handshake message is not a ServerHello");
  const messageLength = (body[1]! << 16) | (body[2]! << 8) | body[3]!;
  if (body.length < 4 + messageLength) return unreadable("the ServerHello is split across records");
  const hello = body.subarray(4, 4 + messageLength);

  // legacy_version (2), random (32), legacy_session_id_echo (1 + n), cipher_suite (2), legacy_compression_method (1), extensions (2 + n, optional)
  if (hello.length < 35) return unreadable("the ServerHello is cut short");
  const random = hello.subarray(2, 34);
  let at = 35 + hello[34]!;
  if (hello.length < at + 3) return unreadable("the ServerHello is cut short");
  const cipher = hello.readUInt16BE(at);
  at += 3;

  let version: number = hello.readUInt16BE(0);
  let group: number | null = null;
  if (hello.length >= at + 2) {
    const extensionsEnd = at + 2 + hello.readUInt16BE(at);
    at += 2;
    if (extensionsEnd > hello.length) return unreadable("the ServerHello extensions run past its end");
    while (at + 4 <= extensionsEnd) {
      const extType = hello.readUInt16BE(at);
      const extLength = hello.readUInt16BE(at + 2);
      at += 4;
      if (at + extLength > extensionsEnd) return unreadable("a ServerHello extension runs past its end");
      if (extType === EXT_SUPPORTED_VERSIONS && extLength === 2) version = hello.readUInt16BE(at);
      // in a ServerHello the key share is the group followed by the server's key; in a HelloRetryRequest it is the group alone
      if (extType === EXT_KEY_SHARE && extLength >= 2) group = hello.readUInt16BE(at);
      at += extLength;
    }
  }
  const tls13 = version === TLS_1_3;
  return { kind: "hello", tls13, retry: random.equals(HELLO_RETRY_RANDOM), group: tls13 ? group : null, cipher };
}

/* ---------- asking the server ---------- */

/** What came back from one connection */
type Answer =
  | { kind: "flight"; flight: Exclude<ServerFlight, { kind: "incomplete" }> }
  /** The server hung up (closed or reset the connection) without a readable reply */
  | { kind: "closed" }
  /** The connection was open but nothing came back in time */
  | { kind: "silent" };

interface AttemptOptions extends Pick<ScanOptions, "allowPrivate" | "signal"> {
  timeoutMs: number;
  maxBytes: number;
  resolver?: Resolver;
}

/** One connection: connect (through the guarded lookup), send the hello, read until the first record is complete, close. */
function attempt(hello: Buffer, host: string, port: number, o: AttemptOptions): Promise<Answer> {
  return new Promise((resolve, reject) => {
    if (o.signal?.aborted) return reject(new ScanError("aborted", "The scan was cancelled"));
    let done = false;
    let connected = false;
    let received = Buffer.alloc(0);
    const socket = net.connect({ host, port, lookup: createGuardedLookup(!!o.allowPrivate, o.resolver) as never });
    socket.setNoDelay(true); // as a browser does: both packets of the large hello leave at once, the second not held back until the first is acknowledged

    function finish(fn: () => void) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      o.signal?.removeEventListener("abort", onAbort);
      socket.destroy();
      fn();
    }
    const onAbort = () => finish(() => reject(new ScanError("aborted", "The scan was cancelled")));
    const timer = setTimeout(
      () => finish(() => (connected ? resolve({ kind: "silent" }) : reject(new ScanError("timeout", `No answer within ${Math.max(1, Math.round(o.timeoutMs / 1000))} seconds`)))),
      o.timeoutMs,
    );
    o.signal?.addEventListener("abort", onAbort, { once: true });

    socket.on("connect", () => {
      connected = true;
      socket.write(hello);
    });
    socket.on("data", (chunk: Buffer) => {
      received = Buffer.concat([received, chunk]);
      const flight = parseServerFlight(received);
      if (flight.kind !== "incomplete") {
        const answer: Answer = { kind: "flight", flight };
        return finish(() => resolve(answer));
      }
      if (received.length >= o.maxBytes) {
        const answer: Answer = { kind: "flight", flight: { kind: "unreadable", reason: "the reply is longer than a ServerHello can be" } };
        finish(() => resolve(answer));
      }
    });
    socket.on("close", () => finish(() => resolve({ kind: "closed" })));
    socket.on("error", (e: NodeJS.ErrnoException) => {
      // a hang-up after we spoke is an answer ("no"); anything before that (refused, unreachable, a refused name) is a failure to reach the server
      const hungUp = connected && (e.code === "ECONNRESET" || e.code === "EPIPE" || e.code === "ECONNABORTED");
      finish(() => (hungUp ? resolve({ kind: "closed" }) : reject(e)));
    });
  });
}

type Reading = { type: "pq"; group: number } | { type: "classic"; group: number } | { type: "no-tls13" } | { type: "failed"; reason: string };

/** What an answer means for the question "does this server do TLS 1.3, and with which key exchange?" */
function read(answer: Answer, offered: ReadonlySet<number>): Reading {
  if (answer.kind === "silent") return { type: "failed", reason: "the server did not answer a TLS 1.3 hello" };
  if (answer.kind === "closed") return { type: "failed", reason: "the server closed the connection without answering a TLS 1.3 hello" };
  const f = answer.flight;
  if (f.kind === "alert") {
    return f.description === ALERT_PROTOCOL_VERSION ? { type: "no-tls13" } : { type: "failed", reason: `the server sent a TLS alert (${alertName(f.description)}) instead of a reply` };
  }
  if (f.kind === "unreadable") return { type: "failed", reason: "the server did not answer like a TLS server" };
  if (!f.tls13) return { type: "no-tls13" };
  if (f.group === null || !offered.has(f.group)) return { type: "failed", reason: "the server picked a key exchange group that was not offered" };
  return f.group === GROUP.X25519MLKEM768 ? { type: "pq", group: f.group } : { type: "classic", group: f.group };
}

/** pq: the hybrid post-quantum group was chosen. classic: TLS 1.3 with a classic group. no-tls13: TLS 1.3 is not offered.
 *  mishandled: the plain hello worked but the larger browser-style one got no usable answer. */
export type PqVerdict = "pq" | "classic" | "no-tls13" | "mishandled";

export interface KeyExchange {
  verdict: PqVerdict;
  /** The group the server picked (an IANA code point), and its name; not set for "no-tls13" */
  group?: number;
  groupName?: string;
}

export interface ProbeOptions extends Pick<ScanOptions, "allowPrivate" | "allowedPorts" | "signal"> {
  /** Longest the whole probe may take, both connections together (default 5000 ms) */
  timeoutMs?: number;
  /** Most bytes read from the server on one connection (default 20 000) */
  maxBytes?: number;
  /** Tests can supply their own name resolution and random numbers */
  resolver?: Resolver;
  random?: Random;
}

/**
 * Asks `host:port` which key exchange it would use with a browser. Resolves with the answer, or rejects with an error
 * that says in plain words why it could not be found out (the address is refused, the server did not answer, it does
 * not speak TLS...). It connects only to an address the guard of guard.ts has approved.
 */
export async function probeKeyExchange(host: string, port: number, options: ProbeOptions = {}): Promise<KeyExchange> {
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  if (net.isIP(bare)) throw new Error("the address is an IP number, and the handshake needs a host name");
  if (!/^[\x21-\x7e]{1,253}$/.test(bare.replace(/\.$/, ""))) throw new Error("the host name is not one a TLS hello can carry");
  const ports = options.allowedPorts ?? (options.allowPrivate ? "any" : [443]);
  if (ports !== "any" && !ports.includes(port)) throw new ScanError("port-not-allowed", `only port ${ports.join(" and ")} is probed, and this site uses ${port}`);
  assertAllowedUrl(`https://${bare}:${port}/`, { allowPrivate: options.allowPrivate, allowedPorts: ports }); // the same guard as the page fetch

  const total = Math.max(100, options.timeoutMs ?? 5000);
  const started = Date.now();
  const common = { allowPrivate: options.allowPrivate, signal: options.signal, resolver: options.resolver, maxBytes: options.maxBytes ?? 20_000 };

  const first = read(
    await attempt(buildClientHello({ host: bare, pq: true, random: options.random }), bare, port, { ...common, timeoutMs: Math.ceil(total * 0.6) }),
    OFFERED_WITH_PQ,
  );
  if (first.type === "pq" || first.type === "classic") return { verdict: first.type, group: first.group, groupName: groupName(first.group) };
  if (first.type === "no-tls13") return { verdict: "no-tls13" };

  // No usable answer to the large hello. Ask again with the small one: a server that cannot cope with the large one will
  // answer this, while a server that does not do TLS 1.3 at all, or does not answer, will not.
  const second = read(
    await attempt(buildClientHello({ host: bare, pq: false, random: options.random }), bare, port, { ...common, timeoutMs: Math.max(100, total - (Date.now() - started)) }),
    OFFERED_CLASSIC,
  );
  if (second.type === "classic") return { verdict: "mishandled", group: second.group, groupName: groupName(second.group) };
  if (second.type === "no-tls13") return { verdict: "no-tls13" };
  throw new Error(first.reason);
}
