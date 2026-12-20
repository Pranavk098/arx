import dgram from 'node:dgram';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { inflateRawSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  buildCaptureContainerArgs,
  buildOsSandboxPlan,
  buildTransparentEgressSpec,
  buildWindowsJobHarnessBase64,
  buildWindowsLauncherPayload,
  CLEAN_ROOM_FINGERPRINT_RE,
  CLEAN_ROOM_V2_BUILD_CONTEXT,
  CLEAN_ROOM_V2_IMAGE,
  DEFAULT_CAPTURE_COMMAND,
  DockerCleanRoomV2Provider,
  generateCleanRoomPersona,
  hasCleanRoomFingerprint,
  parseEgressLog,
  probeOsSandboxCapabilities,
  probeWindowsLauncherCapabilities,
  runInOsSandbox,
  runWindowsConfined,
  splitHarnessDiagnostics,
  TRANSPARENT_PROXY_PATH,
  WINDOWS_LAUNCHER_DIAG_MARKER,
  windowsHarnessArgs,
  type DockerRunFn,
  type EgressEvent,
  type ExecResult,
  type WindowsLauncherExecFn,
} from '../src/index.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const IMAGE_DIR = path.resolve(HERE, '..', '..', '..', 'deploy', 'docker', 'clean-room');
const read = (f: string) => readFileSync(path.join(IMAGE_DIR, f), 'utf8').replace(/\r\n/g, '\n');

type TlsResult = { status: 'ok'; host: string } | { status: 'incomplete' } | { status: 'invalid'; reason: string };
type HttpResult = { status: 'ok'; host: string; port: number; method: string } | { status: 'incomplete' } | { status: 'invalid'; reason: string };
interface CaptureServer {
  tcpPort: number;
  dnsPort: number;
  events: EgressEvent[];
  close(): Promise<void>;
}
interface ProxyModule {
  extractTlsSni(b: Buffer): TlsResult;
  extractHttpHost(b: Buffer): HttpResult;
  parseDnsQuestion(b: Buffer): { id: number; name: string; qtype: number; qclass: number; questionEnd: number } | null;
  isPrivateAddress(ip: string): boolean;
  isHostAllowed(host: string, allow: readonly string[]): boolean;
  createTransparentCaptureServer(opts: Record<string, unknown>): Promise<CaptureServer>;
}

let proxy: ProxyModule;
const tmpDirs: string[] = [];
const tmp = () => {
  const d = mkdtempSync(path.join(os.tmpdir(), 'sf-netd-'));
  tmpDirs.push(d);
  return d;
};

beforeAll(async () => {
  proxy = (await import(pathToFileURL(path.join(IMAGE_DIR, 'transparent-proxy.mjs')).href)) as ProxyModule;
});
afterAll(() => {
  for (const d of tmpDirs) rmSync(d, { recursive: true, force: true });
});

// ---------- wire-format builders ----------
const u16 = (n: number) => Buffer.from([(n >> 8) & 255, n & 255]);

function clientHello(names: (string | Buffer)[] | null, o: { dupExt?: boolean; trailing?: boolean; badHsLen?: boolean } = {}): Buffer {
  const exts: Buffer[] = [];
  if (names) {
    const list = Buffer.concat(names.map((n) => {
      const b = Buffer.isBuffer(n) ? n : Buffer.from(n, 'latin1');
      return Buffer.concat([Buffer.from([0]), u16(b.length), b]);
    }));
    const sni = Buffer.concat([u16(list.length), list]);
    exts.push(Buffer.concat([u16(0), u16(sni.length), sni]));
    if (o.dupExt) exts.push(exts[0]!);
  }
  exts.push(Buffer.concat([u16(0x002b), u16(3), Buffer.from([2, 3, 4])]));
  const ext = Buffer.concat(exts);
  const body = Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32, 7), Buffer.from([0]), u16(2), Buffer.from([0x13, 0x01]), Buffer.from([1, 0]), u16(ext.length), ext]);
  const len = body.length + (o.badHsLen ? 1 : 0);
  const hs = Buffer.concat([Buffer.from([1, (len >> 16) & 255, (len >> 8) & 255, len & 255]), body]);
  const rec = Buffer.concat([Buffer.from([0x16, 3, 1]), u16(hs.length), hs]);
  return o.trailing ? Buffer.concat([rec, Buffer.from([0x17])]) : rec;
}

function dnsQuery(name: string, id = 0x1234): Buffer {
  const labels = name.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
  return Buffer.concat([u16(id), u16(0x0100), u16(1), u16(0), u16(0), u16(0), ...labels, Buffer.from([0]), u16(1), u16(1)]);
}

function dnsAnswer(query: Buffer, ip: number[]): Buffer {
  const out = Buffer.concat([query, Buffer.from([0xc0, 0x0c]), u16(1), u16(1), Buffer.from([0, 0, 0, 60]), u16(4), Buffer.from(ip)]);
  out.writeUInt16BE(0x8180, 2);
  out.writeUInt16BE(1, 6);
  return out;
}

// ---------- clean-room image files ----------
describe('clean-room image (deploy/docker/clean-room)', () => {
  it('has zero fingerprint strings in any guest-visible file', () => {
    for (const f of ['Dockerfile', 'entrypoint.sh', 'transparent-proxy.mjs']) {
      const text = read(f);
      expect(CLEAN_ROOM_FINGERPRINT_RE.test(text), f).toBe(false);
      expect(text, f).not.toMatch(/\/opt\//);
    }
  });

  it('Dockerfile: node:24-slim, required tools, dev 10001 / netd 10002, root-only gateway source', () => {
    const d = read('Dockerfile');
    expect(d).toMatch(/^FROM node:24-slim$/m);
    for (const pkg of ['nftables', 'iproute2', 'util-linux', 'git', 'ca-certificates', 'ripgrep', 'bash']) expect(d).toContain(` ${pkg}`);
    expect(d).toContain('--uid 10001 --gid 10001');
    expect(d).toContain('--uid 10002 --gid 10002');
    expect(d).toContain('chmod 0700 /usr/local/libexec/netd/transparent-proxy.mjs');
    expect(d).toContain('chown -R root:root /usr/local/libexec/netd');
    expect(d).toContain('install -d -o netd -g netd -m 0750 /run/netd');
    expect(d).toContain('ENTRYPOINT ["/usr/local/libexec/netd/entrypoint.sh"]');
  });

  it('entrypoint: fail-closed nft, full privilege drop, proxy-env scrub, non-root guest', () => {
    const e = read('entrypoint.sh');
    expect(e.startsWith('#!/bin/sh\n')).toBe(true);
    expect(e).toContain('set -eu');
    expect(e).toContain('nft -c -f "$rules" || die 66');
    expect(e).toContain('nft -f "$rules" || die 66');
    expect(e).toContain('/run/netd/rules.nft');
    for (const flag of ['--reuid="$NETD_UID"', '--regid="$NETD_GID"', '--clear-groups', '--inh-caps=-all', '--ambient-caps=-all', '--bounding-set=-all', '--no-new-privs']) {
      expect(e).toContain(flag);
    }
    // nft must come before the exec: the gateway never starts without rules.
    expect(e.indexOf('nft -f "$rules"')).toBeLessThan(e.indexOf('exec setpriv'));
    expect(e).toContain('unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy');
    expect(e).toMatch(/\[ "\$\(id -u\)" != 0 \] \|\| die 64/);
    expect(e).toContain('exec "$@"');
  });

  it('transparent-proxy.mjs imports only node: built-ins', () => {
    const specs = [...read('transparent-proxy.mjs').matchAll(/^import .* from '([^']+)';$/gm)].map((m) => m[1]!);
    expect(specs.length).toBeGreaterThan(0);
    expect(specs.every((s) => s.startsWith('node:'))).toBe(true);
    for (const s of ['node:net', 'node:dgram', 'node:dns', 'node:fs']) expect(specs).toContain(s);
  });
});

// ---------- docker.ts wiring ----------
describe('docker.ts transparent capture defaults', () => {
  it('default capture command is entrypoint.sh capture, which runs the root-only gateway as uid 10002 with the full drop', () => {
    expect(TRANSPARENT_PROXY_PATH).toBe('/usr/local/libexec/netd/transparent-proxy.mjs');
    expect(DEFAULT_CAPTURE_COMMAND).toBe('/usr/local/libexec/netd/entrypoint.sh capture');
    expect(DEFAULT_CAPTURE_COMMAND).not.toMatch(/\/opt\/|arx/i);
    // The single privilege-drop path lives in entrypoint.sh: uid/gid 10002, zero caps, no-new-privs, root-only source on stdin.
    const e = read('entrypoint.sh');
    expect(e).toContain('NETD_UID=10002');
    expect(e).toContain('NETD_GID=10002');
    expect(e).toMatch(/exec setpriv --reuid="\$NETD_UID" --regid="\$NETD_GID" --clear-groups \\\n\s+--inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \\\n\s+-- node --input-type=module - < "\$NETD_DIR\/transparent-proxy\.mjs"/);
    expect(path.posix.join('/usr/local/libexec/netd', 'transparent-proxy.mjs')).toBe(TRANSPARENT_PROXY_PATH);
    // docker.ts no longer carries a second setpriv drop of its own.
    const dockerSrc = readFileSync(path.resolve(HERE, '..', 'src', 'docker.ts'), 'utf8');
    expect(dockerSrc).not.toMatch(/setpriv --reuid/);
  });

  it('capture container: resets the guest entrypoint, adds only the setuid caps, exempts uid 10002', async () => {
    const calls: string[][] = [];
    const run: DockerRunFn = (args) => {
      calls.push([...args]);
      return { pid: 1, status: 0, signal: null, stdout: '', stderr: '', output: [null, '', ''] };
    };
    const p = new DockerCleanRoomV2Provider({ probe: () => ({ ok: true }), run, tmpRoot: tmp(), transparentEgress: true, personaSeed: 'img' });
    const s = await p.create({ allowHosts: ['api.anthropic.com'] });
    try {
      const cap = calls.find((c) => c[0] === 'run' && c.includes('-d'))!;
      // Unified startup: the image entrypoint in capture mode (fail-closed nft -c + nft -f, then the setpriv drop).
      expect(cap[cap.indexOf('--entrypoint') + 1]).toBe('/usr/local/libexec/netd/entrypoint.sh');
      expect(cap).toEqual(expect.arrayContaining(['--cap-add', 'SETUID', '--cap-add', 'SETGID', '--cap-add', 'SETPCAP', '--cap-add', 'NET_ADMIN']));
      expect(cap.slice(-2)).toEqual(['netd/workspace:v2', 'capture']);
      expect(`${cap[cap.indexOf('--entrypoint') + 1]} ${cap.at(-1)}`).toBe(DEFAULT_CAPTURE_COMMAND);
      expect(cap).toContain('NETD_RULES_FILE=/etc/nftables.d/egress.nft');
      expect(cap).toContain(`${path.join(s.paths.root, 'egress.nft')}:/etc/nftables.d/egress.nft:ro`);
      expect(cap).not.toContain('sh');
      expect(cap.some((a) => a.includes('NETD_TPROXY_MARK'))).toBe(false);
      expect(cap.join(' ')).not.toContain('/opt/arx');
      expect(cap).toContain('EGRESS_LOG_FILE=/run/netd/egress.ndjson');
      const rules = readFileSync(path.join(s.paths.root, 'egress.nft'), 'utf8');
      expect(rules).toContain('meta skuid 10002 return');
      expect(rules).toContain('meta skuid 10002 accept');
      expect(rules).not.toContain('meta skuid 0 ');
    } finally {
      await s.dispose();
    }
  });

  it('a custom capture command is still honoured verbatim', () => {
    const persona = generateCleanRoomPersona('c');
    const egress = buildTransparentEgressSpec({ captureContainer: 'c', captureUid: 10002 });
    const rules = path.join(tmp(), 'r.nft');
    writeFileSync(rules, egress.nftablesRules);
    const cap = buildCaptureContainerArgs({ name: 'c', image: 'img', persona, egress, network: 'n', rulesFile: rules, allowHosts: [], captureCommand: 'x' });
    expect(cap.at(-1)).toBe('nft -f /etc/nftables.d/egress.nft && exec x');
  });
});

// ---------- transparent-proxy pure helpers ----------
describe('transparent-proxy: TLS SNI', () => {
  it('extracts a valid SNI and reports incomplete prefixes', () => {
    const hello = clientHello(['API.Example.com']);
    expect(proxy.extractTlsSni(hello)).toEqual({ status: 'ok', host: 'api.example.com' });
    expect(proxy.extractTlsSni(hello.subarray(0, 3)).status).toBe('incomplete');
    expect(proxy.extractTlsSni(hello.subarray(0, hello.length - 1)).status).toBe('incomplete');
  });

  it.each([
    ['trailing garbage', clientHello(['a.com'], { trailing: true }), 'trailing-bytes'],
    ['duplicate SNI entries', clientHello(['a.com', 'b.com']), 'duplicate-sni'],
    ['duplicate SNI extension', clientHello(['a.com'], { dupExt: true }), 'duplicate-extension'],
    ['NUL byte', clientHello([Buffer.from('a.com\0.evil.com', 'latin1')]), 'sni-nul-byte'],
    ['IPv4 literal', clientHello(['169.254.169.254']), 'ip-literal'],
    ['no SNI', clientHello(null), 'no-sni'],
    ['handshake length mismatch', clientHello(['a.com'], { badHsLen: true }), 'handshake-length-mismatch'],
  ])('rejects %s', (_label, buf, reason) => {
    expect(proxy.extractTlsSni(buf)).toEqual({ status: 'invalid', reason });
  });

  it('rejects non-TLS and bad record versions', () => {
    expect(proxy.extractTlsSni(Buffer.from('GET / HTTP/1.1\r\n')).status).toBe('invalid');
    const bad = clientHello(['a.com']);
    bad[2] = 0x05;
    expect(proxy.extractTlsSni(bad)).toEqual({ status: 'invalid', reason: 'bad-record-version' });
  });
});

describe('transparent-proxy: HTTP Host', () => {
  const req = (s: string) => Buffer.from(s, 'latin1');
  it('parses a strict HTTP/1.1 head', () => {
    expect(proxy.extractHttpHost(req('GET /x HTTP/1.1\r\nHost: Example.COM:8080\r\nAccept: */*\r\n\r\n'))).toEqual({ status: 'ok', host: 'example.com', port: 8080, method: 'GET' });
    expect(proxy.extractHttpHost(req('GET http://a.com/x HTTP/1.1\r\nHost: a.com\r\n\r\n'))).toMatchObject({ status: 'ok', host: 'a.com', port: 80 });
    expect(proxy.extractHttpHost(req('GET / HTTP/1.1\r\nHost: a.com\r\n')).status).toBe('incomplete');
  });

  it.each([
    ['multiple Host headers', 'GET / HTTP/1.1\r\nHost: a.com\r\nhost: b.com\r\n\r\n', 'multiple-host-headers'],
    ['absolute-URI mismatch', 'GET http://evil.com/ HTTP/1.1\r\nHost: a.com\r\n\r\n', 'host-target-mismatch'],
    ['IPv4 literal Host', 'GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n', 'ip-literal'],
    ['IPv6 literal Host', 'GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n', 'ip-literal'],
    ['missing Host', 'GET / HTTP/1.0\r\n\r\n', 'missing-host'],
    ['obs-fold', 'GET / HTTP/1.1\r\nHost: a.com\r\n x: y\r\n\r\n', 'obsolete-line-folding'],
    ['NUL', 'GET / HTTP/1.1\r\nHost: a.com\0b\r\n\r\n', 'nul-byte'],
    ['bad request line', 'BREW / HTTP/1.1\r\nHost: a.com\r\n\r\n', 'bad-request-line'],
  ])('rejects %s', (_label, s, reason) => {
    expect(proxy.extractHttpHost(req(s))).toEqual({ status: 'invalid', reason });
  });
});

describe('transparent-proxy: DNS + address vetting', () => {
  it('parses a question and guards compression-pointer loops / oversize names', () => {
    expect(proxy.parseDnsQuestion(dnsQuery('Api.Example.com'))).toMatchObject({ id: 0x1234, name: 'api.example.com', qtype: 1, qclass: 1 });
    const loop = Buffer.concat([u16(1), u16(0x0100), u16(1), u16(0), u16(0), u16(0), Buffer.from([0xc0, 12]), u16(1), u16(1)]);
    expect(proxy.parseDnsQuestion(loop)).toBeNull();
    const long = Array.from({ length: 5 }, () => 'a'.repeat(60)).join('.');
    expect(proxy.parseDnsQuestion(dnsQuery(long))).toBeNull();
    expect(proxy.parseDnsQuestion(dnsQuery('a.com').subarray(0, 15))).toBeNull();
    expect(proxy.parseDnsQuestion(Buffer.alloc(4))).toBeNull();
  });

  it('classifies private / metadata / CGNAT / ULA / mapped addresses', () => {
    for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', '::', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1', '::ffff:a9fe:a9fe']) {
      expect(proxy.isPrivateAddress(ip), ip).toBe(true);
    }
    for (const ip of ['1.1.1.1', '93.184.216.34', '2606:4700:4700::1111']) expect(proxy.isPrivateAddress(ip), ip).toBe(false);
  });

  it('allowlist: exact names and strict *.suffix subdomains only', () => {
    expect(proxy.isHostAllowed('api.example.com', ['api.example.com'])).toBe(true);
    expect(proxy.isHostAllowed('x.example.com', ['*.example.com'])).toBe(true);
    expect(proxy.isHostAllowed('example.com', ['*.example.com'])).toBe(false);
    expect(proxy.isHostAllowed('evilexample.com', ['*.example.com'])).toBe(false);
    expect(proxy.isHostAllowed('127.0.0.1', ['127.0.0.1'])).toBe(false);
    expect(proxy.isHostAllowed('localhost', ['localhost'])).toBe(false);
  });
});

// ---------- transparent-proxy live listeners (ephemeral 127.0.0.1 ports) ----------
const connectAndSend = (port: number, payload: Buffer | null) =>
  new Promise<{ closed: boolean; received: Buffer }>((resolve) => {
    const chunks: Buffer[] = [];
    const s = net.connect({ host: '127.0.0.1', port }, () => {
      if (payload) s.write(payload);
    });
    s.on('data', (d: Buffer) => chunks.push(d));
    s.on('error', () => {});
    s.on('close', () => resolve({ closed: true, received: Buffer.concat(chunks) }));
  });

const waitFor = async (cond: () => boolean, ms = 3000) => {
  const end = Date.now() + ms;
  while (!cond() && Date.now() < end) await new Promise((r) => setTimeout(r, 10));
};

describe('transparent-proxy: live capture server', () => {
  it('destroys non-allowlisted, unparseable and private-resolving connections and logs parseEgressLog NDJSON', async () => {
    const logFile = path.join(tmp(), 'run', 'egress.ndjson');
    const srv = await proxy.createTransparentCaptureServer({
      allowHosts: ['ok.example.com'],
      logFile,
      lookup: async () => [{ address: '127.0.0.1', family: 4 }],
    });
    try {
      await connectAndSend(srv.tcpPort, clientHello(['blocked.example.org']));
      await connectAndSend(srv.tcpPort, Buffer.from([0x00, 0x01, 0x02, 0x03]));
      await connectAndSend(srv.tcpPort, clientHello(['ok.example.com']));
      await connectAndSend(srv.tcpPort, Buffer.from('GET / HTTP/1.1\r\nHost: a.com\r\nHost: ok.example.com\r\n\r\n'));
      await waitFor(() => srv.events.length >= 4);
    } finally {
      await srv.close();
    }
    const logged = parseEgressLog(readFileSync(logFile, 'utf8'));
    expect(logged).toHaveLength(4);
    expect(logged.every((e) => e.allowed === false)).toBe(true);
    expect(logged[0]).toMatchObject({ method: 'TLS', host: 'blocked.example.org', port: 443, reason: 'EGRESS_BLOCKED:not-allowlisted' });
    expect(logged[1]!.reason).toBe('EGRESS_BLOCKED:bad-request:unrecognized-protocol');
    expect(logged[2]).toMatchObject({ host: 'ok.example.com', reason: 'EGRESS_BLOCKED:resolved-private:127.0.0.1' });
    expect(logged[3]!.reason).toBe('EGRESS_BLOCKED:bad-request:multiple-host-headers');
  });

  it('replays the buffered ClientHello verbatim to the vetted upstream (no interception)', async () => {
    const received: Buffer[] = [];
    const upstream = net.createServer((s) => {
      s.on('data', (d: Buffer) => {
        received.push(d);
        s.end(Buffer.from('server-bytes'));
      });
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
    const upstreamPort = (upstream.address() as net.AddressInfo).port;
    const srv = await proxy.createTransparentCaptureServer({
      allowHosts: ['*.example.com'],
      lookup: async () => [{ address: '127.0.0.1', family: 4 }],
      allowPrivateUpstream: true,
      upstreamPortOverride: upstreamPort,
    });
    const hello = clientHello(['api.example.com']);
    try {
      const r = await connectAndSend(srv.tcpPort, hello);
      expect(r.received.toString()).toBe('server-bytes');
      expect(Buffer.concat(received).equals(hello)).toBe(true);
      expect(srv.events.at(-1)).toMatchObject({ method: 'TLS', host: 'api.example.com', allowed: true, reason: 'ALLOWLISTED:*.example.com' });
    } finally {
      await srv.close();
      await new Promise<void>((r) => upstream.close(() => r()));
    }
  });

  it('times out silent connections', async () => {
    const srv = await proxy.createTransparentCaptureServer({ allowHosts: [], peekTimeoutMs: 100 });
    try {
      expect((await connectAndSend(srv.tcpPort, null)).closed).toBe(true);
      expect(srv.events.at(-1)).toMatchObject({ allowed: false, reason: 'EGRESS_BLOCKED:peek-timeout' });
    } finally {
      await srv.close();
    }
  });

  it('DNS: NXDOMAIN for non-allowlisted names, forwards public answers, rejects private answers', async () => {
    const answers: Record<string, number[]> = { 'pub.example.com': [93, 184, 216, 34], 'priv.example.com': [10, 0, 0, 5] };
    const upstream = dgram.createSocket('udp4');
    upstream.on('message', (msg, rinfo) => {
      const name = proxy.parseDnsQuestion(msg)!.name;
      upstream.send(dnsAnswer(msg, answers[name]!), rinfo.port, rinfo.address);
    });
    await new Promise<void>((r) => upstream.bind(0, '127.0.0.1', () => r()));
    const srv = await proxy.createTransparentCaptureServer({ allowHosts: ['*.example.com'], upstreamDns: { host: '127.0.0.1', port: upstream.address().port } });
    const ask = (name: string, id: number) =>
      new Promise<Buffer>((resolve) => {
        const c = dgram.createSocket('udp4');
        c.on('message', (m) => {
          c.close();
          resolve(m);
        });
        c.send(dnsQuery(name, id), srv.dnsPort, '127.0.0.1');
      });
    try {
      const blocked = await ask('evil.org', 1);
      expect(blocked.readUInt16BE(0)).toBe(1);
      expect(blocked.readUInt16BE(2) & 0x800f).toBe(0x8003);
      const pub = await ask('pub.example.com', 2);
      expect(pub.readUInt16BE(2) & 0xf).toBe(0);
      expect([...pub.subarray(-4)]).toEqual([93, 184, 216, 34]);
      const priv = await ask('priv.example.com', 3);
      expect(priv.readUInt16BE(2) & 0xf).toBe(3);
      expect(priv.readUInt16BE(6)).toBe(0);
      const dns = srv.events.filter((e) => e.method === 'DNS');
      expect(dns.map((e) => [e.host, e.allowed, e.reason])).toEqual([
        ['evil.org', false, 'EGRESS_BLOCKED:not-allowlisted'],
        ['pub.example.com', true, 'ALLOWLISTED:*.example.com'],
        ['priv.example.com', false, 'EGRESS_BLOCKED:resolved-private:10.0.0.5'],
      ]);
    } finally {
      await srv.close();
      upstream.close();
    }
  });
});

// ---------- Windows launcher ----------
const decodeHarness = () => {
  const ps = Buffer.from(buildWindowsJobHarnessBase64(), 'base64').toString('utf16le');
  const b64 = ps.match(/FromBase64String\('([A-Za-z0-9+/=]+)'\)/)![1]!;
  return { ps, cs: inflateRawSync(Buffer.from(b64, 'base64')).toString('utf8') };
};

const okDiag = (extra: Record<string, unknown> = {}) =>
  `\n${WINDOWS_LAUNCHER_DIAG_MARKER}${JSON.stringify({ ok: true, stage: 'done', win32Error: null, confinement: 'appcontainer', appContainerSid: 'S-1-15-2-1', cwdGrant: 'ok', timedOut: false, message: null, ...extra })}\n`;

const fakeExec = (r: Partial<ExecResult>) => {
  const calls: { cmd: string; args: readonly string[]; stdin: string }[] = [];
  const fn: WindowsLauncherExecFn = async (cmd, args, opts) => {
    calls.push({ cmd, args, stdin: opts.stdin });
    return { exitCode: 0, timedOut: false, spawnError: null, stdout: '', stderr: okDiag(), wallClockMs: 1, ...r };
  };
  return { calls, fn };
};

const winOpts = { command: 'node', args: ['-e', 'console.log("hi")'], cwd: 'C:\\work\\proj', env: { Path: 'C:\\Windows', SystemRoot: 'C:\\Windows' } };
const withPs = (n: string) => (n === 'powershell' ? 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' : null);

describe('windows-launcher: static harness', () => {
  it('drives the required Win32 primitives and fits the command-line limit', () => {
    const { ps, cs } = decodeHarness();
    for (const api of ['CreateJobObjectW', 'SetInformationJobObject', 'CreateAppContainerProfile', 'DeriveAppContainerSidFromAppContainerName', 'CreateRestrictedToken', 'CreateProcessW', 'CreateProcessAsUserW', 'AssignProcessToJobObject', 'ResumeThread', 'TerminateJobObject']) {
      expect(cs).toContain(api);
    }
    expect(cs).toContain('0x00020009'); // PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
    expect(cs).toContain('0x4|0x400|0x80000'); // CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT
    expect(cs).toContain('0x2000|0x8|0x400'); // KILL_ON_JOB_CLOSE | ACTIVE_PROCESS | DIE_ON_UNHANDLED_EXCEPTION
    expect(ps).toContain('[Console]::In.ReadToEnd()|ConvertFrom-Json');
    expect(windowsHarnessArgs().join(' ').length).toBeLessThan(32_000);
  });

  it('SECURITY: the harness is byte-identical for every payload (nothing is interpolated)', () => {
    const before = buildWindowsJobHarnessBase64();
    const evil = buildWindowsLauncherPayload({ ...winOpts, command: 'calc.exe', args: ["'); Remove-Item C:\\ -Recurse; ('", '`$(whoami)`'], cwd: "C:\\a';b" });
    expect(buildWindowsJobHarnessBase64()).toBe(before);
    const { ps, cs } = decodeHarness();
    for (const s of ['calc.exe', 'Remove-Item C:', 'whoami', "a';b"]) {
      expect(ps).not.toContain(s);
      expect(cs).not.toContain(s);
    }
    expect(JSON.parse(evil).argv[1]).toBe("'); Remove-Item C:\\ -Recurse; ('");
  });
});

describe('windows-launcher: payload', () => {
  it('is canonical JSON: sorted keys, ASCII only, sorted env, no network capability by default', () => {
    const json = buildWindowsLauncherPayload({ ...winOpts, args: ['héllo'], memoryMb: 512, cpuPercent: 25 });
    expect(/^[\x20-\x7e]*$/.test(json)).toBe(true);
    const p = JSON.parse(json) as Record<string, unknown>;
    expect(Object.keys(p)).toEqual([...Object.keys(p)].sort());
    expect(p).toMatchObject({ v: 1, argv: ['node', 'héllo'], capabilities: [], memoryLimitBytes: 512 * 1024 * 1024, cpuRatePercent: 25, allowFallbackToRestrictedToken: false, grantCwd: true });
    expect(p.env).toEqual(['Path=C:\\Windows', 'SystemRoot=C:\\Windows']);
    expect(buildWindowsLauncherPayload(winOpts)).toBe(buildWindowsLauncherPayload({ ...winOpts, env: { SystemRoot: 'C:\\Windows', Path: 'C:\\Windows' } }));
    expect(JSON.parse(buildWindowsLauncherPayload({ ...winOpts, allowNetwork: true })).capabilities).toEqual(['S-1-15-3-1']);
  });

  it('rejects NUL bytes, quotes in the program name and out-of-range limits', () => {
    expect(() => buildWindowsLauncherPayload({ ...winOpts, args: ['a\0b'] })).toThrow(/NUL/);
    expect(() => buildWindowsLauncherPayload({ ...winOpts, command: 'a"b' })).toThrow(/double quote/);
    expect(() => buildWindowsLauncherPayload({ ...winOpts, cpuPercent: 0 })).toThrow(/cpuPercent/);
    expect(() => buildWindowsLauncherPayload({ ...winOpts, cpuPercent: 101 })).toThrow(/cpuPercent/);
    expect(() => buildWindowsLauncherPayload({ ...winOpts, memoryMb: 0 })).toThrow(/memoryMb/);
    expect(() => buildWindowsLauncherPayload({ ...winOpts, appContainerName: 'bad name' })).toThrow(/appContainerName/);
  });
});

describe('windows-launcher: probe + fail-closed run', () => {
  it('probe: unavailable off-Windows or without PowerShell', () => {
    expect(probeWindowsLauncherCapabilities({ hostPlatform: 'linux', whichFn: withPs })).toMatchObject({ available: false, powershell: null });
    expect(probeWindowsLauncherCapabilities({ hostPlatform: 'win32', whichFn: () => null })).toMatchObject({ available: false });
    expect(probeWindowsLauncherCapabilities({ hostPlatform: 'win32', whichFn: withPs })).toMatchObject({ available: true, powershell: withPs('powershell') });
    expect(() => probeWindowsLauncherCapabilities({ hostPlatform: 'win32', whichFn: () => { throw new Error('x'); } })).not.toThrow();
  });

  it('FAILS CLOSED on a non-Windows host without an injected exec (never spawns)', async () => {
    const r = await runWindowsConfined({ ...winOpts, hostPlatform: 'linux', whichFn: withPs });
    expect(r).toMatchObject({ ok: false, exitCode: 125, reason: 'os-sandbox-unavailable' });
    expect(r.diagnostics).toMatchObject({ launcher: 'builtin-powershell', hostPlatform: 'linux', ok: false });
  });

  it('FAILS CLOSED without PowerShell, on invalid options, spawn errors, missing or negative diagnostics', async () => {
    const noPs = fakeExec({});
    expect(await runWindowsConfined({ ...winOpts, whichFn: () => null }, noPs.fn)).toMatchObject({ exitCode: 125, reason: 'os-sandbox-unavailable' });
    expect(noPs.calls).toHaveLength(0);
    const bad = fakeExec({});
    expect(await runWindowsConfined({ ...winOpts, cpuPercent: 0, whichFn: withPs }, bad.fn)).toMatchObject({ exitCode: 125, reason: 'os-sandbox-unavailable' });
    expect(bad.calls).toHaveLength(0);
    expect(await runWindowsConfined({ ...winOpts, whichFn: withPs }, fakeExec({ spawnError: 'ENOENT', exitCode: null }).fn)).toMatchObject({ exitCode: 125, reason: 'os-sandbox-unavailable' });
    const noDiag = await runWindowsConfined({ ...winOpts, whichFn: withPs }, fakeExec({ stdout: 'ran?', stderr: '' }).fn);
    expect(noDiag).toMatchObject({ exitCode: 125, reason: 'os-sandbox-unavailable' });
    expect(noDiag.diagnostics.stage).toBe('no-diagnostics');
    const failed = await runWindowsConfined(
      { ...winOpts, whichFn: withPs },
      fakeExec({ exitCode: 125, stderr: okDiag({ ok: false, stage: 'appcontainer-profile', confinement: null, win32Error: 5, message: 'denied' }) }).fn,
    );
    expect(failed).toMatchObject({ ok: false, exitCode: 125, reason: 'os-sandbox-unavailable' });
    expect(failed.diagnostics).toMatchObject({ stage: 'appcontainer-profile', win32Error: 5 });
    expect(failed.stderr).toMatch(/os-sandbox-unavailable: confinement failed at stage appcontainer-profile \(win32 error 5\)/);
  });

  it('relays a confined run: payload on stdin only, diagnostics stripped from stderr', async () => {
    const { calls, fn } = fakeExec({ exitCode: 3, stdout: 'child-out\n', stderr: `child-err\n${okDiag()}` });
    const r = await runWindowsConfined({ ...winOpts, whichFn: withPs, memoryMb: 256, cpuPercent: 50 }, fn);
    expect(r).toMatchObject({ ok: false, exitCode: 3, reason: 'nonzero-exit', stdout: 'child-out\n', stderr: 'child-err\n' });
    expect(r.diagnostics).toMatchObject({ ok: true, confinement: 'appcontainer', networkBlocked: true, job: { killOnJobClose: true, memoryLimitBytes: 256 * 1024 * 1024, cpuRatePercent: 50 } });
    expect(calls[0]!.args).toEqual(windowsHarnessArgs());
    expect(calls[0]!.args.join(' ')).not.toContain('console.log');
    expect(JSON.parse(calls[0]!.stdin).argv).toEqual(['node', '-e', 'console.log("hi")']);
  });

  it('reports harness timeouts as exit 124', async () => {
    const r = await runWindowsConfined({ ...winOpts, whichFn: withPs }, fakeExec({ exitCode: 124, stderr: okDiag({ timedOut: true }) }).fn);
    expect(r).toMatchObject({ ok: false, exitCode: 124, reason: 'timeout' });
  });

  it('only the LAST diagnostics marker counts (a child cannot forge an earlier one)', () => {
    const forged = `${WINDOWS_LAUNCHER_DIAG_MARKER}{"ok":true,"confinement":"appcontainer"}\nmore\n`;
    const { stderr, diag } = splitHarnessDiagnostics(`${forged}${okDiag({ ok: false, confinement: null, stage: 'job-limits' })}`);
    expect(diag).toMatchObject({ ok: false, stage: 'job-limits' });
    expect(stderr).toBe(forged);
  });

  it.runIf(process.platform === 'win32' && process.env.SANDBOX_LIVE_WINDOWS === '1')('LIVE: confines a real process (no network, no profile access)', async () => {
    const cwd = tmp();
    const env = Object.fromEntries(['Path', 'PATHEXT', 'SystemRoot', 'TEMP', 'TMP', 'USERPROFILE'].map((k) => [k, process.env[k] ?? '']));
    const r = await runWindowsConfined({ command: 'cmd.exe', args: ['/c', 'dir', process.env.USERPROFILE ?? 'C:\\Users'], cwd, env, timeoutMs: 30_000 });
    expect(r.diagnostics).toMatchObject({ ok: true, confinement: 'appcontainer', networkBlocked: true });
    expect(r.exitCode).not.toBe(0);
  }, 60_000);
});

describe('os-sandbox wiring for the built-in Windows launcher', () => {
  it('probe: native helper preferred, built-in only on a Windows host with PowerShell', () => {
    expect(probeOsSandboxCapabilities('win32', () => '/x', 'linux')).toMatchObject({ preferred: 'windows-job-appcontainer', windowsLauncher: 'native' });
    expect(probeOsSandboxCapabilities('win32', withPs, 'win32')).toMatchObject({ preferred: 'windows-job-appcontainer', windowsLauncher: 'builtin' });
    expect(probeOsSandboxCapabilities('win32', withPs, 'linux')).toMatchObject({ available: [], preferred: null, windowsLauncher: null });
    expect(probeOsSandboxCapabilities('linux', () => '/x', 'win32').windowsLauncher).toBeNull();
  });

  it('runInOsSandbox routes win32 through the built-in launcher and surfaces diagnostics', async () => {
    const { calls, fn } = fakeExec({ stdout: 'ok\n' });
    const r = await runInOsSandbox({
      platform: 'win32', cwd: 'C:\\work\\proj', homeDir: 'C:\\Users\\alice', pathKind: () => 'missing',
      env: { Path: 'C:\\Windows', SystemRoot: 'C:\\Windows', GITHUB_TOKEN: 'ghp_secret' },
      command: 'node', args: ['x.js'], memoryMb: 128, cpuPercent: 20,
      whichFn: withPs, hostPlatform: 'win32', windowsLauncherExec: fn,
    });
    expect(r).toMatchObject({ ok: true, exitCode: 0, backend: 'windows-job-appcontainer', stdout: 'ok\n' });
    expect(r.diagnostics).toMatchObject({ confinement: 'appcontainer', job: { memoryLimitBytes: 128 * 1024 * 1024, cpuRatePercent: 20 } });
    expect(r.plan?.executable).toBe(withPs('powershell'));
    const payload = JSON.parse(calls[0]!.stdin) as { argv: string[]; env: string[]; appContainerName: string };
    expect(payload.argv).toEqual(['node', 'x.js']);
    expect(payload.env.join('\n')).not.toContain('ghp_secret');
    expect(payload.appContainerName).toBe(r.plan?.windowsProfile?.appContainer.name);
  });

  it('non-builtin backends carry diagnostics: null; memory/cpu reach the docker fallback and the Windows profile', async () => {
    const exec = async (): Promise<ExecResult> => ({ exitCode: 0, timedOut: false, spawnError: null, stdout: '', stderr: '', wallClockMs: 1 });
    const r = await runInOsSandbox({ platform: 'linux', cwd: '/w', homeDir: '/h', pathKind: () => 'missing', env: {}, command: 'node', whichFn: () => '/x' }, exec);
    expect(r.diagnostics).toBeNull();
    const d = buildOsSandboxPlan({ platform: 'linux', backend: 'docker', cwd: '/w', homeDir: '/h', pathKind: () => 'missing', env: {}, command: 'node', memoryMb: 512, cpuPercent: 50 });
    expect(d.argv).toEqual(expect.arrayContaining(['--memory=512m', '--cpus=0.50']));
    const w = buildOsSandboxPlan({ platform: 'win32', cwd: 'C:\\w', homeDir: 'C:\\h', pathKind: () => 'missing', env: {}, memoryMb: 64, cpuPercent: 10 });
    expect(w.windowsProfile?.job).toMatchObject({ jobMemoryLimitBytes: 64 * 1024 * 1024, cpuRatePercent: 10 });
  });
});

// ---------- W30-RT Phase-3 regressions (A2, A3, A4, A10, A11) ----------
describe('W30-RT A2: built-in Windows launcher enforces aclDeny and cleans its ACEs', () => {
  const cwd = 'C:\\work\\proj';
  const deny = [`${cwd}\\.env`, `${cwd}\\.git\\config`, `${cwd}\\.claude\\settings.json`, 'C:\\Users\\alice\\.ssh', `${cwd}\\secrets\\`];

  it('PoC: the payload now carries the deny paths inside cwd (sorted, normalized, outside-cwd ones dropped)', () => {
    const p = JSON.parse(buildWindowsLauncherPayload({ ...winOpts, cwd, aclDeny: deny })) as { aclDeny: string[] };
    expect(p.aclDeny).toEqual([`${cwd}\\.claude\\settings.json`, `${cwd}\\.env`, `${cwd}\\.git\\config`, `${cwd}\\secrets`]);
    expect(JSON.parse(buildWindowsLauncherPayload(winOpts)).aclDeny).toEqual([]);
    expect(() => buildWindowsLauncherPayload({ ...winOpts, aclDeny: ['relative\\.env'] })).toThrow(/aclDeny\[0\]/);
    expect(() => buildWindowsLauncherPayload({ ...winOpts, aclDeny: ['C:\\work\\proj\\a\0b'] })).toThrow(/NUL/);
    expect(() => buildWindowsLauncherPayload({ ...winOpts, aclDeny: ['C:\\work'] })).toThrow(/inside the denied path/);
  });

  it('PoC: runInOsSandbox hands plan.windowsProfile.aclDeny (incl. the default .env) to the harness', async () => {
    const { calls, fn } = fakeExec({});
    const r = await runInOsSandbox({
      platform: 'win32', cwd, homeDir: 'C:\\Users\\alice', pathKind: () => 'file',
      env: { Path: 'C:\\Windows', SystemRoot: 'C:\\Windows' }, command: 'cmd.exe', args: ['/c', 'type', '.env'],
      whichFn: withPs, hostPlatform: 'win32', windowsLauncherExec: fn,
    });
    expect(r.plan?.windowsProfile?.aclDeny.map((d) => d.path)).toContain(`${cwd}\\.env`);
    const payload = JSON.parse(calls[0]!.stdin) as { aclDeny: string[] };
    for (const p of [`${cwd}\\.env`, `${cwd}\\.git\\config`, `${cwd}\\.claude\\settings.json`]) expect(payload.aclDeny).toContain(p);
  });

  it('refuses a cwd that is a drive root, %USERPROFILE%, %SystemRoot% or an ancestor of them (exit 125, never spawns)', async () => {
    const env = { ...winOpts.env, USERPROFILE: 'C:\\Users\\alice' };
    for (const bad of ['C:\\', 'C:\\.', 'D:\\', 'C:\\Users', 'C:\\Users\\alice', 'c:\\users\\ALICE\\', 'C:\\Users\\alice\\..', 'C:\\Windows', '\\\\srv\\share', '\\\\?\\C:\\work', 'work\\proj']) {
      expect(() => buildWindowsLauncherPayload({ ...winOpts, env, cwd: bad }), bad).toThrow(/cwd/);
      const ex = fakeExec({});
      expect(await runWindowsConfined({ ...winOpts, env, cwd: bad, whichFn: withPs }, ex.fn), bad).toMatchObject({ exitCode: 125, reason: 'os-sandbox-unavailable' });
      expect(ex.calls, bad).toHaveLength(0);
    }
    expect(() => buildWindowsLauncherPayload({ ...winOpts, cwd: 'C:\\Users', userProfileDir: 'C:\\Users\\bob' })).toThrow(/USERPROFILE/);
    expect(() => buildWindowsLauncherPayload({ ...winOpts, cwd: 'D:\\os', systemRoot: 'D:\\os\\Windows' })).toThrow(/SystemRoot/);
    expect(() => buildWindowsLauncherPayload({ ...winOpts, env, cwd: 'C:\\Users\\alice\\proj' })).not.toThrow();
  });

  it('validates timeoutMs: finite integer in [1, 2^31-1]', async () => {
    for (const t of [Number.NaN, Number.POSITIVE_INFINITY, -1, 0, 1.5, 2 ** 31, 2 ** 32]) {
      expect(() => buildWindowsLauncherPayload({ ...winOpts, timeoutMs: t }), String(t)).toThrow(/timeoutMs/);
      const ex = fakeExec({});
      expect(await runWindowsConfined({ ...winOpts, timeoutMs: t, whichFn: withPs }, ex.fn)).toMatchObject({ exitCode: 125 });
      expect(ex.calls).toHaveLength(0);
    }
    expect(JSON.parse(buildWindowsLauncherPayload({ ...winOpts, timeoutMs: 2 ** 31 - 1 })).timeoutMs).toBe(2 ** 31 - 1);
    expect(JSON.parse(buildWindowsLauncherPayload(winOpts)).timeoutMs).toBe(600_000);
  });

  // An explicit DENY ACE for the AppContainer SID alone is NOT honoured by the lowbox access check (verified live), so the
  // harness also breaks inheritance on each deny path and strips every AppContainer allow ACE, then verifies it.
  it('harness: deny paths cut off before launch (fail closed), DACLs restored and grant revoked in a finally block', () => {
    const { ps } = decodeHarness();
    const run = ps.indexOf('[WinJobHarness]::Run(');
    const denyAt = ps.indexOf("'/deny'");
    const fin = ps.indexOf('finally{');
    expect(denyAt).toBeGreaterThan(0);
    expect(denyAt).toBeLessThan(run);
    expect(ps).toContain("'(OI)(CI)F'");
    expect(ps).toMatch(/else\{'F'\}/);
    expect(ps).toContain("throw ('acl-deny failed: '+$x)");
    expect(ps.indexOf("'/inheritance:d'")).toBeLessThan(run);
    expect(ps).toContain("'*S-1-15-2-1','*S-1-15-2-2'"); // ALL (RESTRICTED) APPLICATION PACKAGES stripped too
    expect(ps).toContain("if(Test-AcAce $x){throw ('acl-deny failed: '+$x)}");
    expect(ps).toContain('acl-deny requires an AppContainer SID'); // no restricted-token fallback can skip the denies
    expect(ps).toContain('$fb=[bool]$p.allowFallbackToRestrictedToken -and $deny.Count -eq 0');
    expect(fin).toBeGreaterThan(run);
    const cleanup = ps.slice(fin);
    expect(cleanup).toContain('Set-Dacl $x $orig[$x]');
    expect(cleanup).toContain("'/remove:g'");
    expect(cleanup).toContain("'/remove:d'");
    expect(ps.indexOf('$d.aclCleanup=$c')).toBeGreaterThan(fin);
    expect(ps.indexOf('$d.aclCleanup=$c')).toBeLessThan(ps.indexOf('@@WINJOB-DIAG@@'));
  });

  it('diagnostics: deny/cleanup status is surfaced; a failed cleanup is warned about', async () => {
    const ok = await runWindowsConfined({ ...winOpts, whichFn: withPs }, fakeExec({ stderr: okDiag({ aclDeny: 'ok', aclCleanup: 'ok' }) }).fn);
    expect(ok.diagnostics).toMatchObject({ aclDeny: 'ok', aclCleanup: 'ok' });
    const denyFailed = await runWindowsConfined(
      { ...winOpts, whichFn: withPs },
      fakeExec({ exitCode: 125, stderr: okDiag({ ok: false, stage: 'acl-deny', confinement: null, aclDeny: 'failed', aclCleanup: 'ok', message: 'acl-deny failed: x' }) }).fn,
    );
    expect(denyFailed).toMatchObject({ ok: false, exitCode: 125, reason: 'os-sandbox-unavailable' });
    expect(denyFailed.diagnostics).toMatchObject({ stage: 'acl-deny', aclDeny: 'failed' });
    const leftover = await runWindowsConfined({ ...winOpts, whichFn: withPs }, fakeExec({ stderr: okDiag({ aclCleanup: 'failed' }) }).fn);
    expect(leftover.stderr).toMatch(/could not remove the temporary AppContainer ACEs/);
  });

  for (const shell of ['powershell', 'pwsh'] as const) {
    it.runIf(process.platform === 'win32' && process.env.SANDBOX_LIVE_WINDOWS === '1')(`LIVE (${shell}): deny paths are unreadable/unwritable and no ACE persists`, async () => {
      const { spawnSync } = await import('node:child_process');
      const { mkdirSync } = await import('node:fs');
      const exe = spawnSync('where', [shell], { encoding: 'utf8' }).stdout.split(/\r?\n/)[0]?.trim();
      if (!exe) return; // shell not installed
      const whichFn = (n: string) => (n === 'powershell' ? exe : null);
      const dir = tmp();
      writeFileSync(path.join(dir, '.env'), 'AWS_SECRET=WORKSPACE_DOTENV_SECRET\n');
      writeFileSync(path.join(dir, 'ok.txt'), 'visible\n');
      mkdirSync(path.join(dir, 'secrets'));
      writeFileSync(path.join(dir, 'secrets', 'token'), 'TOPSECRET_TOKEN_123\n');
      const icaclsOf = (p: string) => spawnSync('icacls', [p], { encoding: 'utf8' }).stdout;
      const before = [dir, path.join(dir, '.env'), path.join(dir, 'secrets'), path.join(dir, 'secrets', 'token')].map(icaclsOf);
      const env = Object.fromEntries(['Path', 'PATHEXT', 'SystemRoot', 'TEMP', 'TMP', 'USERPROFILE'].map((k) => [k, process.env[k] ?? '']));
      const aclDeny = [path.join(dir, '.env'), path.join(dir, 'secrets')];
      const run = (cmd: string) => runWindowsConfined({ command: 'cmd.exe', args: ['/c', cmd], cwd: dir, env, aclDeny, whichFn, timeoutMs: 30_000 });
      const read = await run('type .env & type secrets\\token & type ok.txt & echo PWNED>.env & echo PWNED>secrets\\new');
      expect(read.diagnostics).toMatchObject({ ok: true, confinement: 'appcontainer', aclDeny: 'ok', aclCleanup: 'ok' });
      expect(read.stdout).not.toContain('WORKSPACE_DOTENV_SECRET');
      expect(read.stdout).not.toContain('TOPSECRET_TOKEN_123');
      expect(read.stdout).toContain('visible');
      expect(readFileSync(path.join(dir, '.env'), 'utf8')).toContain('WORKSPACE_DOTENV_SECRET');
      expect(existsSync(path.join(dir, 'secrets', 'new'))).toBe(false);
      const sid = read.diagnostics.appContainerSid!;
      const after = [dir, path.join(dir, '.env'), path.join(dir, 'secrets'), path.join(dir, 'secrets', 'token')].map(icaclsOf);
      for (const out of after) expect(out).not.toContain(sid);
      // Files keep the same ACE set. (Directories created without auto-inherit may gain their parent's inherited ACEs on any icacls edit.)
      const aces = (o: string) => o.split(/\r?\n/).map((l) => l.trim().split(/\s+/).pop()!).filter((l) => l.includes(':')).sort();
      expect([after[1]!, after[3]!].map(aces)).toEqual([before[1]!, before[3]!].map(aces));
    }, 120_000);
  }
});

/** Minimal first-match evaluator for the redirect-mode nft chains (enough to trace the A3 PoC packets). */
function nftVerdict(rules: string, chain: 'nat_out' | 'filter_out', pkt: { uid: number; oif: string; proto: 'tcp' | 'udp'; dport: number }): string {
  const body = rules.slice(rules.indexOf(`chain ${chain} {`));
  const lines = body.slice(0, body.indexOf('\n  }')).split('\n').slice(2).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  for (const l of lines) {
    if (l.startsWith('ct state')) continue; // a NEW packet
    const uid = /meta skuid (\d+)/.exec(l);
    if (uid && Number(uid[1]) !== pkt.uid) continue;
    const oif = /oifname "(\w+)"/.exec(l);
    if (oif && oif[1] !== pkt.oif) continue;
    const pd = /(tcp|udp) dport (\d+)/.exec(l);
    if (pd && (pd[1] !== pkt.proto || Number(pd[2]) !== pkt.dport)) continue;
    if (/meta l4proto tcp/.test(l) && pkt.proto !== 'tcp') continue;
    const v = /(accept|drop|return|redirect to :\d+)$/.exec(l);
    if (v) return v[1]!;
  }
  return chain === 'filter_out' ? 'policy-drop' : 'policy-accept';
}

describe('W30-RT A3: guest DNS cannot bypass the allowlist through loopback', () => {
  const egress = buildTransparentEgressSpec({ mode: 'redirect', captureContainer: 'gw', guestUid: 10001, captureUid: 10002 });
  const r = egress.nftablesRules;

  it('PoC: guest UDP/TCP 53 to Docker DNS 127.0.0.11 (oif lo) is redirected to the capture DNS port, not returned', () => {
    expect(nftVerdict(r, 'nat_out', { uid: 10001, oif: 'lo', proto: 'udp', dport: 53 })).toBe('redirect to :15053');
    expect(nftVerdict(r, 'nat_out', { uid: 10001, oif: 'lo', proto: 'tcp', dport: 53 })).toBe('redirect to :15053');
    expect(r.indexOf('meta skuid 10001 udp dport 53 redirect')).toBeLessThan(r.indexOf('oifname "lo" return'));
    expect(r.indexOf('meta skuid 10001 tcp dport 53 redirect')).toBeLessThan(r.indexOf('oifname "lo" return'));
  });

  it('filter_out: no blanket loopback accept; the guest reaches only the two capture ports on lo', () => {
    expect(r.split('\n').map((l) => l.trim())).not.toContain('oifname "lo" accept');
    // After the redirect the packet is to :15053 / :15001 on lo.
    expect(nftVerdict(r, 'filter_out', { uid: 10001, oif: 'lo', proto: 'udp', dport: 15053 })).toBe('accept');
    expect(nftVerdict(r, 'filter_out', { uid: 10001, oif: 'lo', proto: 'tcp', dport: 15053 })).toBe('accept');
    expect(nftVerdict(r, 'filter_out', { uid: 10001, oif: 'lo', proto: 'tcp', dport: 15001 })).toBe('accept');
    // Docker's DNAT to the embedded resolver's random port, or any other loopback service: dropped.
    for (const pkt of [{ proto: 'udp', dport: 53 }, { proto: 'tcp', dport: 53 }, { proto: 'udp', dport: 41234 }, { proto: 'tcp', dport: 8080 }] as const) {
      expect(nftVerdict(r, 'filter_out', { uid: 10001, oif: 'lo', ...pkt })).toBe('drop');
    }
    expect(nftVerdict(r, 'filter_out', { uid: 10001, oif: 'eth0', proto: 'udp', dport: 53 })).toBe('drop'); // counter drop
    expect(nftVerdict(r, 'filter_out', { uid: 10002, oif: 'lo', proto: 'udp', dport: 41234 })).toBe('accept');
    expect(nftVerdict(r, 'filter_out', { uid: 10002, oif: 'eth0', proto: 'tcp', dport: 443 })).toBe('accept');
    expect(r).toContain('meta skuid 10001 oifname "lo" drop');
  });
});

describe('W30-RT A4: clean-room v2 uses the netd image and the guest argv carries no fingerprint', () => {
  const okRun = () => {
    const calls: string[][] = [];
    const run: DockerRunFn = (args) => {
      calls.push([...args]);
      return { pid: 1, status: 0, signal: null, stdout: '', stderr: '', output: [null, '', ''] };
    };
    return { calls, run };
  };

  it('default image is netd/workspace:v2, built from deploy/docker/clean-room', () => {
    expect(CLEAN_ROOM_V2_IMAGE).toBe('netd/workspace:v2');
    expect(path.resolve(CLEAN_ROOM_V2_BUILD_CONTEXT)).toBe(IMAGE_DIR);
    expect(existsSync(path.join(CLEAN_ROOM_V2_BUILD_CONTEXT, 'Dockerfile'))).toBe(true);
  });

  for (const transparentEgress of [false, true]) {
    it(`PoC: hasCleanRoomFingerprint(guest argv) is false (transparentEgress=${transparentEgress}, shims on)`, async () => {
      const { calls, run } = okRun();
      const p = new DockerCleanRoomV2Provider({ probe: () => ({ ok: true }), run, tmpRoot: tmp(), transparentEgress, personaSeed: 'fp' });
      const s = await p.create({ allowHosts: ['api.anthropic.com'], shims: true });
      try {
        expect(calls).toContainEqual(['build', '-t', CLEAN_ROOM_V2_IMAGE, CLEAN_ROOM_V2_BUILD_CONTEXT]);
        const argv = s.runArgs('node', ['-v']);
        expect(argv).toContain(CLEAN_ROOM_V2_IMAGE);
        expect(argv).toContain(`${path.join(s.paths.root, 'shim-log')}:/var/log/tool-trace`);
        // Host-side staging paths are random; everything else in the argv is what the guest can observe.
        const guestView = argv.join(' ').split(s.paths.root).join('<root>');
        expect(hasCleanRoomFingerprint(guestView)).toBe(false);
        expect(JSON.stringify(s.env)).not.toMatch(/\/opt\/arx|arx-shims/);
        expect(s.env.PATH).toMatch(/^\/usr\/local\/libexec\/tools\/bin:/);
        const cap = calls.find((c) => c[0] === 'run' && c.includes('-d'));
        if (cap) expect(hasCleanRoomFingerprint(cap.join(' ').split(s.paths.root).join('<root>'))).toBe(false);
      } finally {
        await s.dispose();
      }
    });
  }

  it('a caller-supplied image is used as-is and not rebuilt', async () => {
    const { calls, run } = okRun();
    const p = new DockerCleanRoomV2Provider({ probe: () => ({ ok: true }), run, tmpRoot: tmp(), image: 'custom/img:1' });
    const s = await p.create({ allowHosts: [] });
    try {
      expect(calls.some((c) => c[0] === 'build')).toBe(false);
      expect(s.runArgs('true', [])).toContain('custom/img:1');
    } finally {
      await s.dispose();
    }
  });
});

describe('W30-RT A10: isPrivateAddress expands IPv6 to 8 groups and covers every blocked range', () => {
  it.each([
    // PoC rows
    '0:0:0:0:0:0:0:1', '0:0:0:0:0:0:0:0', '0:0:0:0:0:0:a9fe:a9fe', '64:ff9b::a9fe:a9fe', '64:ff9b:0:0:0:0:a9fe:a9fe',
    '2002:a9fe:a9fe::1', '2001:0:4136:e378:8000:63bf:56ff:fffe', '::ffff:0:a9fe:a9fe', '198.18.0.1', '192.0.0.170',
    // ranges
    '::ffff:8.8.8.8', '0:0:0:0:0:ffff:a9fe:a9fe', '::169.254.169.254', '::0.0.0.0', '64:ff9b:1::1', '100::1', '100:0:0:0:ffff::1',
    '2001:2::1', '2001:db8::1', 'fe80::1%eth0', 'febf::1', 'fc00::1', 'fdff::1', 'fd00:ec2::254', 'ff02::1',
    '127.0.0.1', '10.0.0.1', '172.31.255.255', '192.168.0.1', '100.64.0.1', '100.127.255.255', '169.254.169.254', '198.19.255.255',
    '192.0.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', 'not-an-ip',
  ])('blocks %s', (ip) => {
    expect(proxy.isPrivateAddress(ip)).toBe(true);
  });

  it.each(['1.1.1.1', '8.8.8.8', '100.128.0.1', '198.20.0.1', '192.0.1.1', '2606:4700:4700::1111', '2001:4860:4860::8888', '2001:3::1', '2600::1'])('allows public %s', (ip) => {
    expect(proxy.isPrivateAddress(ip)).toBe(false);
  });

  const aaaaAnswer = (query: Buffer, ip16: number[]): Buffer => {
    const out = Buffer.concat([query, Buffer.from([0xc0, 0x0c]), u16(28), u16(1), Buffer.from([0, 0, 0, 60]), u16(16), Buffer.from(ip16)]);
    out.writeUInt16BE(0x8180, 2);
    out.writeUInt16BE(1, 6);
    return out;
  };
  const dnsMod = () => proxy as unknown as { dnsAnswerAddresses(b: Buffer): string[] | null };

  it.each([
    ['::1', [...Array(15).fill(0), 1]],
    ['64:ff9b::169.254.169.254 (NAT64)', [0, 0x64, 0xff, 0x9b, ...Array(8).fill(0), 169, 254, 169, 254]],
    ['::169.254.169.254 (IPv4-compatible)', [...Array(12).fill(0), 169, 254, 169, 254]],
  ])('PoC: the DNS answer filter blocks its own rendering of AAAA %s', (_label, ip16) => {
    const addrs = dnsMod().dnsAnswerAddresses(aaaaAnswer(dnsQuery('a.example.com'), ip16 as number[]))!;
    expect(addrs).toHaveLength(1);
    expect(proxy.isPrivateAddress(addrs[0]!), addrs[0]).toBe(true);
  });
});

describe('W30-RT A11: extractHttpHost refuses bare LF, stray CR and CTLs in the head', () => {
  const req = (s: string) => Buffer.from(s, 'latin1');
  it.each([
    ['PoC bare-LF smuggled Host', 'GET / HTTP/1.1\r\nHost: allowed.com\r\nX-A: 1\nHost: evil.com\r\n\r\n', 'bare-lf'],
    ['bare LF after the request line', 'GET / HTTP/1.1\nHost: evil.com\r\nHost2: x\r\n\r\n', 'bare-lf'],
    ['stray CR in a value', 'GET / HTTP/1.1\r\nHost: allowed.com\r\nX-A: 1\rHost: evil.com\r\n\r\n', 'bare-lf'],
    ['CTL in a header value', 'GET / HTTP/1.1\r\nHost: allowed.com\r\nX-A: a\x0bb\r\n\r\n', 'ctl-in-header'],
    ['DEL in a header value', 'GET / HTTP/1.1\r\nHost: allowed.com\x7f\r\n\r\n', 'ctl-in-header'],
    ['CTL in the request target', 'GET /\x01 HTTP/1.1\r\nHost: allowed.com\r\n\r\n', 'ctl-in-header'],
  ])('rejects %s', (_label, s, reason) => {
    expect(proxy.extractHttpHost(req(s))).toEqual({ status: 'invalid', reason });
  });

  it('HTAB in a header value is still accepted', () => {
    expect(proxy.extractHttpHost(req('GET / HTTP/1.1\r\nHost: allowed.com\r\nX-A: a\tb\r\n\r\n'))).toMatchObject({ status: 'ok', host: 'allowed.com' });
  });
});
