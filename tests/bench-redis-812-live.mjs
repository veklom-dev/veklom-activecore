/**
 * Real Live Head-to-Head Benchmark: Redis 8.12.1 Lua EVALSHA (127.0.0.1:6379)
 * Uses raw TCP RESP2 protocol (zero external deps) to measure exact p50 / p95 / p99 / max latency
 * and throughput on the exact atomic lock Lua script.
 */
import net from 'node:net';

const LUA_LOCK_SCRIPT = `
if redis.call('exists', KEYS[1]) == 0 then
  redis.call('set', KEYS[1], ARGV[1])
  redis.call('pexpire', KEYS[1], ARGV[2])
  return 1
elseif redis.call('get', KEYS[1]) == ARGV[1] then
  redis.call('pexpire', KEYS[1], ARGV[2])
  return 1
else
  return 0
end
`;

function encodeResp(args) {
  let out = `*${args.length}\r\n`;
  for (const a of args) {
    const s = String(a);
    out += `$${Buffer.byteLength(s)}\r\n${s}\r\n`;
  }
  return out;
}

class SimpleRedisClient {
  constructor(port = 6379, host = '127.0.0.1') {
    this.port = port;
    this.host = host;
    this.socket = null;
    this.buf = '';
    this.waiter = null;
  }
  connect() {
    return new Promise((resolve, reject) => {
      this.socket = net.createConnection({ port: this.port, host: this.host }, () => {
        this.socket.setNoDelay(true);
        resolve();
      });
      this.socket.on('error', reject);
      this.socket.on('data', (chunk) => {
        this.buf += chunk.toString('utf8');
        this.tryResolve();
      });
    });
  }
  tryResolve() {
    if (!this.waiter) return;
    const idx = this.buf.indexOf('\r\n');
    if (idx === -1) return;
    const line = this.buf.slice(0, idx);
    if (line.startsWith('$')) {
      const len = Number(line.slice(1));
      if (len === -1) {
        this.buf = this.buf.slice(idx + 2);
        const w = this.waiter; this.waiter = null; w(null);
        return;
      }
      const total = idx + 2 + len + 2;
      if (this.buf.length < total) return;
      const val = this.buf.slice(idx + 2, idx + 2 + len);
      this.buf = this.buf.slice(total);
      const w = this.waiter; this.waiter = null; w(val);
    } else {
      this.buf = this.buf.slice(idx + 2);
      const w = this.waiter; this.waiter = null; w(line);
    }
  }
  cmd(...args) {
    return new Promise((resolve) => {
      this.waiter = resolve;
      this.socket.write(encodeResp(args));
      this.tryResolve();
    });
  }
  close() {
    this.socket?.end();
  }
}

const N = 2000;
const client = new SimpleRedisClient(6379, '127.0.0.1');
await client.connect();
const pong = await client.cmd('PING');
const sha = await client.cmd('SCRIPT', 'LOAD', LUA_LOCK_SCRIPT);

// Warmup 50
for (let i = 0; i < 50; i++) {
  await client.cmd('EVALSHA', sha, '1', 'veklom:bench:lock', 'client:tx_bench', '5000');
}

const latenciesUs = [];
const tStart = process.hrtime.bigint();
for (let i = 0; i < N; i++) {
  const t0 = process.hrtime.bigint();
  await client.cmd('EVALSHA', sha, '1', 'veklom:bench:lock', 'client:tx_bench', '5000');
  const dtUs = Number(process.hrtime.bigint() - t0) / 1000;
  latenciesUs.push(dtUs);
}
const totalSec = Number(process.hrtime.bigint() - tStart) / 1e9;
await client.cmd('DEL', 'veklom:bench:lock');
client.close();

latenciesUs.sort((a, b) => a - b);
const pct = (p) => latenciesUs[Math.min(N - 1, Math.floor(N * p))];
console.log(
  JSON.stringify(
    {
      redisPing: pong,
      evalSha: sha,
      iterations: N,
      p50Us: Number(pct(0.5).toFixed(2)),
      p95Us: Number(pct(0.95).toFixed(2)),
      p99Us: Number(pct(0.99).toFixed(2)),
      maxUs: Number(latenciesUs[N - 1].toFixed(2)),
      throughputOpsPerSec: Math.round(N / totalSec),
    },
    null,
    2
  )
);
