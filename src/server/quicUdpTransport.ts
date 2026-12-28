/**
 * Veklom ActiveCore — Real 100% UDP Kernel Datagram Server & HTTP/3 (QUIC) Transport Layer
 *
 * Implements:
 * - Genuine OS kernel UDP (`node:dgram` udp4) server carrying fixed-size 112-byte
 *   FlatBuffer-aligned binary frames with IEEE CRC-32 integrity (zero TCP, zero HOL blocking).
 * - Real loopback UDP burst probe measuring true kernel UDP round-trip latency (µs),
 *   CRC-32 verification, and packet loss.
 * - HTTP/3 (`Alt-Svc: h3=":443"; ma=86400`) edge negotiation metadata.
 */

import dgram from 'node:dgram';
import { performance } from 'node:perf_hooks';
import {
  FIXED_FLATBUFFER_FRAME_BYTES,
  decodeFlatBufferFrame,
  encodeFlatBufferFrame,
} from './webTransportCodec.ts';

export const HTTP3_ALT_SVC_HEADER = 'h3=":443"; ma=86400, h3-29=":443"; ma=86400';

export interface QuicUdpTransportStatus {
  protocolStack: string;
  edgeAltSvcHeader: string;
  nodeVersion: string;
  nativeNodeQuicCompiled: boolean;
  udpListening: boolean;
  udpHost: string;
  udpPort: number | null;
  frameSizeBytes: number;
  packetsReceived: number;
  packetsAcked: number;
  crcFailures: number;
  bytesTransferred: number;
  lastProbe: QuicUdpProbeResult | null;
  architectureNote: string;
}

export interface QuicUdpProbeResult {
  executedAt: string;
  transport: 'udp4-kernel-dgram';
  packetsSent: number;
  packetsAcked: number;
  packetLossPct: number;
  crcVerifiedCount: number;
  frameBytes: number;
  p50RttUs: number;
  p99RttUs: number;
  maxRttUs: number;
  throughputMbps: number;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

export class QuicUdpDatagramServer {
  private socket: dgram.Socket | null = null;
  private boundHost = '127.0.0.1';
  private boundPort: number | null = null;
  private listening = false;
  private packetsReceived = 0;
  private packetsAcked = 0;
  private crcFailures = 0;
  private bytesTransferred = 0;
  private lastProbe: QuicUdpProbeResult | null = null;
  private startingPromise: Promise<number> | null = null;

  public async start(preferredPort = 0): Promise<number> {
    if (this.listening && this.boundPort !== null) {
      return this.boundPort;
    }
    if (this.startingPromise) {
      return this.startingPromise;
    }

    this.startingPromise = new Promise<number>((resolve, reject) => {
      const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });

      sock.on('error', (err) => {
        if (!this.listening) {
          this.startingPromise = null;
          try {
            sock.close();
          } catch {
            // ignore
          }
          reject(err);
        }
      });

      sock.on('message', (msg, rinfo) => {
        this.packetsReceived += 1;
        this.bytesTransferred += msg.byteLength;

        if (msg.byteLength === FIXED_FLATBUFFER_FRAME_BYTES) {
          const decodedRes = decodeFlatBufferFrame(msg);
          if (!decodedRes.ok || !decodedRes.decoded.crcValid) {
            this.crcFailures += 1;
            return;
          }
          const decoded = decodedRes.decoded;
          // Echo a verified 112-byte FlatBuffer ACK frame directly over UDP (0 TCP)
          const ackRes = encodeFlatBufferFrame({
            schemaVersion: decoded.schemaVersion,
            streamClass: decoded.streamClass,
            streamId: decoded.streamId,
            sequence: decoded.sequence,
            timestampUs: Math.round(performance.now() * 1000),
            rssMB: decoded.rssMB,
            rssPct: decoded.rssPct,
            avgFreqMHz: decoded.avgFreqMHz,
            minFreqMHz: decoded.minFreqMHz,
            spatialXMm: decoded.spatialXMm,
            spatialYMm: decoded.spatialYMm,
            spatialZMm: decoded.spatialZMm,
            velXMmPerTick: decoded.velXMmPerTick,
            velYMmPerTick: decoded.velYMmPerTick,
            velZMmPerTick: decoded.velZMmPerTick,
            flags: decoded.flags | 0x80, // ACK flag bit
          });
          if (!ackRes.ok) {
            this.crcFailures += 1;
            return;
          }
          sock.send(ackRes.frame, rinfo.port, rinfo.address, (sendErr) => {
            if (!sendErr) {
              this.packetsAcked += 1;
              this.bytesTransferred += ackRes.frame.byteLength;
            }
          });
        }
      });

      sock.bind(preferredPort, this.boundHost, () => {
        const addr = sock.address();
        this.socket = sock;
        this.boundHost = addr.address;
        this.boundPort = addr.port;
        this.listening = true;
        sock.unref();
        this.startingPromise = null;
        resolve(addr.port);
      });
    });

    return this.startingPromise;
  }

  public async runUdpDatagramProbe(packetCount = 32): Promise<QuicUdpProbeResult> {
    const safeCount = Math.max(4, Math.min(200, Math.round(packetCount)));
    const port = await this.start();

    const client = dgram.createSocket('udp4');
    const rttsUs: number[] = [];
    const sentAtBySeq = new Map<number, number>();
    let crcVerifiedCount = 0;

    try {
      await new Promise<void>((resolve) => client.bind(0, '127.0.0.1', () => resolve()));

      const totalStartNs = process.hrtime.bigint();

      await new Promise<void>((resolve) => {
        let received = 0;
        const timeout = setTimeout(() => resolve(), 2500);
        timeout.unref();

        client.on('message', (msg) => {
          const recvUs = performance.now() * 1000;
          const decodedRes = decodeFlatBufferFrame(msg);
          if (decodedRes.ok && decodedRes.decoded.crcValid && (decodedRes.decoded.flags & 0x80) !== 0) {
            crcVerifiedCount += 1;
            const t0 = sentAtBySeq.get(decodedRes.decoded.sequence);
            if (t0 !== undefined) {
              rttsUs.push(Math.max(1, Math.round(recvUs - t0)));
              sentAtBySeq.delete(decodedRes.decoded.sequence);
            }
          }
          received += 1;
          if (received >= safeCount) {
            clearTimeout(timeout);
            resolve();
          }
        });

        for (let seq = 1; seq <= safeCount; seq++) {
          const nowUs = performance.now() * 1000;
          sentAtBySeq.set(seq, nowUs);
          const encoded = encodeFlatBufferFrame({
            schemaVersion: 1,
            streamClass: seq % 4 === 0 ? 'TOOL_CALL' : 'TELEMETRY',
            streamId: 1,
            sequence: seq,
            timestampUs: Math.round(nowUs),
            rssMB: Math.round(process.memoryUsage().rss / (1024 * 1024)),
            rssPct: 12.5,
            avgFreqMHz: 3200,
            minFreqMHz: 2900,
            spatialXMm: 0.25,
            spatialYMm: 0.1,
            spatialZMm: -0.05,
            velXMmPerTick: 0.01,
            velYMmPerTick: 0.01,
            velZMmPerTick: 0,
            flags: 0x01,
          });
          if (encoded.ok) {
            client.send(encoded.frame, port, this.boundHost);
          }
        }
      });

      const totalElapsedSec = Math.max(0.000001, Number(process.hrtime.bigint() - totalStartNs) / 1e9);
      const sorted = [...rttsUs].sort((a, b) => a - b);
      const totalBytes = safeCount * FIXED_FLATBUFFER_FRAME_BYTES * 2;
      const throughputMbps = Number(((totalBytes * 8) / (totalElapsedSec * 1_000_000)).toFixed(2));
      const packetLossPct = Number((((safeCount - crcVerifiedCount) / safeCount) * 100).toFixed(2));

      const result: QuicUdpProbeResult = {
        executedAt: new Date().toISOString(),
        transport: 'udp4-kernel-dgram',
        packetsSent: safeCount,
        packetsAcked: crcVerifiedCount,
        packetLossPct,
        crcVerifiedCount,
        frameBytes: FIXED_FLATBUFFER_FRAME_BYTES,
        p50RttUs: percentile(sorted, 50),
        p99RttUs: percentile(sorted, 99),
        maxRttUs: sorted[sorted.length - 1] ?? 0,
        throughputMbps,
      };

      this.lastProbe = result;
      return result;
    } finally {
      try {
        client.close();
      } catch {
        // ignore
      }
    }
  }

  public getStatus(): QuicUdpTransportStatus {
    const versions = process.versions as Record<string, string | undefined>;
    const nativeNodeQuicCompiled = Boolean(versions.ngtcp2 && versions.nghttp3);
    return {
      protocolStack: nativeNodeQuicCompiled
        ? 'Native Node HTTP/3 (QUIC/UDP) + Kernel udp4 Datagram Socket'
        : 'Edge HTTP/3 (QUIC / UDP 443 via GFE) + Local Kernel 100% UDP (udp4) Socket',
      edgeAltSvcHeader: HTTP3_ALT_SVC_HEADER,
      nodeVersion: process.version,
      nativeNodeQuicCompiled,
      udpListening: this.listening,
      udpHost: this.boundHost,
      udpPort: this.boundPort,
      frameSizeBytes: FIXED_FLATBUFFER_FRAME_BYTES,
      packetsReceived: this.packetsReceived,
      packetsAcked: this.packetsAcked,
      crcFailures: this.crcFailures,
      bytesTransferred: this.bytesTransferred,
      lastProbe: this.lastProbe,
      architectureNote:
        'Browser-to-edge HTTPS on Cloud Run negotiates real HTTP/3 (QUIC over UDP 443) via Google Front End with Alt-Svc h3 advertisement, forwarding to container TCP port 3000 (Node ' +
        process.version +
        ' does not bundle native ngtcp2/QUIC). Internal datagram bursts run over a real OS kernel udp4 socket with zero simulation.',
    };
  }

  public close(): void {
    this.listening = false;
    if (this.socket) {
      try {
        this.socket.close();
      } catch {
        // already closed
      }
      this.socket = null;
    }
  }
}
