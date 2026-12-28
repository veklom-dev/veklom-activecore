/**
 * Veklom ActiveCore — Real ASD/ACSC Information Security Manual (ISM) Runtime Hardening
 *
 * Enforces software-enforceable controls from the Australian Signals Directorate (ASD)
 * Information Security Manual (v2026.09.4 OSCAL + December 2026 release):
 * - ISM-1424 / ISM-1552 / ISM-0971 / ISM-1239 / ISM-1849 / ISM-1850:
 *     Strict HTTP security headers (CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy,
 *     Permissions-Policy, COOP/CORP, no-store on API responses)
 * - ISM-0418 / ISM-1401 / ISM-1504 / ISM-1505 / ISM-1874:
 *     Fail-closed constant-time Bearer / X-ActiveCore-Token session authentication
 * - ISM-0428 / ISM-1403:
 *     Sliding-window brute-force lockout after 5 failed auth attempts per remote IP
 * - ISM-2229 (Dec 2026):
 *     Recursive secret-leakage redaction before writing to logs or audit trails
 * - ISM-2169 (Dec 2026):
 *     Explicit AI training opt-out posture header (X-AI-Training-Opt-Out: strict)
 */

import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

export interface IsmHardeningStatus {
  securityHeadersEnforced: boolean;
  cspEnforced: boolean;
  sessionAuthRequired: boolean;
  authMode: 'session-token-enforced' | 'api-key-enforced' | 'local-dev-unauthenticated';
  bruteForceLockoutEnabled: boolean;
  maxFailedAuthAttempts: number;
  lockoutWindowMs: number;
  activeLockedIps: number;
  secretRedactionEnabled: boolean;
  aiTrainingOptOutEnforced: boolean;
  boundHost: string;
  loopbackOnlyBinding: boolean;
}

const MAX_FAILED_AUTH_ATTEMPTS = 5;
const LOCKOUT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes

interface FailedAttemptRecord {
  count: number;
  firstAttemptAt: number;
  lockedUntil: number | null;
}

const failedAuthByIp = new Map<string, FailedAttemptRecord>();

const SENSITIVE_KEY_RE =
  /password|passwd|secret|token|apikey|api_key|private_key|authorization|bearer|credential|cookie|session/i;
const SECRET_VALUE_PATTERNS: RegExp[] = [
  /sk_(live|test)_[A-Za-z0-9]{12,}/g,
  /gh[pousr]_[A-Za-z0-9]{20,}/g,
  /AKIA[0-9A-Z]{16}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
];

/**
 * ISM-2229: Recursively redact secrets and credentials before writing to logs or audit trails.
 */
export function redactSecretsForLog<T>(value: T, depth = 0): T {
  if (depth > 6 || value === null || value === undefined) return value;
  if (typeof value === 'string') {
    let out: string = value;
    for (const pat of SECRET_VALUE_PATTERNS) {
      out = out.replace(pat, '[REDACTED_ISM_2229]');
    }
    return out as unknown as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactSecretsForLog(item, depth + 1)) as unknown as T;
  }
  if (typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        result[k] = '[REDACTED_ISM_2229]';
      } else {
        result[k] = redactSecretsForLog(v, depth + 1);
      }
    }
    return result as T;
  }
  return value;
}

function timingSafeTokenEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function getActiveExpectedAuthToken(): { token: string | null; mode: IsmHardeningStatus['authMode'] } {
  const sessionToken = process.env.ACTIVECORE_SESSION_TOKEN?.trim();
  if (sessionToken && sessionToken.length >= 16) {
    return { token: sessionToken, mode: 'session-token-enforced' };
  }
  const apiKey = process.env.ACTIVECORE_API_KEY?.trim();
  if (apiKey && apiKey.length >= 16) {
    return { token: apiKey, mode: 'api-key-enforced' };
  }
  return { token: null, mode: 'local-dev-unauthenticated' };
}

export function getIsmHardeningStatus(): IsmHardeningStatus {
  const { token, mode } = getActiveExpectedAuthToken();
  const now = Date.now();
  let activeLockedIps = 0;
  for (const rec of failedAuthByIp.values()) {
    if (rec.lockedUntil && rec.lockedUntil > now) activeLockedIps += 1;
  }
  const boundHost = process.env.HOST || '127.0.0.1';
  return {
    securityHeadersEnforced: true,
    cspEnforced: true,
    sessionAuthRequired: Boolean(token),
    authMode: mode,
    bruteForceLockoutEnabled: true,
    maxFailedAuthAttempts: MAX_FAILED_AUTH_ATTEMPTS,
    lockoutWindowMs: LOCKOUT_WINDOW_MS,
    activeLockedIps,
    secretRedactionEnabled: true,
    aiTrainingOptOutEnforced: true,
    boundHost,
    loopbackOnlyBinding: boundHost === '127.0.0.1' || boundHost === '::1' || boundHost === 'localhost',
  };
}

export function resetAuthLockoutState(): void {
  failedAuthByIp.clear();
}

/**
 * Express middleware applying strict ASD ISM web application security headers.
 */
export function ismSecurityHeadersMiddleware(req: Request, res: Response, next: NextFunction): void {
  const isProd = process.env.NODE_ENV === 'production';
  const scriptSrc = isProd ? "'self' 'unsafe-inline'" : "'self' 'unsafe-inline' 'unsafe-eval'";

  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      `script-src ${scriptSrc}`,
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: blob:",
      "font-src 'self' data:",
      "connect-src 'self' ws: wss:",
      "frame-ancestors 'none'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; ')
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('X-AI-Training-Opt-Out', 'strict; ism-2169');

  const proto = req.header('x-forwarded-proto')?.split(',')[0]?.trim() || req.protocol;
  if (proto === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  }

  if (req.path.startsWith('/api/')) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
  }

  next();
}

/**
 * Express middleware enforcing fail-closed session/API token auth + brute-force lockout (ISM-0428 / ISM-1403)
 * whenever ACTIVECORE_SESSION_TOKEN or ACTIVECORE_API_KEY is configured.
 */
export function ismSessionAuthMiddleware(req: Request, res: Response, next: NextFunction): void {
  const { token: expectedToken } = getActiveExpectedAuthToken();
  if (!expectedToken) {
    next();
    return;
  }

  // Allow minimal health check for Electron startup readiness probe
  if (req.method === 'GET' && (req.path === '/health' || req.path === '/api/v3/health')) {
    next();
    return;
  }

  const clientIp = req.ip || req.socket?.remoteAddress || 'unknown';
  const now = Date.now();
  const existing = failedAuthByIp.get(clientIp);
  if (existing && existing.lockedUntil && existing.lockedUntil > now) {
    const retryAfterSec = Math.max(1, Math.ceil((existing.lockedUntil - now) / 1000));
    res.setHeader('Retry-After', String(retryAfterSec));
    res.status(429).type('application/problem+json').json({
      type: 'https://api.veklom.io/errors/auth_lockout',
      title: 'Authentication Temporarily Locked (ISM-0428 / ISM-1403)',
      status: 429,
      detail: `Too many failed authentication attempts. Retry after ${retryAfterSec}s.`,
      instance: req.originalUrl,
    });
    return;
  }

  const authHeader = req.header('authorization') || '';
  const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
  const customHeader = (req.header('x-activecore-token') || '').trim();
  const provided = bearer || customHeader;

  if (provided && timingSafeTokenEquals(provided, expectedToken)) {
    failedAuthByIp.delete(clientIp);
    next();
    return;
  }

  // Record failed attempt and enforce lockout after MAX_FAILED_AUTH_ATTEMPTS
  const rec: FailedAttemptRecord =
    existing && now - existing.firstAttemptAt < LOCKOUT_WINDOW_MS
      ? existing
      : { count: 0, firstAttemptAt: now, lockedUntil: null };
  rec.count += 1;
  if (rec.count >= MAX_FAILED_AUTH_ATTEMPTS) {
    rec.lockedUntil = now + LOCKOUT_WINDOW_MS;
  }
  failedAuthByIp.set(clientIp, rec);

  res.status(401).type('application/problem+json').json({
    type: 'https://api.veklom.io/errors/unauthorized',
    title: 'Authentication Required (ASD ISM-0418 / ISM-1504)',
    status: 401,
    detail: 'A valid Bearer or X-ActiveCore-Token session credential is required.',
    instance: req.originalUrl,
  });
}
