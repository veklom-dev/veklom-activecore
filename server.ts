/**
 * Veklom ActiveCore — Full-Stack Enterprise Server (Express + Vite Middleware)
 *
 * Serves:
 * - /api/v3/* (SQLite WAL persistent control plane, billing, MCP JSON-RPC 2.0, SSE telemetry)
 * - Vite SPA dev middleware in development, static dist/ bundle in production
 * - Listens strictly on port 3000 (0.0.0.0)
 */

import 'dotenv/config';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type Express } from 'express';
import { HTTP3_ALT_SVC_HEADER } from './src/server/quicUdpTransport.ts';
import {
  ismSecurityHeadersMiddleware,
  ismSessionAuthMiddleware,
} from './src/server/ismHardeningMiddleware.ts';
import { ActiveCoreStore } from './src/server/store.ts';
import { createV3Router } from './src/server/v3Router.ts';

export function createApiApp(options?: { dataDir?: string }): { app: Express; store: ActiveCoreStore } {
  const store = new ActiveCoreStore(options?.dataDir);
  const app = express();

  app.disable('x-powered-by');
  app.use(ismSecurityHeadersMiddleware);
  app.use((_req, res, next) => {
    res.setHeader('Alt-Svc', HTTP3_ALT_SVC_HEADER);
    next();
  });
  app.use(express.json({ limit: '256kb' }));

  // Mount robust v3 API family (protected by fail-closed ISM session/API token auth when configured)
  app.use('/api/v3', ismSessionAuthMiddleware, createV3Router(store));

  // Catch-all for unknown /api/* routes so they return clean JSON instead of HTML
  app.use('/api', (req, res) => {
    res.status(404).type('application/problem+json').json({
      type: 'https://api.veklom.io/errors/route_not_found',
      title: 'API Route Not Found',
      status: 404,
      detail: `Use the /api/v3 prefix (e.g. GET /api/v3/health or GET /api/v3/openapi.json).`,
      instance: req.originalUrl,
    });
  });

  // Malformed JSON error handler
  app.use((err: unknown, req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (err instanceof SyntaxError && 'status' in err && (err as { status?: number }).status === 400) {
      return res.status(400).type('application/problem+json').json({
        type: 'https://api.veklom.io/errors/invalid_json',
        title: 'Invalid JSON Payload',
        status: 400,
        detail: 'Request body could not be parsed as valid JSON.',
        instance: req.originalUrl,
      });
    }
    return next(err);
  });

  return { app, store };
}

async function startServer() {
  const port = Number(process.env.PORT || 3000);
  const isProd = process.env.NODE_ENV === 'production';
  const { app, store } = createApiApp();
  const server = http.createServer(app);

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: {
          server,
        },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.resolve(distDir, 'index.html'));
      });
    }
  }

  const bindHost = process.env.HOST || '127.0.0.1';
  server.listen(port, bindHost, () => {
    console.log(`[ActiveCore v3] Control plane & 3D OS running on http://${bindHost}:${port} (db: ${store.dbPath})`);
  });

  const shutdown = () => {
    server.close(() => {
      store.close();
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  startServer().catch((err) => {
    console.error('[ActiveCore v3] Fatal startup error:', err);
    process.exit(1);
  });
}
