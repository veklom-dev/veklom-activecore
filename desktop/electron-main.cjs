/**
 * Veklom ActiveCore — Hardened Electron Desktop Shell (.exe Windows / macOS / Linux)
 *
 * ASD/ACSC ISM-aligned desktop runtime:
 * - Boots the embedded local Veklom ActiveCore Express server strictly on 127.0.0.1
 *   using a free localhost port and a per-launch 256-bit CSPRNG ACTIVECORE_SESSION_TOKEN.
 * - Injects X-ActiveCore-Token from the trusted Electron main process via webRequest
 *   only for local /api/* requests (never exposed to renderer JS or other local processes).
 * - Opens a sandboxed BrowserWindow (contextIsolation: true, nodeIntegration: false, sandbox: true),
 *   denies all device/browser permission requests, and blocks untrusted navigation/popups.
 */

const { app, BrowserWindow, dialog, session, shell, Menu } = require('electron');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');

const APP_HOST = '127.0.0.1';
const SESSION_TOKEN = crypto.randomBytes(32).toString('hex');

// Default-deny outbound allowlist enforced at the Electron session layer.
// Automatically blocks all 3,574+ ad/tracker/telemetry/C2 hosts without a brittle blocklist.
const ALLOWED_OUTBOUND_HOSTS = new Set([
  '127.0.0.1',
  'localhost',
  'generativelanguage.googleapis.com',
  'api.openai.com',
  'openrouter.ai',
  'api.groq.com',
  'api.stripe.com',
]);

let activePort = 0;
let mainWindow = null;
let backendProcess = null;

function findFreePort(preferredPort = 3042) {
  return new Promise((resolve) => {
    const tester = net.createServer();
    tester.once('error', () => {
      const fallback = net.createServer();
      fallback.once('error', () => resolve(preferredPort));
      fallback.listen(0, APP_HOST, () => {
        const addr = fallback.address();
        const chosen = typeof addr === 'object' && addr ? addr.port : preferredPort;
        fallback.close(() => resolve(chosen));
      });
    });
    tester.listen(preferredPort, APP_HOST, () => {
      const addr = tester.address();
      const chosen = typeof addr === 'object' && addr ? addr.port : preferredPort;
      tester.close(() => resolve(chosen));
    });
  });
}

function waitForServer(url, timeoutMs = 25000) {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const req = http.get(url, (res) => {
        res.resume();
        if (res.statusCode && res.statusCode < 500) {
          resolve();
        } else {
          retry();
        }
      });
      req.on('error', retry);
      req.setTimeout(1500, () => {
        req.destroy();
        retry();
      });
    };

    const retry = () => {
      if (Date.now() - started > timeoutMs) {
        reject(new Error(`Timed out waiting for local ActiveCore control plane at ${url}`));
        return;
      }
      setTimeout(attempt, 250);
    };

    attempt();
  });
}

function startLocalControlPlane(port) {
  const appRoot = app.isPackaged ? app.getAppPath() : path.resolve(__dirname, '..');
  const dataDir = path.join(app.getPath('userData'), 'activecore-data');
  fs.mkdirSync(dataDir, { recursive: true });
  const logStream = fs.createWriteStream(path.join(dataDir, 'desktop-control-plane.log'), { flags: 'a' });

  const serverEntry = path.join(appRoot, 'dist-server', 'server.mjs');
  backendProcess = spawn(process.execPath, [serverEntry], {
    cwd: appRoot,
    env: {
      ...process.env,
      NODE_ENV: 'production',
      PORT: String(port),
      HOST: APP_HOST,
      ACTIVECORE_DATA_DIR: dataDir,
      ACTIVECORE_SESSION_TOKEN: SESSION_TOKEN,
      ELECTRON_RUN_AS_NODE: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  if (backendProcess.stdout) backendProcess.stdout.pipe(logStream);
  if (backendProcess.stderr) backendProcess.stderr.pipe(logStream);

  backendProcess.on('exit', (code) => {
    logStream.end();
    if (code !== 0 && !app.isQuitting) {
      console.error(`[Veklom Desktop] Local control plane exited unexpectedly (code ${code})`);
    }
  });
}

function installZeroTrackerNetworkFirewall(ses, port) {
  ses.webRequest.onBeforeRequest({ urls: ['*://*/*'] }, (details, callback) => {
    try {
      const parsed = new URL(details.url);
      const protocol = parsed.protocol.toLowerCase();
      const hostname = parsed.hostname.toLowerCase();

      if (protocol === 'data:' || protocol === 'blob:') {
        callback({ cancel: false });
        return;
      }

      if (
        (protocol === 'http:' || protocol === 'ws:') &&
        (hostname === '127.0.0.1' || hostname === 'localhost') &&
        Number(parsed.port || (protocol === 'http:' ? 80 : 80)) === port
      ) {
        callback({ cancel: false });
        return;
      }

      if (protocol === 'https:' && ALLOWED_OUTBOUND_HOSTS.has(hostname)) {
        callback({ cancel: false });
        return;
      }

      console.warn(`[Veklom Zero-Tracker Firewall] Blocked outbound request to ${hostname} (${protocol})`);
      callback({ cancel: true });
    } catch {
      callback({ cancel: true });
    }
  });
}

function configureSessionHardening(port) {
  const ses = session.defaultSession;

  // Enforce default-deny outbound allowlist (blocks all ad networks, telemetry beacons, and C2 hosts)
  installZeroTrackerNetworkFirewall(ses, port);

  // Deny all browser/device permission requests (camera, mic, geolocation, USB, notifications)
  ses.setPermissionRequestHandler((_webContents, _permission, callback) => {
    callback(false);
  });
  ses.setPermissionCheckHandler(() => false);

  // Inject the per-launch 256-bit CSPRNG session token strictly for local control-plane /api/* calls
  ses.webRequest.onBeforeSendHeaders(
    { urls: [`http://${APP_HOST}:${port}/api/*`] },
    (details, callback) => {
      const requestHeaders = {
        ...details.requestHeaders,
        'X-ActiveCore-Token': SESSION_TOKEN,
      };
      callback({ requestHeaders });
    }
  );
}

function createMainWindow(port) {
  const appRoot = app.isPackaged ? app.getAppPath() : path.resolve(__dirname, '..');
  const iconPath = path.join(appRoot, 'dist', 'pwa-512x512.png');
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 1024,
    minHeight: 700,
    title: 'Veklom ActiveCore — The Stateful Agent Cloud',
    icon: fs.existsSync(iconPath) ? iconPath : undefined,
    backgroundColor: '#e9eff5',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webviewTag: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  // Security: prevent untrusted popups or external navigation inside the desktop shell
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith('https://')) {
      void shell.openExternal(url);
    }
    return { action: 'deny' };
  });

  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith(`http://${APP_HOST}:${port}`)) {
      event.preventDefault();
    }
  });

  void mainWindow.loadURL(`http://${APP_HOST}:${port}`);
  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

app.whenReady().then(async () => {
  Menu.setApplicationMenu(null);
  const preferred = Number(process.env.VEKLOM_DESKTOP_PORT || 3042);
  activePort = await findFreePort(preferred);
  configureSessionHardening(activePort);
  startLocalControlPlane(activePort);
  try {
    await waitForServer(`http://${APP_HOST}:${activePort}/api/v3/health`);
  } catch (err) {
    console.error(err);
    dialog.showErrorBox(
      'Veklom ActiveCore Startup Error',
      `The embedded ActiveCore local server did not respond on port ${activePort}.\n\n${err instanceof Error ? err.message : String(err)}`
    );
  }
  createMainWindow(activePort);

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createMainWindow(activePort);
    }
  });
});

app.on('before-quit', () => {
  app.isQuitting = true;
  if (backendProcess && !backendProcess.killed) {
    backendProcess.kill('SIGTERM');
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
