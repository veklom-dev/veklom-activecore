/**
 * Veklom ActiveCore — Hardened Electron Preload Script
 * Exposes read-only desktop runtime metadata only (zero raw Node or fs exposure).
 */
const { contextBridge } = require('electron');

contextBridge.exposeInMainWorld('veklomDesktop', Object.freeze({
  isDesktopApp: true,
  platform: process.platform,
  arch: process.arch,
  versions: Object.freeze({
    electron: process.versions.electron,
    chrome: process.versions.chrome,
    node: process.versions.node,
  }),
}));
