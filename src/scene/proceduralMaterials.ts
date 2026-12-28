import * as THREE from 'three';

export interface ProceduralTextureSet {
  floorGridMap: THREE.CanvasTexture;
  contactShadowMap: THREE.CanvasTexture;
  brushedMetalMap: THREE.CanvasTexture;
  siliconDieMap: THREE.CanvasTexture;
  dispose: () => void;
}

/**
 * Generates zero-dependency procedural textures for the Veklom ActiveCore 3D spatial OS.
 * Every color map sets SRGBColorSpace and maximum anisotropy for crisp grazing angles.
 */
export function createProceduralTextures(maxAnisotropy: number): ProceduralTextureSet {
  // 1. Subtle architectural studio floor grid
  const floorCanvas = document.createElement('canvas');
  floorCanvas.width = 512;
  floorCanvas.height = 512;
  const fCtx = floorCanvas.getContext('2d')!;
  fCtx.fillStyle = '#e7edf3';
  fCtx.fillRect(0, 0, 512, 512);

  fCtx.strokeStyle = 'rgba(100, 116, 139, 0.14)';
  fCtx.lineWidth = 1;
  const step = 64;
  for (let i = 0; i <= 512; i += step) {
    fCtx.beginPath();
    fCtx.moveTo(i, 0);
    fCtx.lineTo(i, 512);
    fCtx.stroke();

    fCtx.beginPath();
    fCtx.moveTo(0, i);
    fCtx.lineTo(512, i);
    fCtx.stroke();
  }
  // Major hairline crosshairs
  fCtx.strokeStyle = 'rgba(37, 99, 235, 0.18)';
  fCtx.lineWidth = 1.5;
  fCtx.beginPath();
  fCtx.moveTo(0, 0);
  fCtx.lineTo(512, 0);
  fCtx.moveTo(0, 0);
  fCtx.lineTo(0, 512);
  fCtx.stroke();

  const floorGridMap = new THREE.CanvasTexture(floorCanvas);
  floorGridMap.wrapS = THREE.RepeatWrapping;
  floorGridMap.wrapT = THREE.RepeatWrapping;
  floorGridMap.repeat.set(16, 16);
  floorGridMap.colorSpace = THREE.SRGBColorSpace;
  floorGridMap.anisotropy = maxAnisotropy;

  // 2. Soft radial contact shadow map for grounded plinths
  const shadowCanvas = document.createElement('canvas');
  shadowCanvas.width = 256;
  shadowCanvas.height = 256;
  const sCtx = shadowCanvas.getContext('2d')!;
  const grad = sCtx.createRadialGradient(128, 128, 18, 128, 128, 124);
  grad.addColorStop(0, 'rgba(15, 23, 42, 0.42)');
  grad.addColorStop(0.55, 'rgba(15, 23, 42, 0.18)');
  grad.addColorStop(1, 'rgba(15, 23, 42, 0.0)');
  sCtx.fillStyle = grad;
  sCtx.fillRect(0, 0, 256, 256);

  const contactShadowMap = new THREE.CanvasTexture(shadowCanvas);
  contactShadowMap.colorSpace = THREE.SRGBColorSpace;

  // 3. Anodized brushed titanium / aluminum grain
  const metalCanvas = document.createElement('canvas');
  metalCanvas.width = 256;
  metalCanvas.height = 256;
  const mCtx = metalCanvas.getContext('2d')!;
  mCtx.fillStyle = '#334155';
  mCtx.fillRect(0, 0, 256, 256);
  for (let y = 0; y < 256; y++) {
    const shade = 44 + Math.floor(Math.sin(y * 1.7) * 6 + ((y * 37) % 11));
    mCtx.fillStyle = `rgb(${shade}, ${shade + 8}, ${shade + 18})`;
    mCtx.fillRect(0, y, 256, 1);
  }
  const brushedMetalMap = new THREE.CanvasTexture(metalCanvas);
  brushedMetalMap.wrapS = THREE.RepeatWrapping;
  brushedMetalMap.wrapT = THREE.RepeatWrapping;
  brushedMetalMap.colorSpace = THREE.SRGBColorSpace;
  brushedMetalMap.anisotropy = maxAnisotropy;

  // 4. Precision silicon wafer / micro-trace texture for GPU & EPYC die plates
  const dieCanvas = document.createElement('canvas');
  dieCanvas.width = 256;
  dieCanvas.height = 256;
  const dCtx = dieCanvas.getContext('2d')!;
  dCtx.fillStyle = '#0f172a';
  dCtx.fillRect(0, 0, 256, 256);
  dCtx.strokeStyle = 'rgba(56, 189, 248, 0.25)';
  dCtx.lineWidth = 1;
  for (let i = 16; i < 256; i += 16) {
    dCtx.beginPath();
    dCtx.moveTo(i, 12);
    dCtx.lineTo(i, 244);
    dCtx.stroke();
    dCtx.beginPath();
    dCtx.moveTo(12, i);
    dCtx.lineTo(244, i);
    dCtx.stroke();
  }
  dCtx.strokeStyle = 'rgba(148, 163, 184, 0.45)';
  dCtx.lineWidth = 3;
  dCtx.strokeRect(10, 10, 236, 236);

  const siliconDieMap = new THREE.CanvasTexture(dieCanvas);
  siliconDieMap.colorSpace = THREE.SRGBColorSpace;
  siliconDieMap.anisotropy = maxAnisotropy;

  return {
    floorGridMap,
    contactShadowMap,
    brushedMetalMap,
    siliconDieMap,
    dispose: () => {
      floorGridMap.dispose();
      contactShadowMap.dispose();
      brushedMetalMap.dispose();
      siliconDieMap.dispose();
    },
  };
}
