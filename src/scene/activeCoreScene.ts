import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { RectAreaLightUniformsLib } from 'three/addons/lights/RectAreaLightUniformsLib.js';
import {
  CAMERA_PRESETS,
  TONE_HEX,
  type CameraPresetId,
  type SpatialVisualCueState,
} from '../models/spatialTelemetry';
import { createProceduralTextures, type ProceduralTextureSet } from './proceduralMaterials';
import { SeasonalWinterAtmosphere } from './seasonalAtmosphere';

export type ScenePickTarget =
  | { kind: 'layer'; layerId: 'layer1' | 'layer2' | 'layer3' }
  | { kind: 'branch'; branchId: string };

export interface ScreenAnchorCoords {
  layer1: { x: number; y: number; visible: boolean };
  layer2: { x: number; y: number; visible: boolean };
  layer3: { x: number; y: number; visible: boolean };
}

export interface SceneBranchSummary {
  id: string;
  name: string;
  status: 'active' | 'hibernated';
}

export interface ActiveCoreSceneState {
  branches: SceneBranchSummary[];
  activeBranchId: string;
  cues: SpatialVisualCueState;
  showNvmlGhost: boolean;
  byocEnabled: boolean;
  explodedAmount: number; // 0 to 1
  workloadPulseSeq: number;
  workloadPulseType: 'none' | 'layer1-scalar' | 'layer1-avx512' | 'layer3-mig';
}

// Module-scoped reusable math scratch objects (zero GC in render loop)
const _vecA = new THREE.Vector3();
const _vecB = new THREE.Vector3();
const _quat = new THREE.Quaternion();
const _scale = new THREE.Vector3(1, 1, 1);
const _mat4 = new THREE.Matrix4();
const _colorTarget = new THREE.Color();
const _upAxis = new THREE.Vector3(0, 1, 0);

function detectSoftwareWebGL(): boolean {
  try {
    const gl = document.createElement('canvas').getContext('webgl2');
    if (!gl) return true;
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param));
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
  } catch {
    return true;
  }
}

function createRoundedRectShape(width: number, depth: number, radius: number): THREE.Shape {
  const hw = width / 2;
  const hd = depth / 2;
  const r = Math.min(radius, hw * 0.4, hd * 0.4);
  const shape = new THREE.Shape();
  shape.moveTo(-hw + r, -hd);
  shape.lineTo(hw - r, -hd);
  shape.quadraticCurveTo(hw, -hd, hw, -hd + r);
  shape.lineTo(hw, hd - r);
  shape.quadraticCurveTo(hw, hd, hw - r, hd);
  shape.lineTo(-hw + r, hd);
  shape.quadraticCurveTo(-hw, hd, -hw, hd - r);
  shape.lineTo(-hw, -hd + r);
  shape.quadraticCurveTo(-hw, -hd, -hw + r, -hd);
  return shape;
}

function createBeveledDeckGeometry(width: number, depth: number, height: number, radius = 0.25): THREE.ExtrudeGeometry {
  const shape = createRoundedRectShape(width, depth, radius);
  const geo = new THREE.ExtrudeGeometry(shape, {
    depth: height,
    bevelEnabled: true,
    bevelThickness: 0.05,
    bevelSize: 0.05,
    bevelSegments: 2,
    curveSegments: 10,
  });
  geo.rotateX(-Math.PI / 2);
  geo.translate(0, 0.05, 0);
  geo.computeVertexNormals();
  return geo;
}

interface BranchVisualNode {
  branchId: string;
  group: THREE.Group;
  coreMat: THREE.MeshStandardMaterial;
  ringMat: THREE.MeshStandardMaterial;
  linkMesh: THREE.Mesh;
  proxyMesh: THREE.Mesh;
  targetPos: THREE.Vector3;
  isSelected: boolean;
  isHibernated: boolean;
}

interface MigSliceVisual {
  coreMesh: THREE.Mesh;
  coreMat: THREE.MeshStandardMaterial;
  nvmlCage: THREE.LineSegments;
  baseHeight: number;
  baseY: number;
}

export class ActiveCoreSceneController {
  private container: HTMLElement;
  private isSoftwareGl: boolean;
  private renderer: THREE.WebGLRenderer;
  private scene: THREE.Scene;
  private camera: THREE.PerspectiveCamera;
  private controls: OrbitControls;
  private textures: ProceduralTextureSet;
  private envTexture: THREE.Texture | null = null;
  private seasonalAtmosphere!: SeasonalWinterAtmosphere;

  // Root groups for exploded view & choreography
  private podRoot = new THREE.Group();
  private layer1Group = new THREE.Group();
  private layer2Group = new THREE.Group();
  private layer3Group = new THREE.Group();
  private branchContainer = new THREE.Group();
  private byocRingGroup = new THREE.Group();

  // Animated handles
  private layer1Canopy!: THREE.Mesh;
  private layer1StatusMat!: THREE.MeshStandardMaterial;
  private memoryVaultFill!: THREE.Mesh;
  private memoryVaultMat!: THREE.MeshStandardMaterial;
  private layer1PulseRing!: THREE.Mesh;
  private layer1PulseMat!: THREE.MeshBasicMaterial;

  private vlinkGateMat!: THREE.MeshStandardMaterial;
  private vlinkConduitMat!: THREE.MeshStandardMaterial;
  private vlinkCurves: THREE.CatmullRomCurve3[] = [];
  private packetInstanced!: THREE.InstancedMesh;
  private packetPhases: Float32Array;
  private packetLaneIndices: Uint8Array;
  private migPulseOrb!: THREE.Mesh;
  private migPulseMat!: THREE.MeshBasicMaterial;

  private layer3StatusMat!: THREE.MeshStandardMaterial;
  private migSlices: MigSliceVisual[] = [];
  private byocShieldMat!: THREE.MeshStandardMaterial;

  private branchNodes = new Map<string, BranchVisualNode>();
  private clickableProxies: THREE.Object3D[] = [];
  private raycaster = new THREE.Raycaster();
  private pointerNdc = new THREE.Vector2();

  // State & transitions
  private state: ActiveCoreSceneState;
  private onPick: (target: ScenePickTarget) => void;
  private onHoverChange?: (label: string | null) => void;
  private onAnchorsUpdate?: (coords: ScreenAnchorCoords) => void;
  private lastAnchorSyncMs = 0;

  private cameraTransition: {
    active: boolean;
    pos: THREE.Vector3;
    target: THREE.Vector3;
  } = {
    active: false,
    pos: new THREE.Vector3(...CAMERA_PRESETS.overview.position),
    target: new THREE.Vector3(...CAMERA_PRESETS.overview.target),
  };

  private currentExploded = 0;
  private activePulseAge = 99;
  private activePulseMode: ActiveCoreSceneState['workloadPulseType'] = 'none';
  private lastPulseSeq = 0;

  private startTimeMs = 0;
  private lastFrameMs = 0;
  private frameId = 0;
  private disposed = false;
  private lastHoverCheckMs = 0;
  private pointerDownPos = { x: 0, y: 0 };
  private resizeObserver: ResizeObserver;

  constructor(
    container: HTMLElement,
    initialState: ActiveCoreSceneState,
    onPick: (target: ScenePickTarget) => void,
    onHoverChange?: (label: string | null) => void,
    onAnchorsUpdate?: (coords: ScreenAnchorCoords) => void
  ) {
    this.container = container;
    this.state = initialState;
    this.onPick = onPick;
    this.onHoverChange = onHoverChange;
    this.onAnchorsUpdate = onAnchorsUpdate;
    this.isSoftwareGl = detectSoftwareWebGL();

    const width = Math.max(container.clientWidth, 320);
    const height = Math.max(container.clientHeight, 320);

    // 1. Renderer
    this.renderer = new THREE.WebGLRenderer({
      antialias: !this.isSoftwareGl,
      powerPreference: 'high-performance',
    });
    this.renderer.outputColorSpace = THREE.SRGBColorSpace;
    this.renderer.toneMapping = THREE.ACESFilmicToneMapping;
    this.renderer.toneMappingExposure = 1.06;
    this.renderer.setPixelRatio(this.isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2));
    this.renderer.setSize(width, height);
    this.renderer.shadowMap.enabled = !this.isSoftwareGl;
    this.renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    this.renderer.domElement.style.display = 'block';
    this.renderer.domElement.style.width = '100%';
    this.renderer.domElement.style.height = '100%';
    container.appendChild(this.renderer.domElement);

    // 2. Scene & Studio Atmosphere
    this.scene = new THREE.Scene();
    this.scene.background = new THREE.Color(0xe9eff5);
    this.scene.fog = new THREE.FogExp2(0xe9eff5, 0.016);

    const pmrem = new THREE.PMREMGenerator(this.renderer);
    this.envTexture = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
    this.scene.environment = this.envTexture;
    pmrem.dispose();

    // 3. Camera & OrbitControls
    this.camera = new THREE.PerspectiveCamera(40, width / height, 0.2, 120);
    this.camera.position.set(...CAMERA_PRESETS.overview.position);

    this.controls = new OrbitControls(this.camera, this.renderer.domElement);
    this.controls.target.set(...CAMERA_PRESETS.overview.target);
    this.controls.enableDamping = !this.isSoftwareGl;
    this.controls.dampingFactor = 0.06;
    this.controls.minDistance = 6.5;
    this.controls.maxDistance = 28;
    this.controls.maxPolarAngle = Math.PI * 0.46;
    this.controls.minPolarAngle = 0.22;
    this.controls.addEventListener('start', this.handleControlsStart);
    this.controls.update();

    // 4. Textures
    const maxAniso = this.renderer.capabilities.getMaxAnisotropy();
    this.textures = createProceduralTextures(maxAniso);

    // 5. Packet buffer init
    const packetCount = 48;
    this.packetPhases = new Float32Array(packetCount);
    this.packetLaneIndices = new Uint8Array(packetCount);
    for (let i = 0; i < packetCount; i++) {
      this.packetPhases[i] = (i / packetCount) % 1;
      this.packetLaneIndices[i] = i % 4;
    }

    // 6. Build lighting, studio floor, and 3-layer hardware pod
    this.setupLighting();
    this.buildStudioFloor();
    this.scene.add(this.podRoot);
    this.buildLayer1ActiveStateCore();
    this.buildLayer2VlinkInterconnect();
    this.buildLayer3MigGpuPavilion();
    this.buildByocPerimeterRing();
    this.syncBranchNodes(initialState.branches, initialState.activeBranchId);
    this.seasonalAtmosphere = new SeasonalWinterAtmosphere(this.scene, this.layer1Group);

    // Raycaster checks only layer 1 (proxy boxes)
    this.raycaster.layers.set(1);

    // 7. Events & Resize
    this.renderer.domElement.addEventListener('pointerdown', this.handlePointerDown);
    this.renderer.domElement.addEventListener('pointerup', this.handlePointerUp);
    this.renderer.domElement.addEventListener('pointermove', this.handlePointerMove);
    this.renderer.domElement.addEventListener('webglcontextlost', this.handleContextLost);

    this.resizeObserver = new ResizeObserver(() => this.handleResize());
    this.resizeObserver.observe(container);

    if (!this.isSoftwareGl) {
      this.renderer.compile(this.scene, this.camera);
    }

    this.startTimeMs = performance.now();
    this.lastFrameMs = this.startTimeMs;
    this.tick();
  }

  private setupLighting() {
    // Warm directional key light
    const keyLight = new THREE.DirectionalLight(0xfff6eb, 2.05);
    keyLight.position.set(10, 16, 11);
    keyLight.castShadow = !this.isSoftwareGl;
    keyLight.shadow.mapSize.set(2048, 2048);
    keyLight.shadow.camera.near = 2;
    keyLight.shadow.camera.far = 42;
    keyLight.shadow.camera.left = -14;
    keyLight.shadow.camera.right = 14;
    keyLight.shadow.camera.top = 12;
    keyLight.shadow.camera.bottom = -12;
    keyLight.shadow.bias = -0.0005;
    keyLight.shadow.normalBias = 0.02;
    this.scene.add(keyLight);

    // Cool sky / platinum ground hemisphere fill
    const hemi = new THREE.HemisphereLight(0xdce9f9, 0x8fa0b5, 0.92);
    this.scene.add(hemi);

    // Cool studio rim light for metallic bevels
    const rimLight = new THREE.DirectionalLight(0xc8e0ff, 0.95);
    rimLight.position.set(-12, 9, -11);
    this.scene.add(rimLight);

    // Overhead softbox on hardware GPUs
    if (!this.isSoftwareGl) {
      RectAreaLightUniformsLib.init();
      const softbox = new THREE.RectAreaLight(0xf8fbff, 2.2, 14, 5);
      softbox.position.set(0, 9.5, 1.5);
      softbox.lookAt(0, 0, 0);
      this.scene.add(softbox);
    }
  }

  private buildStudioFloor() {
    const floorGeo = new THREE.PlaneGeometry(90, 90);
    const floorMat = new THREE.MeshStandardMaterial({
      map: this.textures.floorGridMap,
      roughness: 0.86,
      metalness: 0.06,
    });
    const floor = new THREE.Mesh(floorGeo, floorMat);
    floor.rotation.x = -Math.PI / 2;
    floor.position.y = 0;
    floor.receiveShadow = true;
    this.scene.add(floor);
  }

  private addContactShadow(parent: THREE.Group, width: number, depth: number) {
    const geo = new THREE.PlaneGeometry(width, depth);
    const mat = new THREE.MeshBasicMaterial({
      map: this.textures.contactShadowMap,
      transparent: true,
      depthWrite: false,
      opacity: 0.55,
      polygonOffset: true,
      polygonOffsetFactor: -1,
      polygonOffsetUnits: -1,
    });
    const shadow = new THREE.Mesh(geo, mat);
    shadow.rotation.x = -Math.PI / 2;
    shadow.position.y = 0.02;
    parent.add(shadow);
  }

  private addClickProxy(
    parent: THREE.Group,
    size: [number, number, number],
    pos: [number, number, number],
    pickTarget: ScenePickTarget,
    hoverLabel: string
  ): THREE.Mesh {
    const geo = new THREE.BoxGeometry(size[0], size[1], size[2]);
    const mat = new THREE.MeshBasicMaterial({ visible: false });
    const proxy = new THREE.Mesh(geo, mat);
    proxy.position.set(pos[0], pos[1], pos[2]);
    proxy.layers.set(1);
    proxy.userData.pickTarget = pickTarget;
    proxy.userData.hoverLabel = hoverLabel;
    parent.add(proxy);
    this.clickableProxies.push(proxy);
    return proxy;
  }

  private buildLayer1ActiveStateCore() {
    this.layer1Group.position.set(-4.6, 0, 0);
    this.podRoot.add(this.layer1Group);
    this.addContactShadow(this.layer1Group, 7.6, 7.6);

    const titaniumMat = new THREE.MeshStandardMaterial({
      color: 0xdbe3ec,
      roughness: 0.42,
      metalness: 0.62,
    });
    const darkAnodizedMat = new THREE.MeshStandardMaterial({
      map: this.textures.brushedMetalMap,
      color: 0x1e293b,
      roughness: 0.28,
      metalness: 0.84,
    });
    const finMat = new THREE.MeshStandardMaterial({
      color: 0x94a3b8,
      roughness: 0.22,
      metalness: 0.9,
    });
    const dieMat = new THREE.MeshStandardMaterial({
      map: this.textures.siliconDieMap,
      roughness: 0.3,
      metalness: 0.55,
    });

    // 1. Grounded beveled architectural plinth
    const plinth = new THREE.Mesh(createBeveledDeckGeometry(5.2, 5.2, 0.28, 0.35), titaniumMat);
    plinth.castShadow = true;
    plinth.receiveShadow = true;
    this.layer1Group.add(plinth);

    // 2. Dark anodized EPYC 9965 chassis base
    const chassis = new THREE.Mesh(createBeveledDeckGeometry(4.4, 4.2, 0.52, 0.22), darkAnodizedMat);
    chassis.position.y = 0.34;
    chassis.castShadow = true;
    chassis.receiveShadow = true;
    this.layer1Group.add(chassis);

    // 3. 4× Dual-Socket AMD EPYC 9965 Active-Data Blades
    const bladeGeo = new THREE.BoxGeometry(0.76, 0.54, 1.55);
    const finGeo = new THREE.BoxGeometry(0.7, 0.08, 1.48);
    const dieGeo = new THREE.BoxGeometry(0.56, 0.04, 0.56);
    for (let i = 0; i < 4; i++) {
      const bx = -1.35 + i * 0.9;
      const bladeGroup = new THREE.Group();
      bladeGroup.position.set(bx, 0.96, 1.05);

      const bladeBody = new THREE.Mesh(bladeGeo, darkAnodizedMat);
      bladeBody.position.y = 0.27;
      bladeBody.castShadow = true;
      bladeGroup.add(bladeBody);

      const topFin = new THREE.Mesh(finGeo, finMat);
      topFin.position.y = 0.58;
      bladeGroup.add(topFin);

      const diePlate = new THREE.Mesh(dieGeo, dieMat);
      diePlate.position.y = 0.63;
      bladeGroup.add(diePlate);

      this.layer1Group.add(bladeGroup);
    }

    // 4. Layer 1 status optical trim bar
    this.layer1StatusMat = new THREE.MeshStandardMaterial({
      color: TONE_HEX.nominal,
      emissive: TONE_HEX.nominal,
      emissiveIntensity: 0.9,
      roughness: 0.2,
      metalness: 0.1,
    });
    const statusStrip = new THREE.Mesh(new THREE.BoxGeometry(4.1, 0.08, 0.1), this.layer1StatusMat);
    statusStrip.position.set(0, 0.65, 2.16);
    this.layer1Group.add(statusStrip);

    // 5. Valkey 9.2 + CoW Memory Vault (Lathe collar + rising RAM core + glass housing)
    const vaultGroup = new THREE.Group();
    vaultGroup.position.set(0, 0.94, -0.82);

    const collarPoints = [
      new THREE.Vector2(0.88, 0),
      new THREE.Vector2(0.95, 0.06),
      new THREE.Vector2(0.86, 0.22),
      new THREE.Vector2(0.76, 0.24),
    ];
    const collarGeo = new THREE.LatheGeometry(collarPoints, 28);
    const collarMesh = new THREE.Mesh(collarGeo, finMat);
    collarMesh.castShadow = true;
    vaultGroup.add(collarMesh);

    this.memoryVaultMat = new THREE.MeshStandardMaterial({
      color: 0x059669,
      emissive: 0x059669,
      emissiveIntensity: 0.55,
      roughness: 0.25,
      metalness: 0.15,
    });
    const fillGeo = new THREE.CylinderGeometry(0.66, 0.66, 1.5, 24);
    fillGeo.translate(0, 0.75, 0);
    this.memoryVaultFill = new THREE.Mesh(fillGeo, this.memoryVaultMat);
    this.memoryVaultFill.position.y = 0.22;
    this.memoryVaultFill.scale.y = 0.62;
    vaultGroup.add(this.memoryVaultFill);

    const glassMat = new THREE.MeshPhysicalMaterial({
      color: 0xe2f1ff,
      roughness: 0.08,
      metalness: 0.05,
      transmission: this.isSoftwareGl ? 0 : 0.85,
      transparent: true,
      opacity: this.isSoftwareGl ? 0.28 : 0.92,
      ior: 1.48,
      thickness: 0.4,
      clearcoat: 1.0,
      depthWrite: false,
    });
    const glassCylinder = new THREE.Mesh(new THREE.CylinderGeometry(0.82, 0.82, 1.72, 28), glassMat);
    glassCylinder.position.y = 1.08;
    glassCylinder.renderOrder = 4;
    vaultGroup.add(glassCylinder);

    // Machined vault top cap (rises during exploded view)
    this.layer1Canopy = new THREE.Mesh(new THREE.CylinderGeometry(0.86, 0.84, 0.14, 28), titaniumMat);
    this.layer1Canopy.position.y = 2.02;
    this.layer1Canopy.castShadow = true;
    vaultGroup.add(this.layer1Canopy);

    this.layer1Group.add(vaultGroup);

    // 6. In-Situ ECA / SQL execution visual ring
    this.layer1PulseMat = new THREE.MeshBasicMaterial({
      color: 0x10b981,
      transparent: true,
      opacity: 0,
      side: THREE.DoubleSide,
      depthWrite: false,
    });
    const ringGeo = new THREE.RingGeometry(1.1, 1.38, 40);
    ringGeo.rotateX(-Math.PI / 2);
    this.layer1PulseRing = new THREE.Mesh(ringGeo, this.layer1PulseMat);
    this.layer1PulseRing.position.set(0, 1.05, 0.35);
    this.layer1Group.add(this.layer1PulseRing);

    // 7. Dynamic CoW branch container
    this.layer1Group.add(this.branchContainer);

    // 8. Click proxy for Layer 1
    this.addClickProxy(
      this.layer1Group,
      [5.2, 3.0, 5.2],
      [0, 1.5, 0],
      { kind: 'layer', layerId: 'layer1' },
      'Layer 1 · Branchable State Core (Per-Branch SQLite + Snapshots)'
    );
  }

  private buildLayer2VlinkInterconnect() {
    this.layer2Group.position.set(0, 0, 0);
    this.podRoot.add(this.layer2Group);
    this.addContactShadow(this.layer2Group, 4.2, 4.8);

    const bridgeDeckMat = new THREE.MeshStandardMaterial({
      color: 0xdce4ee,
      roughness: 0.45,
      metalness: 0.55,
    });
    const manifoldMat = new THREE.MeshStandardMaterial({
      map: this.textures.brushedMetalMap,
      color: 0x1e293b,
      roughness: 0.26,
      metalness: 0.88,
    });
    const copperMat = new THREE.MeshStandardMaterial({
      color: 0xc28a52,
      roughness: 0.2,
      metalness: 0.92,
    });

    // 1. Grounded bridge platform
    const bridgeDeck = new THREE.Mesh(createBeveledDeckGeometry(3.4, 3.6, 0.22, 0.24), bridgeDeckMat);
    bridgeDeck.castShadow = true;
    bridgeDeck.receiveShadow = true;
    this.layer2Group.add(bridgeDeck);

    // 2. Twin ConnectX-7 / BlueField-3 400 GbE RoCEv2 pillars
    const pillarGeo = new THREE.BoxGeometry(0.42, 1.25, 2.7);
    const portGeo = new THREE.CylinderGeometry(0.11, 0.11, 0.26, 16);
    portGeo.rotateZ(Math.PI / 2);

    [-1.15, 1.15].forEach((px) => {
      const pillar = new THREE.Mesh(pillarGeo, manifoldMat);
      pillar.position.set(px, 0.9, 0);
      pillar.castShadow = true;
      this.layer2Group.add(pillar);

      [-0.85, -0.28, 0.28, 0.85].forEach((pz) => {
        const port = new THREE.Mesh(portGeo, copperMat);
        port.position.set(px, 1.18, pz);
        this.layer2Group.add(port);
      });
    });

    // 3. Central 76 GB/s Admission Gate Optical Arch
    this.vlinkGateMat = new THREE.MeshStandardMaterial({
      color: 0x059669,
      emissive: 0x059669,
      emissiveIntensity: 0.85,
      roughness: 0.22,
      metalness: 0.65,
    });
    const gateArch = new THREE.Mesh(new THREE.TorusGeometry(1.18, 0.09, 16, 40, Math.PI), this.vlinkGateMat);
    gateArch.rotation.y = Math.PI / 2;
    gateArch.position.set(0, 0.68, 0);
    gateArch.castShadow = true;
    this.layer2Group.add(gateArch);

    // 4. 4× Curved 400 GbE RoCEv2 optical fiber tubes linking L1 <-> L2 <-> L3
    this.vlinkConduitMat = new THREE.MeshStandardMaterial({
      color: 0x2563eb,
      emissive: 0x1d4ed8,
      emissiveIntensity: 0.45,
      roughness: 0.2,
      metalness: 0.2,
      transparent: true,
      opacity: 0.72,
    });

    const laneOffsets = [-0.85, -0.28, 0.28, 0.85];
    laneOffsets.forEach((zOff, idx) => {
      const curve = new THREE.CatmullRomCurve3([
        new THREE.Vector3(-2.35, 1.12, zOff * 0.92),
        new THREE.Vector3(-1.15, 1.24 + (idx % 2) * 0.14, zOff),
        new THREE.Vector3(0, 1.38 + (idx % 2) * 0.16, zOff),
        new THREE.Vector3(1.15, 1.24 + (idx % 2) * 0.14, zOff),
        new THREE.Vector3(2.35, 1.12, zOff * 0.92),
      ]);
      this.vlinkCurves.push(curve);
      const tubeGeo = new THREE.TubeGeometry(curve, 28, 0.042, 10, false);
      const tube = new THREE.Mesh(tubeGeo, this.vlinkConduitMat);
      this.layer2Group.add(tube);
    });

    // 5. Instanced flowing LMCache / RoCEv2 light packets (aligned along fiber tangents)
    const packetGeo = new THREE.CapsuleGeometry(0.055, 0.2, 6, 10);
    const packetMat = new THREE.MeshStandardMaterial({
      color: 0x38bdf8,
      emissive: 0x2563eb,
      emissiveIntensity: 1.1,
      roughness: 0.15,
      metalness: 0.1,
    });
    this.packetInstanced = new THREE.InstancedMesh(packetGeo, packetMat, this.packetPhases.length);
    this.packetInstanced.frustumCulled = false;
    this.layer2Group.add(this.packetInstanced);

    // 6. Burst MIG dispatch orb (animates across bridge when LLM_SCORE triggers)
    this.migPulseMat = new THREE.MeshBasicMaterial({
      color: 0x2563eb,
      transparent: true,
      opacity: 0,
    });
    this.migPulseOrb = new THREE.Mesh(new THREE.SphereGeometry(0.24, 18, 18), this.migPulseMat);
    this.migPulseOrb.position.set(0, 1.45, 0);
    this.layer2Group.add(this.migPulseOrb);

    // 7. Click proxy for Layer 2
    this.addClickProxy(
      this.layer2Group,
      [3.6, 2.4, 3.6],
      [0, 1.2, 0],
      { kind: 'layer', layerId: 'layer2' },
      'Layer 2 · Control Fabric & Live Telemetry Bus'
    );
  }

  private buildLayer3MigGpuPavilion() {
    this.layer3Group.position.set(4.6, 0, 0);
    this.podRoot.add(this.layer3Group);
    this.addContactShadow(this.layer3Group, 7.6, 7.6);

    const titaniumMat = new THREE.MeshStandardMaterial({
      color: 0xdbe3ec,
      roughness: 0.42,
      metalness: 0.62,
    });
    const sledMat = new THREE.MeshStandardMaterial({
      map: this.textures.brushedMetalMap,
      color: 0x0f172a,
      roughness: 0.26,
      metalness: 0.88,
    });
    const copperPipeMat = new THREE.MeshStandardMaterial({
      color: 0xd1985c,
      roughness: 0.18,
      metalness: 0.94,
    });
    const waferDeckMat = new THREE.MeshStandardMaterial({
      map: this.textures.siliconDieMap,
      roughness: 0.32,
      metalness: 0.6,
    });

    // 1. Grounded beveled accelerator plinth
    const plinth = new THREE.Mesh(createBeveledDeckGeometry(5.2, 5.2, 0.28, 0.35), titaniumMat);
    plinth.castShadow = true;
    plinth.receiveShadow = true;
    this.layer3Group.add(plinth);

    // 2. Front Sled: 8× H100 SXM5 Base + 7× Physical 1g.10gb MIG Slices
    const h100Sled = new THREE.Mesh(createBeveledDeckGeometry(4.4, 1.85, 0.46, 0.18), sledMat);
    h100Sled.position.set(0, 0.34, 1.15);
    h100Sled.castShadow = true;
    this.layer3Group.add(h100Sled);

    const h100DieDeck = new THREE.Mesh(new THREE.BoxGeometry(4.0, 0.05, 1.45), waferDeckMat);
    h100DieDeck.position.set(0, 0.88, 1.15);
    this.layer3Group.add(h100DieDeck);

    // Precision copper NVLink manifold pipes
    const pipeGeo = new THREE.CylinderGeometry(0.05, 0.05, 4.1, 12);
    pipeGeo.rotateZ(Math.PI / 2);
    const frontPipe = new THREE.Mesh(pipeGeo, copperPipeMat);
    frontPipe.position.set(0, 0.72, 2.02);
    this.layer3Group.add(frontPipe);

    // 3. Rear Sled: 8× RTX PRO 6000 Blackwell Base + 4× Physical 1g.24gb MIG Slices
    const rtxSled = new THREE.Mesh(createBeveledDeckGeometry(4.4, 1.85, 0.46, 0.18), sledMat);
    rtxSled.position.set(0, 0.34, -1.15);
    rtxSled.castShadow = true;
    this.layer3Group.add(rtxSled);

    const rtxDieDeck = new THREE.Mesh(new THREE.BoxGeometry(4.0, 0.05, 1.45), waferDeckMat);
    rtxDieDeck.position.set(0, 0.88, -1.15);
    this.layer3Group.add(rtxDieDeck);

    // 4. Status trim bar
    this.layer3StatusMat = new THREE.MeshStandardMaterial({
      color: 0x2563eb,
      emissive: 0x2563eb,
      emissiveIntensity: 0.85,
      roughness: 0.2,
      metalness: 0.15,
    });
    const statusStrip = new THREE.Mesh(new THREE.BoxGeometry(4.1, 0.08, 0.1), this.layer3StatusMat);
    statusStrip.position.set(0, 0.62, 2.15);
    this.layer3Group.add(statusStrip);

    // 5. Build 7× H100 1g.10gb MIG slices (front row) + 4× RTX PRO 6000 1g.24gb MIG slices (back row)
    const addMigSlice = (x: number, z: number, width: number, depth: number, maxH: number, colorHex: number) => {
      const coreGeo = new THREE.BoxGeometry(width, maxH, depth);
      coreGeo.translate(0, maxH / 2, 0);
      const coreMat = new THREE.MeshStandardMaterial({
        color: colorHex,
        emissive: colorHex,
        emissiveIntensity: 0.48,
        roughness: 0.24,
        metalness: 0.32,
      });
      const coreMesh = new THREE.Mesh(coreGeo, coreMat);
      coreMesh.position.set(x, 0.92, z);
      coreMesh.castShadow = true;
      this.layer3Group.add(coreMesh);

      // Outer wireframe ghost showing Coarse NVML 98% apparent allocation vs true SM-Active core
      const cageGeo = new THREE.EdgesGeometry(new THREE.BoxGeometry(width + 0.05, maxH, depth + 0.05));
      cageGeo.translate(0, maxH / 2, 0);
      const cageMat = new THREE.LineBasicMaterial({
        color: 0xd97706,
        transparent: true,
        opacity: 0.72,
      });
      const nvmlCage = new THREE.LineSegments(cageGeo, cageMat);
      nvmlCage.position.set(x, 0.92, z);
      this.layer3Group.add(nvmlCage);

      this.migSlices.push({
        coreMesh,
        coreMat,
        nvmlCage,
        baseHeight: maxH,
        baseY: 0.92,
      });
    };

    for (let i = 0; i < 7; i++) {
      const x = -1.65 + i * 0.55;
      addMigSlice(x, 1.15, 0.4, 0.92, 1.55, 0x2563eb);
    }

    for (let i = 0; i < 4; i++) {
      const x = -1.41 + i * 0.94;
      addMigSlice(x, -1.15, 0.72, 0.96, 1.65, 0x0ea5e9);
    }

    // 6. Click proxy for Layer 3
    this.addClickProxy(
      this.layer3Group,
      [5.2, 3.0, 5.2],
      [0, 1.5, 0],
      { kind: 'layer', layerId: 'layer3' },
      'Layer 3 · Isolated Compute Runtime (Python 3.11 & Workers)'
    );
  }

  private buildByocPerimeterRing() {
    this.podRoot.add(this.byocRingGroup);

    this.byocShieldMat = new THREE.MeshStandardMaterial({
      color: 0x2563eb,
      emissive: 0x1d4ed8,
      emissiveIntensity: 0.5,
      transparent: true,
      opacity: 0.22,
      roughness: 0.15,
      metalness: 0.3,
      side: THREE.DoubleSide,
      depthWrite: false,
    });

    const perimeterRing = new THREE.Mesh(new THREE.RingGeometry(8.15, 8.32, 72), this.byocShieldMat);
    perimeterRing.rotation.x = -Math.PI / 2;
    perimeterRing.position.y = 0.04;
    this.byocRingGroup.add(perimeterRing);

    const wallBand = new THREE.Mesh(
      new THREE.CylinderGeometry(8.24, 8.24, 0.42, 72, 1, true),
      this.byocShieldMat
    );
    wallBand.position.y = 0.23;
    wallBand.renderOrder = 3;
    this.byocRingGroup.add(wallBand);

    // 8 grounded perimeter security pylons
    const pylonMat = new THREE.MeshStandardMaterial({
      color: 0x334155,
      roughness: 0.35,
      metalness: 0.85,
    });
    const pylonGeo = new THREE.BoxGeometry(0.24, 0.62, 0.24);
    for (let i = 0; i < 8; i++) {
      const ang = (i / 8) * Math.PI * 2 + Math.PI / 8;
      const pylon = new THREE.Mesh(pylonGeo, pylonMat);
      pylon.position.set(Math.cos(ang) * 8.24, 0.31, Math.sin(ang) * 8.24);
      pylon.rotation.y = -ang;
      pylon.castShadow = true;
      this.byocRingGroup.add(pylon);
    }

    this.byocRingGroup.visible = this.state.byocEnabled;
  }

  private syncBranchNodes(branches: SceneBranchSummary[], activeBranchId: string) {
    const incomingIds = new Set(branches.map((b) => b.id));

    // Remove deleted branches
    for (const [id, node] of this.branchNodes.entries()) {
      if (!incomingIds.has(id)) {
        this.branchContainer.remove(node.group);
        this.branchContainer.remove(node.linkMesh);
        this.clickableProxies = this.clickableProxies.filter((p) => p !== node.proxyMesh);
        node.coreMat.dispose();
        node.ringMat.dispose();
        node.linkMesh.geometry.dispose();
        this.branchNodes.delete(id);
      }
    }

    const total = Math.max(1, branches.length);
    const radius = 3.65;

    branches.forEach((branch, index) => {
      // Fan cleanly around the outer left/front/back arc of Layer 1 so nodes never collide with Layer 2
      const spread = Math.min(Math.PI * 1.12, Math.max(0.65, (total - 1) * 0.42));
      const angle = Math.PI - spread / 2 + (total === 1 ? 0 : (index / (total - 1)) * spread);
      const tx = Math.cos(angle) * radius;
      const tz = Math.sin(angle) * radius;
      const isSelected = branch.id === activeBranchId;
      const isHibernated = branch.status === 'hibernated';

      let visual = this.branchNodes.get(branch.id);
      if (!visual) {
        const group = new THREE.Group();
        group.position.set(tx * 0.65, 0, tz * 0.65);

        const baseMat = new THREE.MeshStandardMaterial({
          color: 0x334155,
          roughness: 0.32,
          metalness: 0.82,
        });
        const base = new THREE.Mesh(new THREE.CylinderGeometry(0.42, 0.48, 0.24, 20), baseMat);
        base.position.y = 0.12;
        base.castShadow = true;
        group.add(base);

        const coreMat = new THREE.MeshStandardMaterial({
          color: 0x2563eb,
          emissive: 0x2563eb,
          emissiveIntensity: 0.6,
          roughness: 0.22,
          metalness: 0.25,
        });
        const core = new THREE.Mesh(new THREE.CylinderGeometry(0.3, 0.3, 0.62, 20), coreMat);
        core.position.y = 0.55;
        core.castShadow = true;
        group.add(core);

        const ringMat = new THREE.MeshStandardMaterial({
          color: 0x059669,
          emissive: 0x059669,
          emissiveIntensity: 0.8,
          roughness: 0.2,
          metalness: 0.5,
        });
        const halo = new THREE.Mesh(new THREE.TorusGeometry(0.42, 0.035, 10, 24), ringMat);
        halo.rotation.x = Math.PI / 2;
        halo.position.y = 0.28;
        group.add(halo);

        const cap = new THREE.Mesh(
          new THREE.CylinderGeometry(0.34, 0.34, 0.08, 20),
          new THREE.MeshStandardMaterial({ color: 0xe2e8f0, roughness: 0.38, metalness: 0.65 })
        );
        cap.position.y = 0.9;
        group.add(cap);

        const proxyMesh = this.addClickProxy(
          group,
          [1.05, 1.3, 1.05],
          [0, 0.65, 0],
          { kind: 'branch', branchId: branch.id },
          `Branch · ${branch.name} (${branch.status})`
        );

        // Optical CoW tether connecting branch pod to Layer 1 State Core
        const curve = new THREE.CatmullRomCurve3([
          new THREE.Vector3(0, 0.42, -0.4),
          new THREE.Vector3(tx * 0.55, 0.58, tz * 0.55),
          new THREE.Vector3(tx, 0.38, tz),
        ]);
        const linkMesh = new THREE.Mesh(
          new THREE.TubeGeometry(curve, 18, 0.03, 8, false),
          new THREE.MeshStandardMaterial({
            color: 0x3b82f6,
            emissive: 0x2563eb,
            emissiveIntensity: 0.45,
            transparent: true,
            opacity: 0.72,
          })
        );

        this.branchContainer.add(linkMesh);
        this.branchContainer.add(group);

        visual = {
          branchId: branch.id,
          group,
          coreMat,
          ringMat,
          linkMesh,
          proxyMesh,
          targetPos: new THREE.Vector3(tx, 0, tz),
          isSelected,
          isHibernated,
        };
        this.branchNodes.set(branch.id, visual);
      } else {
        visual.targetPos.set(tx, 0, tz);
        visual.isSelected = isSelected;
        visual.isHibernated = isHibernated;
        visual.proxyMesh.userData.hoverLabel = `Branch · ${branch.name} (${branch.status})`;
        // Rebuild tether curve cleanly when branch count changes
        const newCurve = new THREE.CatmullRomCurve3([
          new THREE.Vector3(0, 0.42, -0.4),
          new THREE.Vector3(tx * 0.55, 0.58, tz * 0.55),
          new THREE.Vector3(tx, 0.38, tz),
        ]);
        visual.linkMesh.geometry.dispose();
        visual.linkMesh.geometry = new THREE.TubeGeometry(newCurve, 18, 0.03, 8, false);
      }
    });
  }

  public updateState(next: ActiveCoreSceneState) {
    const branchChanged =
      next.branches.length !== this.state.branches.length ||
      next.activeBranchId !== this.state.activeBranchId ||
      next.branches.some((b, i) => b.id !== this.state.branches[i]?.id || b.status !== this.state.branches[i]?.status);

    if (next.workloadPulseSeq !== this.lastPulseSeq && next.workloadPulseType !== 'none') {
      this.lastPulseSeq = next.workloadPulseSeq;
      this.activePulseAge = 0;
      this.activePulseMode = next.workloadPulseType;
    }

    this.state = next;
    this.byocRingGroup.visible = next.byocEnabled;

    if (branchChanged) {
      this.syncBranchNodes(next.branches, next.activeBranchId);
    }
  }

  public setCameraPreset(presetId: CameraPresetId) {
    const pose = CAMERA_PRESETS[presetId];
    this.cameraTransition.pos.set(...pose.position);
    this.cameraTransition.target.set(...pose.target);
    this.cameraTransition.active = true;
  }

  private handleControlsStart = () => {
    // Cancel scripted camera transition immediately so user orbit never fights
    this.cameraTransition.active = false;
  };

  private updatePointerNdc(event: PointerEvent) {
    const rect = this.renderer.domElement.getBoundingClientRect();
    this.pointerNdc.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
    this.pointerNdc.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
  }

  private handlePointerDown = (event: PointerEvent) => {
    this.pointerDownPos.x = event.clientX;
    this.pointerDownPos.y = event.clientY;
  };

  private handlePointerUp = (event: PointerEvent) => {
    const dx = event.clientX - this.pointerDownPos.x;
    const dy = event.clientY - this.pointerDownPos.y;
    if (dx * dx + dy * dy > 36) return; // drag orbit, not click

    this.updatePointerNdc(event);
    this.raycaster.setFromCamera(this.pointerNdc, this.camera);
    const hits = this.raycaster.intersectObjects(this.clickableProxies, false);
    if (hits.length > 0) {
      const target = hits[0].object.userData.pickTarget as ScenePickTarget | undefined;
      if (target) {
        this.onPick(target);
      }
    }
  };

  private handlePointerMove = (event: PointerEvent) => {
    const now = performance.now();
    if (now - this.lastHoverCheckMs < 55) return;
    this.lastHoverCheckMs = now;

    this.updatePointerNdc(event);
    this.raycaster.setFromCamera(this.pointerNdc, this.camera);
    const hits = this.raycaster.intersectObjects(this.clickableProxies, false);
    if (hits.length > 0) {
      this.renderer.domElement.style.cursor = 'pointer';
      const label = hits[0].object.userData.hoverLabel as string | undefined;
      this.onHoverChange?.(label ?? null);
    } else {
      this.renderer.domElement.style.cursor = 'grab';
      this.onHoverChange?.(null);
    }
  };

  private handleContextLost = (e: Event) => {
    e.preventDefault();
  };

  private handleResize() {
    if (this.disposed) return;
    const width = Math.max(this.container.clientWidth, 320);
    const height = Math.max(this.container.clientHeight, 320);
    this.camera.aspect = width / height;
    this.camera.updateProjectionMatrix();
    this.renderer.setSize(width, height);
  }

  private afterDraw(cb: () => void) {
    const gl = this.renderer.getContext() as WebGL2RenderingContext;
    const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
    gl.flush();
    const poll = () => {
      if (this.disposed) {
        if (sync) gl.deleteSync(sync);
        return;
      }
      const status = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
      if (status === gl.UNSIGNALED) {
        this.frameId = window.setTimeout(poll, 6);
      } else {
        if (sync) gl.deleteSync(sync);
        this.frameId = window.setTimeout(cb, 80);
      }
    };
    this.frameId = window.setTimeout(poll, 6);
  }

  private tick = () => {
    if (this.disposed) return;
    const nowMs = performance.now();
    const dt = Math.min(Math.max((nowMs - this.lastFrameMs) / 1000, 0.001), 0.08);
    this.lastFrameMs = nowMs;
    const elapsed = (nowMs - this.startTimeMs) / 1000;

    // 1. Smooth scripted camera transitions (stops cleanly upon arrival)
    if (this.cameraTransition.active) {
      this.camera.position.x = THREE.MathUtils.damp(this.camera.position.x, this.cameraTransition.pos.x, 5.5, dt);
      this.camera.position.y = THREE.MathUtils.damp(this.camera.position.y, this.cameraTransition.pos.y, 5.5, dt);
      this.camera.position.z = THREE.MathUtils.damp(this.camera.position.z, this.cameraTransition.pos.z, 5.5, dt);
      this.controls.target.x = THREE.MathUtils.damp(this.controls.target.x, this.cameraTransition.target.x, 5.5, dt);
      this.controls.target.y = THREE.MathUtils.damp(this.controls.target.y, this.cameraTransition.target.y, 5.5, dt);
      this.controls.target.z = THREE.MathUtils.damp(this.controls.target.z, this.cameraTransition.target.z, 5.5, dt);

      if (
        this.camera.position.distanceToSquared(this.cameraTransition.pos) < 0.002 &&
        this.controls.target.distanceToSquared(this.cameraTransition.target) < 0.002
      ) {
        this.camera.position.copy(this.cameraTransition.pos);
        this.controls.target.copy(this.cameraTransition.target);
        this.cameraTransition.active = false;
      }
    }

    // 2. Smooth exploded architectural view
    this.currentExploded = THREE.MathUtils.damp(this.currentExploded, this.state.explodedAmount, 6, dt);
    this.layer1Group.position.x = -4.6 - this.currentExploded * 1.85;
    this.layer3Group.position.x = 4.6 + this.currentExploded * 1.85;
    this.layer1Canopy.position.y = 2.02 + this.currentExploded * 0.95;

    // 3. Layer 1 Visual Cues (Tone + Valkey 9.2 Memory Vault Fill)
    const { cues } = this.state;
    _colorTarget.setHex(TONE_HEX[cues.layer1Tone]);
    this.layer1StatusMat.color.lerp(_colorTarget, 1 - Math.exp(-6 * dt));
    this.layer1StatusMat.emissive.lerp(_colorTarget, 1 - Math.exp(-6 * dt));
    this.memoryVaultMat.color.lerp(_colorTarget, 1 - Math.exp(-6 * dt));
    this.memoryVaultMat.emissive.lerp(_colorTarget, 1 - Math.exp(-6 * dt));
    this.memoryVaultFill.scale.y = THREE.MathUtils.damp(this.memoryVaultFill.scale.y, cues.memoryVaultFillRatio, 5, dt);

    // 4. Branch Node spring positioning & selection elevation
    for (const node of this.branchNodes.values()) {
      node.group.position.x = THREE.MathUtils.damp(node.group.position.x, node.targetPos.x, 6.5, dt);
      node.group.position.z = THREE.MathUtils.damp(node.group.position.z, node.targetPos.z, 6.5, dt);
      const liftY = node.isSelected ? 0.14 : 0;
      node.group.position.y = THREE.MathUtils.damp(node.group.position.y, liftY, 7, dt);

      const coreHex = node.isHibernated ? 0x64748b : node.isSelected ? 0x2563eb : 0x0ea5e9;
      _colorTarget.setHex(coreHex);
      node.coreMat.color.lerp(_colorTarget, 1 - Math.exp(-6 * dt));
      node.coreMat.emissive.lerp(_colorTarget, 1 - Math.exp(-6 * dt));
      node.coreMat.emissiveIntensity = node.isHibernated ? 0.12 : node.isSelected ? 0.95 : 0.45;
    }

    // 5. Layer 2 Vlink Optical Gate & Instanced Light Packets
    const l2Hex = TONE_HEX[cues.layer2Tone];
    _colorTarget.setHex(l2Hex);
    this.vlinkGateMat.color.lerp(_colorTarget, 1 - Math.exp(-7 * dt));
    this.vlinkGateMat.emissive.lerp(_colorTarget, 1 - Math.exp(-7 * dt));

    const conduitHex = cues.vlinkGateBlocked ? 0xdc2626 : 0x2563eb;
    _colorTarget.setHex(conduitHex);
    this.vlinkConduitMat.color.lerp(_colorTarget, 1 - Math.exp(-6 * dt));
    this.vlinkConduitMat.emissive.lerp(_colorTarget, 1 - Math.exp(-6 * dt));

    for (let i = 0; i < this.packetPhases.length; i++) {
      let p = this.packetPhases[i] + dt * 0.24 * cues.vlinkPacketSpeed;
      if (cues.vlinkGateBlocked && p > 0.44 && p < 0.52) {
        // Packets queue visibly at the 76 GB/s admission gate when blocked
        p = 0.44;
      } else if (p >= 1) {
        p -= 1;
      }
      this.packetPhases[i] = p;

      const curve = this.vlinkCurves[this.packetLaneIndices[i]];
      curve.getPointAt(p, _vecA);
      curve.getTangentAt(p, _vecB).normalize();
      _quat.setFromUnitVectors(_upAxis, _vecB);
      const s = cues.vlinkGateBlocked ? 0.72 : 1.0;
      _scale.set(s, s, s);
      _mat4.compose(_vecA, _quat, _scale);
      this.packetInstanced.setMatrixAt(i, _mat4);
    }
    this.packetInstanced.instanceMatrix.needsUpdate = true;

    // 6. Layer 3 MIG GPU Slice True SM-Active vs Coarse NVML Visual Cue
    const l3Hex = TONE_HEX[cues.layer3Tone];
    _colorTarget.setHex(l3Hex);
    this.layer3StatusMat.color.lerp(_colorTarget, 1 - Math.exp(-6 * dt));
    this.layer3StatusMat.emissive.lerp(_colorTarget, 1 - Math.exp(-6 * dt));

    for (let i = 0; i < this.migSlices.length; i++) {
      const slice = this.migSlices[i];
      // Subtle deterministic per-slice ripple around normalized SM-Active ratio
      const ripple = 0.92 + 0.08 * Math.sin(elapsed * 1.4 + i * 0.9);
      const targetScaleY = THREE.MathUtils.clamp(cues.smActiveRatio * ripple, 0.08, 1.0);
      slice.coreMesh.scale.y = THREE.MathUtils.damp(slice.coreMesh.scale.y, targetScaleY, 5.5, dt);
      slice.nvmlCage.visible = this.state.showNvmlGhost;
      slice.nvmlCage.scale.y = THREE.MathUtils.damp(slice.nvmlCage.scale.y, cues.nvmlApparentRatio, 5.5, dt);
    }

    // 7. Workload Execution Pulse (Instant Visual Cue: In-Situ Layer 1 vs MIG Layer 3)
    if (this.activePulseAge < 1.65) {
      this.activePulseAge += dt;
      const t = THREE.MathUtils.clamp(this.activePulseAge / 1.65, 0, 1);

      if (this.activePulseMode === 'layer1-scalar' || this.activePulseMode === 'layer1-avx512') {
        this.layer1PulseMat.color.setHex(this.activePulseMode === 'layer1-avx512' ? 0x0ea5e9 : 0x10b981);
        this.layer1PulseMat.opacity = (1 - t) * 0.85;
        const rScale = 0.8 + t * 1.6;
        this.layer1PulseRing.scale.set(rScale, 1, rScale);
        this.migPulseMat.opacity = 0;
      } else if (this.activePulseMode === 'layer3-mig') {
        this.layer1PulseMat.opacity = 0;
        const travel = Math.min(1, t * 1.35);
        this.vlinkCurves[1].getPointAt(travel, _vecA);
        this.migPulseOrb.position.copy(_vecA);
        this.migPulseMat.opacity = t < 0.85 ? 0.92 : (1 - t) * 6;
      }
    } else {
      this.layer1PulseMat.opacity = 0;
      this.migPulseMat.opacity = 0;
    }

    this.seasonalAtmosphere.update(dt, elapsed);
    this.controls.update();
    this.renderer.render(this.scene, this.camera);

    // Project 3D anchor coordinates for semantic DOM layer labels (throttled ~15Hz)
    if (this.onAnchorsUpdate && nowMs - this.lastAnchorSyncMs > 65) {
      this.lastAnchorSyncMs = nowMs;
      const w = this.container.clientWidth || 1;
      const h = this.container.clientHeight || 1;
      const projectPoint = (x: number, y: number, z: number) => {
        _vecA.set(x, y, z).project(this.camera);
        return {
          x: ((_vecA.x + 1) * 0.5) * w,
          y: (-(_vecA.y - 1) * 0.5) * h,
          visible: _vecA.z >= -1 && _vecA.z <= 1,
        };
      };
      this.onAnchorsUpdate({
        layer1: projectPoint(this.layer1Group.position.x, 3.6 + this.currentExploded * 0.8, 0),
        layer2: projectPoint(0, 2.75, 0),
        layer3: projectPoint(this.layer3Group.position.x, 3.25, 0),
      });
    }

    if (this.isSoftwareGl) {
      this.afterDraw(this.tick);
    } else {
      this.frameId = window.requestAnimationFrame(this.tick);
    }
  };

  public setSeasonalOptions(opts: { winterEnabled?: boolean; christmasHatEnabled?: boolean }) {
    this.seasonalAtmosphere?.setOptions(opts);
  }

  public getSnowDepthCm(): number {
    return this.seasonalAtmosphere?.getSnowDepthCm() ?? 0;
  }

  public dispose() {
    this.disposed = true;
    this.seasonalAtmosphere?.dispose();
    window.cancelAnimationFrame(this.frameId);
    window.clearTimeout(this.frameId);
    this.resizeObserver.disconnect();
    this.controls.removeEventListener('start', this.handleControlsStart);
    this.controls.dispose();

    const dom = this.renderer.domElement;
    dom.removeEventListener('pointerdown', this.handlePointerDown);
    dom.removeEventListener('pointerup', this.handlePointerUp);
    dom.removeEventListener('pointermove', this.handlePointerMove);
    dom.removeEventListener('webglcontextlost', this.handleContextLost);

    this.scene.traverse((obj) => {
      if ((obj as THREE.Mesh).isMesh || (obj as THREE.LineSegments).isLineSegments) {
        const mesh = obj as THREE.Mesh;
        mesh.geometry?.dispose();
        if (Array.isArray(mesh.material)) {
          mesh.material.forEach((m) => m.dispose());
        } else {
          mesh.material?.dispose();
        }
      }
    });

    this.textures.dispose();
    this.envTexture?.dispose();
    this.renderer.dispose();
    if (dom.parentNode === this.container) {
      this.container.removeChild(dom);
    }
  }
}
