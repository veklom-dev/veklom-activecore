import { useEffect, useRef, useState } from 'react';
import { Activity, Gift, Snowflake } from 'lucide-react';
import {
  ActiveCoreSceneController,
  type ActiveCoreSceneState,
  type ScenePickTarget,
  type ScreenAnchorCoords,
} from '../../scene/activeCoreScene';
import { isChristmasDay, isDecemberSeason } from '../../scene/seasonalAtmosphere';
import type { CameraPresetId, SpatialSignalTone } from '../../models/spatialTelemetry';
import { HolidayGiftModal } from './HolidayGiftModal';
import { SwarmSparklineHud } from './SwarmSparklineHud';

interface SpatialViewportProps {
  sceneState: ActiveCoreSceneState;
  cameraPreset: CameraPresetId;
  cameraPresetSeq: number;
  branchDiskKB: number;
  totalRuns: number;
  cpuUtilPct: number;
  rssPct: number;
  avx512Downclocking: boolean;
  onPickObject: (target: ScenePickTarget) => void;
}

const TONE_DOT: Record<SpatialSignalTone, string> = {
  nominal: 'bg-emerald-600',
  warning: 'bg-amber-600',
  critical: 'bg-red-600',
};

export function SpatialViewport({
  sceneState,
  cameraPreset,
  cameraPresetSeq,
  branchDiskKB,
  totalRuns,
  cpuUtilPct,
  rssPct,
  avx512Downclocking,
  onPickObject,
}: SpatialViewportProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const controllerRef = useRef<ActiveCoreSceneController | null>(null);
  const onPickRef = useRef(onPickObject);
  const initialStateRef = useRef(sceneState);
  const [hoverLabel, setHoverLabel] = useState<string | null>(null);
  const [anchors, setAnchors] = useState<ScreenAnchorCoords | null>(null);
  const [webglError, setWebglError] = useState<string | null>(null);
  const [showSparklineHud, setShowSparklineHud] = useState(false);

  // Permanent recurring December 3D winter atmosphere & Christmas Day (Dec 25) Special
  const inDecember = isDecemberSeason();
  const onChristmasDay = isChristmasDay();
  const [winterEnabled, setWinterEnabled] = useState<boolean>(() => isDecemberSeason());
  const [christmasHatPreview, setChristmasHatPreview] = useState<boolean>(() => isChristmasDay());
  const [snowDepthCm, setSnowDepthCm] = useState<number>(0.8);
  const [showGiftModal, setShowGiftModal] = useState<boolean>(() => {
    if (!isChristmasDay()) return false;
    try {
      return localStorage.getItem('veklom_activecore_holiday_seen_2026') !== 'true';
    } catch {
      return true;
    }
  });

  onPickRef.current = onPickObject;

  useEffect(() => {
    const el = mountRef.current;
    if (!el) return;

    try {
      const controller = new ActiveCoreSceneController(
        el,
        initialStateRef.current,
        (target) => onPickRef.current(target),
        (label) => setHoverLabel(label),
        (coords) => setAnchors(coords)
      );
      controllerRef.current = controller;
      return () => {
        controller.dispose();
        controllerRef.current = null;
      };
    } catch (err) {
      setWebglError(
        err instanceof Error ? err.message : 'WebGL2 acceleration is unavailable in this browser.'
      );
      return undefined;
    }
  }, []);

  useEffect(() => {
    controllerRef.current?.updateState(sceneState);
  }, [sceneState]);

  useEffect(() => {
    if (cameraPresetSeq === 0) return;
    controllerRef.current?.setCameraPreset(cameraPreset);
  }, [cameraPreset, cameraPresetSeq]);

  useEffect(() => {
    controllerRef.current?.setSeasonalOptions({
      winterEnabled,
      christmasHatEnabled: christmasHatPreview,
    });
  }, [winterEnabled, christmasHatPreview]);

  useEffect(() => {
    if (!winterEnabled) return;
    const timer = window.setInterval(() => {
      const depth = controllerRef.current?.getSnowDepthCm();
      if (typeof depth === 'number' && depth > 0) {
        setSnowDepthCm(depth);
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [winterEnabled]);

  const { cues, branches } = sceneState;

  return (
    <div className="relative h-full w-full overflow-hidden bg-[#e9eff5]">
      <div
        ref={mountRef}
        className="h-full w-full"
        aria-label="Veklom ActiveCore 3D Spatial Pod Viewport"
      />

      {/* Projected 3D Spatial Layer Anchors displaying 100% real server metrics */}
      {anchors && !webglError && (
        <div className="pointer-events-none absolute inset-0 overflow-hidden">
          {anchors.layer1.visible && (
            <button
              type="button"
              onClick={() => onPickObject({ kind: 'layer', layerId: 'layer1' })}
              style={{
                transform: `translate(${Math.round(anchors.layer1.x)}px, ${Math.round(anchors.layer1.y)}px) translate(-50%, -100%)`,
              }}
              className="pointer-events-auto absolute top-0 left-0 flex items-center gap-2 rounded-md border border-slate-300/90 bg-white/92 px-2.5 py-1 text-[11px] font-medium text-slate-800 shadow-xs hover:border-blue-500 hover:text-blue-700"
            >
              <span className={`h-2 w-2 rounded-xs ${TONE_DOT[cues.layer1Tone]}`} aria-hidden="true" />
              <span>L1 State Core</span>
              <span className="font-mono text-[10px] text-slate-500 tabular-nums">
                {branches.length} br · {branchDiskKB.toFixed(0)} KB
              </span>
            </button>
          )}

          {anchors.layer2.visible && (
            <button
              type="button"
              onClick={() => onPickObject({ kind: 'layer', layerId: 'layer2' })}
              style={{
                transform: `translate(${Math.round(anchors.layer2.x)}px, ${Math.round(anchors.layer2.y)}px) translate(-50%, -100%)`,
              }}
              className="pointer-events-auto absolute top-0 left-0 flex items-center gap-2 rounded-md border border-slate-300/90 bg-white/92 px-2.5 py-1 text-[11px] font-medium text-slate-800 shadow-xs hover:border-blue-500 hover:text-blue-700"
            >
              <span className={`h-2 w-2 rounded-xs ${TONE_DOT[cues.layer2Tone]}`} aria-hidden="true" />
              <span>L2 Control Fabric</span>
              <span className="font-mono text-[10px] text-slate-500 tabular-nums">
                {totalRuns} runs
              </span>
            </button>
          )}

          {anchors.layer3.visible && (
            <button
              type="button"
              onClick={() => onPickObject({ kind: 'layer', layerId: 'layer3' })}
              style={{
                transform: `translate(${Math.round(anchors.layer3.x)}px, ${Math.round(anchors.layer3.y)}px) translate(-50%, -100%)`,
              }}
              className="pointer-events-auto absolute top-0 left-0 flex items-center gap-2 rounded-md border border-slate-300/90 bg-white/92 px-2.5 py-1 text-[11px] font-medium text-slate-800 shadow-xs hover:border-blue-500 hover:text-blue-700"
            >
              <span className={`h-2 w-2 rounded-xs ${TONE_DOT[cues.layer3Tone]}`} aria-hidden="true" />
              <span>L3 Compute Runtime</span>
              <span className="font-mono text-[10px] text-blue-700 tabular-nums">
                {cpuUtilPct.toFixed(1)}% CPU
              </span>
            </button>
          )}
        </div>
      )}

      {webglError && (
        <div className="absolute inset-0 flex items-center justify-center bg-[#e9eff5] p-6">
          <div className="max-w-md rounded-lg border border-slate-300 bg-white p-6 text-center shadow-sm">
            <h2 className="font-display text-base font-semibold text-slate-900">
              3D Viewport Paused
            </h2>
            <p className="mt-2 text-sm text-slate-600">{webglError}</p>
            <p className="mt-2 text-xs text-slate-500">
              All ActiveCore taskbar controls below remain operational.
            </p>
          </div>
        </div>
      )}

      {hoverLabel && (
        <div className="pointer-events-none absolute top-16 left-1/2 -translate-x-1/2 rounded-md border border-slate-300/90 bg-white/95 px-3 py-1.5 text-xs font-medium text-slate-800 shadow-xs">
          {hoverLabel}
        </div>
      )}

      {/* Recurring December Winter Atmosphere & Christmas Day Controls (3D Viewport Only) */}
      {inDecember && !webglError && (
        <div className="pointer-events-auto absolute top-14 left-4 z-20 inline-flex items-center gap-1 rounded-md border border-slate-300/90 bg-white/92 px-2 py-1 text-[11px] font-medium text-slate-800 shadow-xs backdrop-blur-md">
          <button
            type="button"
            onClick={() => setWinterEnabled((v) => !v)}
            title="Toggle December 3D snow & frost atmosphere"
            className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 transition ${
              winterEnabled ? 'bg-sky-50 text-sky-800' : 'text-slate-500 hover:text-slate-800'
            }`}
          >
            <Snowflake className="h-3 w-3 text-sky-600" aria-hidden="true" />
            <span className="font-mono text-[10px] tabular-nums">
              {winterEnabled ? `${snowDepthCm.toFixed(1)}cm` : 'Off'}
            </span>
          </button>
          {onChristmasDay && (
            <>
              <span className="text-slate-300" aria-hidden="true">|</span>
              <button
                type="button"
                onClick={() => {
                  setWinterEnabled(true);
                  setChristmasHatPreview((v) => !v);
                }}
                title="Toggle Christmas Day (Dec 25) 3D Santa Hat on the Sovereign Pod"
                className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] transition ${
                  christmasHatPreview ? 'bg-red-50 font-semibold text-red-700' : 'text-slate-700 hover:bg-slate-100'
                }`}
              >
                <span>🎅 Dec 25</span>
              </button>
              <span className="text-slate-300" aria-hidden="true">|</span>
              <button
                type="button"
                onClick={() => setShowGiftModal(true)}
                title="Open VEKLOM Christmas Day Community Pledge & Sovereign Starter Gift Pack"
                className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-emerald-800 hover:bg-emerald-50"
              >
                <Gift className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                <span>Gift</span>
              </button>
            </>
          )}
        </div>
      )}

      {showGiftModal && (
        <HolidayGiftModal
          onClose={() => {
            try {
              localStorage.setItem('veklom_activecore_holiday_seen_2026', 'true');
            } catch {
              // ignore
            }
            setShowGiftModal(false);
          }}
        />
      )}

      {/* Compact toggle for Hybrid 3D-Spatial / 2D-Telemetry 50-Agent Sparkline Grid (closed by default) */}
      {!showSparklineHud ? (
        <button
          type="button"
          onClick={() => setShowSparklineHud(true)}
          className="pointer-events-auto absolute top-14 right-4 z-20 inline-flex items-center gap-1.5 rounded-md border border-slate-300/90 bg-white/92 px-2.5 py-1.5 text-[11px] font-medium text-slate-800 shadow-xs backdrop-blur-md hover:border-blue-500 hover:text-blue-700"
        >
          <Activity className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
          50-Agent 2D Grid
        </button>
      ) : (
        <SwarmSparklineHud
          cpuUtilPct={cpuUtilPct}
          rssPct={rssPct}
          branchCount={branches.length}
          totalRuns={totalRuns}
          avx512Downclocking={avx512Downclocking}
          onClose={() => setShowSparklineHud(false)}
        />
      )}
    </div>
  );
}
