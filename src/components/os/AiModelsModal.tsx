import { useEffect, useState } from 'react';
import { Check, Cpu, ExternalLink, KeyRound, RefreshCw, Sparkles, X, Zap } from 'lucide-react';

type AiProviderPresetId =
  | 'ollama'
  | 'gemini_free'
  | 'openai_codex'
  | 'openrouter_free'
  | 'groq_free'
  | 'custom_openai';

interface AiProviderPreset {
  id: AiProviderPresetId;
  name: string;
  badge: string;
  description: string;
  baseUrl: string;
  requiresKey: boolean;
  keyUrl?: string;
  recommendedModels: string[];
  defaultModel: string;
}

interface AiConfigPayload {
  activePreset: AiProviderPresetId;
  baseUrl: string;
  model: string;
  hasKeyForActive: boolean;
  configuredKeys: Record<AiProviderPresetId, boolean>;
  presets: AiProviderPreset[];
  ollama: {
    running: boolean;
    endpoint: string;
    models: string[];
    error?: string;
  };
}

interface AiModelsModalProps {
  onClose: () => void;
}

export function AiModelsModal({ onClose }: AiModelsModalProps) {
  const [config, setConfig] = useState<AiConfigPayload | null>(null);
  const [selectedPreset, setSelectedPreset] = useState<AiProviderPresetId>('ollama');
  const [baseUrl, setBaseUrl] = useState('http://127.0.0.1:11434/v1');
  const [model, setModel] = useState('llama3.2');
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [savedBanner, setSavedBanner] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{
    ok: boolean;
    latencyMs?: number;
    reply?: string;
    error?: string;
  } | null>(null);

  async function loadConfig() {
    try {
      const res = await fetch('/api/v3/ai/config');
      const json = (await res.json()) as AiConfigPayload & { data?: AiConfigPayload };
      const payload = json.data ?? json;
      if (payload && Array.isArray(payload.presets)) {
        setConfig(payload);
        setSelectedPreset(payload.activePreset);
        setBaseUrl(payload.baseUrl);
        if (payload.activePreset === 'ollama' && payload.ollama?.models?.length && !payload.ollama.models.includes(payload.model)) {
          setModel(payload.ollama.models[0]);
        } else {
          setModel(payload.model);
        }
      }
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    void loadConfig();
  }, []);

  const currentPresetMeta = config?.presets.find((p) => p.id === selectedPreset);

  function handleSelectPreset(preset: AiProviderPreset) {
    setSelectedPreset(preset.id);
    setBaseUrl(preset.baseUrl);
    if (preset.id === 'ollama' && config?.ollama.models.length) {
      setModel(config.ollama.models[0]);
    } else {
      setModel(preset.defaultModel);
    }
    setApiKeyInput('');
    setSavedBanner(null);
    setTestResult(null);
  }

  async function handleSave() {
    setSaving(true);
    setSavedBanner(null);
    try {
      const res = await fetch('/api/v3/ai/config', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          activePreset: selectedPreset,
          baseUrl,
          model,
          apiKey: apiKeyInput.trim() || undefined,
        }),
      });
      const json = (await res.json()) as AiConfigPayload & { data?: AiConfigPayload };
      const payload = json.data ?? json;
      if (payload && Array.isArray(payload.presets)) {
        setConfig(payload);
        setApiKeyInput('');
        setSavedBanner(`Active: ${currentPresetMeta?.name ?? selectedPreset} (${payload.model})`);
      }
    } finally {
      setSaving(false);
    }
  }

  async function handleTest() {
    setTesting(true);
    setTestResult(null);
    try {
      await handleSave();
      const res = await fetch('/api/v3/ai/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      const json = (await res.json()) as {
        ok?: boolean;
        latencyMs?: number;
        reply?: string;
        error?: string;
        data?: { ok: boolean; latencyMs?: number; reply?: string; error?: string };
      };
      const result = json.data ?? (typeof json.ok === 'boolean' ? (json as { ok: boolean; latencyMs?: number; reply?: string; error?: string }) : null);
      if (result) {
        setTestResult(result);
      }
    } catch (err) {
      setTestResult({ ok: false, error: err instanceof Error ? err.message : String(err) });
    } finally {
      setTesting(false);
    }
  }

  const quickModels =
    selectedPreset === 'ollama' && config?.ollama.models.length
      ? config.ollama.models
      : currentPresetMeta?.recommendedModels ?? [];

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/55 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label="AI Models & Bring Your Own Keys"
    >
      <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-xl border border-slate-300 bg-white p-5 shadow-2xl space-y-4">
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-slate-200 pb-3">
          <div className="flex items-start gap-3">
            <img
              src="/veklom-icon.png"
              alt="VEKLOM ActiveCore"
              className="h-10 w-10 shrink-0 rounded-lg object-cover border border-slate-800 bg-slate-950"
            />
            <div>
              <div className="inline-flex items-center gap-1.5 rounded-full bg-blue-50 border border-blue-200 px-2 py-0.5 text-[10px] font-semibold text-blue-800">
                <Sparkles className="h-3 w-3" aria-hidden="true" />
                100% OpenAI-Compatible · Ollama Instant + BYOK
              </div>
              <h2 className="text-base font-semibold text-slate-900 mt-0.5">
                AI Models &amp; Bring Your Own Keys
              </h2>
              <p className="text-xs text-slate-600">
                Run locally for free with Ollama out-of-the-box, or click any Free-Tier / Codex preset and paste your own key.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close AI Models modal"
            className="rounded-md border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* 1-Click Provider Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
          {(config?.presets ?? []).map((preset) => {
            const active = selectedPreset === preset.id;
            const hasKey = config?.configuredKeys?.[preset.id];
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => handleSelectPreset(preset)}
                className={`text-left rounded-lg border p-3 transition-all ${
                  active
                    ? 'border-blue-600 bg-blue-50/70 ring-1 ring-blue-600'
                    : 'border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900">{preset.name}</span>
                  <span className="rounded-full bg-slate-900 px-1.5 py-0.5 text-[9px] font-semibold text-white">
                    {preset.badge}
                  </span>
                </div>
                <p className="text-[11px] text-slate-600 mt-1 leading-snug">{preset.description}</p>
                <div className="mt-1.5 flex items-center gap-2 text-[10px]">
                  {preset.id === 'ollama' ? (
                    <span
                      className={
                        config?.ollama.running
                          ? 'text-emerald-700 font-semibold'
                          : 'text-amber-700 font-medium'
                      }
                    >
                      {config?.ollama.running
                        ? `● Ollama Online (${config.ollama.models.length} local models)`
                        : '○ Start Ollama for instant local inference'}
                    </span>
                  ) : hasKey ? (
                    <span className="text-emerald-700 font-semibold">● Local Key Saved</span>
                  ) : (
                    <span className="text-slate-500">Paste key below</span>
                  )}
                </div>
              </button>
            );
          })}
        </div>

        {/* Simple Config Box */}
        <div className="rounded-lg border border-slate-200 bg-slate-50/80 p-3.5 space-y-3">
          {/* Quick-Pick Model Pills */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label className="text-[11px] font-semibold text-slate-800 flex items-center gap-1">
                <Cpu className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
                Pick a Model (1-Click)
              </label>
              {selectedPreset === 'ollama' && (
                <button
                  type="button"
                  onClick={() => void loadConfig()}
                  className="inline-flex items-center gap-1 text-[10px] font-medium text-blue-700 hover:underline"
                >
                  <RefreshCw className="h-3 w-3" aria-hidden="true" />
                  Refresh Local Models
                </button>
              )}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {quickModels.map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setModel(m)}
                  className={`rounded-full px-2.5 py-1 text-[11px] font-mono border transition-colors ${
                    model === m
                      ? 'border-blue-600 bg-blue-600 text-white font-semibold'
                      : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  {m}
                </button>
              ))}
            </div>
          </div>

          {/* Model + Base URL */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div>
              <label className="block text-[11px] font-medium text-slate-700 mb-1">
                Model ID
              </label>
              <input
                type="text"
                value={model}
                onChange={(e) => setModel(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:border-blue-600 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-700 mb-1">
                OpenAI-Compatible Base URL
              </label>
              <input
                type="text"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:border-blue-600 focus:outline-none"
              />
            </div>
          </div>

          {/* Optional BYOK Input */}
          {currentPresetMeta?.requiresKey || selectedPreset === 'custom_openai' ? (
            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-[11px] font-medium text-slate-700 flex items-center gap-1">
                  <KeyRound className="h-3.5 w-3.5 text-slate-600" aria-hidden="true" />
                  API Key (stored locally on your device only)
                </label>
                {currentPresetMeta?.keyUrl && (
                  <a
                    href={currentPresetMeta.keyUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-[11px] font-semibold text-blue-700 hover:underline"
                  >
                    Get Free / BYOK Key
                    <ExternalLink className="h-3 w-3" aria-hidden="true" />
                  </a>
                )}
              </div>
              <input
                type="password"
                value={apiKeyInput}
                onChange={(e) => setApiKeyInput(e.target.value)}
                placeholder={
                  config?.configuredKeys?.[selectedPreset]
                    ? '•••••••••••••••• (key already saved — paste to replace)'
                    : 'Paste your API key here...'
                }
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:border-blue-600 focus:outline-none"
              />
            </div>
          ) : null}
        </div>

        {/* Status / Test Output */}
        {savedBanner && (
          <div className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs font-medium text-emerald-800 flex items-center gap-1.5">
            <Check className="h-4 w-4 shrink-0" aria-hidden="true" />
            {savedBanner}
          </div>
        )}
        {testResult && (
          <div
            className={`rounded-md border px-3 py-2 text-xs ${
              testResult.ok
                ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                : 'border-amber-200 bg-amber-50 text-amber-900'
            }`}
          >
            {testResult.ok ? (
              <div>
                <strong>Connected ({testResult.latencyMs} ms):</strong> {testResult.reply}
              </div>
            ) : (
              <div>
                <strong>Connection Check:</strong> {testResult.error}
              </div>
            )}
          </div>
        )}

        {/* Footer Actions */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <span className="text-[11px] text-slate-500">
            Endpoint: <code className="font-mono text-slate-700">POST /api/v3/ai/chat</code>
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleTest()}
              disabled={testing || saving}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50"
            >
              <Zap className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
              {testing ? 'Testing...' : 'Test Connection'}
            </button>
            <button
              type="button"
              onClick={() => void handleSave()}
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
            >
              <Check className="h-3.5 w-3.5" aria-hidden="true" />
              {saving ? 'Saving...' : 'Save & Activate'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
