/**
 * Veklom ActiveCore — Universal OpenAI-Compatible AI Provider & BYOK Engine
 *
 * - Ollama-first: Runs locally out-of-the-box at http://127.0.0.1:11434/v1 with zero API key.
 * - 100% OpenAI-compatible (/v1/chat/completions) across Ollama, Antigravity BYOK,
 *   Google Gemini Free Tier, OpenAI / Codex, OpenRouter Free Tier, Groq Free Tier, and custom endpoints.
 * - Keys are persisted strictly on the local machine under ACTIVECORE_DATA_DIR and masked in API responses.
 */

import fs from 'node:fs';
import path from 'node:path';

export type AiProviderPresetId =
  | 'ollama'
  | 'gemini_free'
  | 'openai_codex'
  | 'openrouter_free'
  | 'groq_free'
  | 'custom_openai';

export interface AiProviderPreset {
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

export interface StoredAiProviderConfig {
  activePreset: AiProviderPresetId;
  baseUrl: string;
  model: string;
  apiKeys: Partial<Record<AiProviderPresetId, string>>;
  updatedAt: string;
}

export interface PublicAiProviderConfig {
  activePreset: AiProviderPresetId;
  baseUrl: string;
  model: string;
  hasKeyForActive: boolean;
  configuredKeys: Record<AiProviderPresetId, boolean>;
  updatedAt: string;
  presets: AiProviderPreset[];
}

export interface OllamaStatusResult {
  running: boolean;
  endpoint: string;
  models: string[];
  error?: string;
}

export const AI_PROVIDER_PRESETS: AiProviderPreset[] = [
  {
    id: 'ollama',
    name: 'Ollama (Local Instant)',
    badge: 'FREE · NO KEY · PRIVATE',
    description: 'Runs instantly on your own machine with zero API key and 100% local privacy.',
    baseUrl: 'http://127.0.0.1:11434/v1',
    requiresKey: false,
    keyUrl: 'https://ollama.com/download',
    recommendedModels: ['llama3.2', 'qwen2.5-coder:7b', 'deepseek-r1:8b', 'gemma3:4b'],
    defaultModel: 'llama3.2',
  },
  {
    id: 'gemini_free',
    name: 'Google Gemini (Free Tier · BYOK)',
    badge: 'FREE TIER · ANTIGRAVITY',
    description: 'Free-tier Gemini models via Google’s OpenAI-compatible endpoint. Paste a free AI Studio key.',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    requiresKey: true,
    keyUrl: 'https://aistudio.google.com/apikey',
    recommendedModels: ['gemini-2.5-flash', 'gemini-2.5-pro', 'gemini-2.0-flash-lite'],
    defaultModel: 'gemini-2.5-flash',
  },
  {
    id: 'openai_codex',
    name: 'OpenAI / Codex (BYOK)',
    badge: 'FRONTIER · CODEX',
    description: 'Bring your own OpenAI key for Codex and frontier reasoning models.',
    baseUrl: 'https://api.openai.com/v1',
    requiresKey: true,
    keyUrl: 'https://platform.openai.com/api-keys',
    recommendedModels: ['codex-mini-latest', 'o4-mini', 'gpt-4o-mini', 'gpt-4.1'],
    defaultModel: 'codex-mini-latest',
  },
  {
    id: 'openrouter_free',
    name: 'OpenRouter (Free Models · BYOK)',
    badge: 'FREE TIER · MULTI-MODEL',
    description: 'Access free-tier Llama 3.3, DeepSeek R1, and Qwen Coder models with one OpenRouter key.',
    baseUrl: 'https://openrouter.ai/api/v1',
    requiresKey: true,
    keyUrl: 'https://openrouter.ai/keys',
    recommendedModels: [
      'meta-llama/llama-3.3-70b-instruct:free',
      'deepseek/deepseek-r1:free',
      'qwen/qwen-2.5-coder-32b-instruct:free',
    ],
    defaultModel: 'meta-llama/llama-3.3-70b-instruct:free',
  },
  {
    id: 'groq_free',
    name: 'Groq (Free Fast Tier · BYOK)',
    badge: 'FREE TIER · ULTRA-FAST',
    description: 'Ultra-low-latency free-tier inference for Llama 3.3 and Qwen.',
    baseUrl: 'https://api.groq.com/openai/v1',
    requiresKey: true,
    keyUrl: 'https://console.groq.com/keys',
    recommendedModels: ['llama-3.3-70b-versatile', 'qwen-qwq-32b'],
    defaultModel: 'llama-3.3-70b-versatile',
  },
  {
    id: 'custom_openai',
    name: 'Custom OpenAI-Compatible',
    badge: 'LM STUDIO · vLLM · PROXY',
    description: 'Any OpenAI-compatible /v1 endpoint (Antigravity BYOK proxy, LM Studio, vLLM, LocalAI).',
    baseUrl: 'http://127.0.0.1:1234/v1',
    requiresKey: false,
    recommendedModels: ['local-model'],
    defaultModel: 'local-model',
  },
];

function getConfigPath(): string {
  const baseDir = process.env.ACTIVECORE_DATA_DIR
    ? path.resolve(process.env.ACTIVECORE_DATA_DIR)
    : path.resolve(process.cwd(), '.activecore-data');
  fs.mkdirSync(baseDir, { recursive: true });
  return path.join(baseDir, 'ai-provider-config.json');
}

function defaultConfig(): StoredAiProviderConfig {
  const preset = AI_PROVIDER_PRESETS[0];
  return {
    activePreset: preset.id,
    baseUrl: preset.baseUrl,
    model: preset.defaultModel,
    apiKeys: {
      ...(process.env.GEMINI_API_KEY ? { gemini_free: process.env.GEMINI_API_KEY } : {}),
      ...(process.env.OPENAI_API_KEY ? { openai_codex: process.env.OPENAI_API_KEY } : {}),
      ...(process.env.OPENROUTER_API_KEY ? { openrouter_free: process.env.OPENROUTER_API_KEY } : {}),
      ...(process.env.GROQ_API_KEY ? { groq_free: process.env.GROQ_API_KEY } : {}),
    },
    updatedAt: new Date().toISOString(),
  };
}

export function loadAiProviderConfig(): StoredAiProviderConfig {
  const filePath = getConfigPath();
  try {
    if (fs.existsSync(filePath)) {
      const raw = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Partial<StoredAiProviderConfig>;
      const base = defaultConfig();
      return {
        activePreset: raw.activePreset ?? base.activePreset,
        baseUrl: raw.baseUrl ?? base.baseUrl,
        model: raw.model ?? base.model,
        apiKeys: { ...base.apiKeys, ...(raw.apiKeys ?? {}) },
        updatedAt: raw.updatedAt ?? base.updatedAt,
      };
    }
  } catch {
    // fallback to defaults
  }
  return defaultConfig();
}

export function saveAiProviderConfig(update: {
  activePreset?: AiProviderPresetId;
  baseUrl?: string;
  model?: string;
  apiKey?: string;
  clearApiKey?: boolean;
}): PublicAiProviderConfig {
  const current = loadAiProviderConfig();
  const nextPreset = update.activePreset ?? current.activePreset;
  const presetMeta = AI_PROVIDER_PRESETS.find((p) => p.id === nextPreset) ?? AI_PROVIDER_PRESETS[0];

  const nextKeys: Partial<Record<AiProviderPresetId, string>> = { ...current.apiKeys };
  if (update.clearApiKey) {
    delete nextKeys[nextPreset];
  } else if (typeof update.apiKey === 'string' && update.apiKey.trim().length > 0) {
    nextKeys[nextPreset] = update.apiKey.trim();
  }

  const next: StoredAiProviderConfig = {
    activePreset: nextPreset,
    baseUrl: (update.baseUrl?.trim() || presetMeta.baseUrl).replace(/\/+$/, ''),
    model: update.model?.trim() || presetMeta.defaultModel,
    apiKeys: nextKeys,
    updatedAt: new Date().toISOString(),
  };

  fs.writeFileSync(getConfigPath(), JSON.stringify(next, null, 2), 'utf8');
  return toPublicAiProviderConfig(next);
}

export function toPublicAiProviderConfig(cfg: StoredAiProviderConfig): PublicAiProviderConfig {
  const configuredKeys = {} as Record<AiProviderPresetId, boolean>;
  for (const p of AI_PROVIDER_PRESETS) {
    configuredKeys[p.id] = Boolean(cfg.apiKeys[p.id] && cfg.apiKeys[p.id]!.trim().length > 0);
  }
  return {
    activePreset: cfg.activePreset,
    baseUrl: cfg.baseUrl,
    model: cfg.model,
    hasKeyForActive: Boolean(configuredKeys[cfg.activePreset]),
    configuredKeys,
    updatedAt: cfg.updatedAt,
    presets: AI_PROVIDER_PRESETS,
  };
}

export async function probeLocalOllama(): Promise<OllamaStatusResult> {
  const endpoint = 'http://127.0.0.1:11434';
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1800);
  try {
    const res = await fetch(`${endpoint}/api/tags`, { signal: controller.signal });
    if (!res.ok) {
      return { running: false, endpoint, models: [], error: `HTTP ${res.status}` };
    }
    const data = (await res.json()) as { models?: Array<{ name?: string }> };
    const models = (data.models ?? [])
      .map((m) => m.name)
      .filter((n): n is string => typeof n === 'string' && n.length > 0);
    return { running: true, endpoint, models };
  } catch {
    return {
      running: false,
      endpoint,
      models: [],
      error: 'Ollama not detected on 127.0.0.1:11434 (install from ollama.com or switch to a Free-Tier BYOK preset).',
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function runOpenAiChatCompletion(params: {
  messages: Array<{ role: 'system' | 'user' | 'assistant'; content: string }>;
  model?: string;
  maxTokens?: number;
  temperature?: number;
}): Promise<{
  ok: boolean;
  provider: AiProviderPresetId;
  model: string;
  baseUrl: string;
  reply?: string;
  latencyMs: number;
  error?: string;
}> {
  const cfg = loadAiProviderConfig();
  const model = params.model?.trim() || cfg.model;
  const apiKey = cfg.apiKeys[cfg.activePreset] || (cfg.activePreset === 'ollama' ? 'ollama' : '');
  const url = `${cfg.baseUrl.replace(/\/+$/, '')}/chat/completions`;
  const started = Date.now();

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (apiKey) {
    headers['Authorization'] = `Bearer ${apiKey}`;
  }
  if (cfg.activePreset === 'openrouter_free') {
    headers['HTTP-Referer'] = 'https://veklom.com';
    headers['X-Title'] = 'Veklom ActiveCore';
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers,
      signal: controller.signal,
      body: JSON.stringify({
        model,
        messages: params.messages,
        max_tokens: params.maxTokens ?? 256,
        temperature: params.temperature ?? 0.2,
      }),
    });
    const latencyMs = Date.now() - started;
    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      return {
        ok: false,
        provider: cfg.activePreset,
        model,
        baseUrl: cfg.baseUrl,
        latencyMs,
        error: `HTTP ${res.status}: ${errText.slice(0, 220)}`,
      };
    }
    const json = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const reply = json.choices?.[0]?.message?.content ?? '';
    return {
      ok: true,
      provider: cfg.activePreset,
      model,
      baseUrl: cfg.baseUrl,
      reply,
      latencyMs,
    };
  } catch (err) {
    return {
      ok: false,
      provider: cfg.activePreset,
      model,
      baseUrl: cfg.baseUrl,
      latencyMs: Date.now() - started,
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}
