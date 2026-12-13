import Anthropic from '@anthropic-ai/sdk';
import { GoogleGenAI } from '@google/genai';
import OpenAI from 'openai';
import type { AiModelOption, AiProvider, AiProviderOption, AiSelection } from '../types/ai.ts';

export type { AiModelOption, AiProvider, AiProviderOption, AiSelection } from '../types/ai.ts';

export interface AiReference {
  title: string;
  url: string;
}

const MODEL_CATALOG: AiProviderOption[] = [
  {
    id: 'gemini',
    label: 'Google Gemini',
    models: [
      { id: 'gemini-3.8-flash', label: 'Gemini 3.8 Flash' },
      { id: 'gemini-4-argon', label: 'Gemini 4 Argon' },
    ],
  },
  {
    id: 'openai',
    label: 'OpenAI',
    models: [
      { id: 'gpt-5.4', label: 'GPT-5.4' },
      { id: 'gpt-5.4-mini', label: 'GPT-5.4 mini' },
    ],
  },
  {
    id: 'anthropic',
    label: 'Anthropic Claude',
    models: [
      { id: 'claude-sonnet-5-5', label: 'Claude Sonnet 5.5' },
      { id: 'claude-haiku-5-5', label: 'Claude Haiku 5.5' },
    ],
  },
];

const API_KEY_ENV: Record<AiProvider, string> = {
  gemini: 'GEMINI_API_KEY',
  openai: 'OPENAI_API_KEY',
  anthropic: 'ANTHROPIC_API_KEY',
};

const PROVIDER_LABELS: Record<AiProvider, string> = {
  gemini: 'Gemini',
  openai: 'OpenAI',
  anthropic: 'Claude',
};

export function getAiModelCatalog(): AiProviderOption[] {
  return MODEL_CATALOG.map((provider) => ({
    ...provider,
    models: provider.models.map((model) => ({ ...model })),
  }));
}

export function getAiProvidersWithKeys(): AiProviderOption[] {
  return getAiModelCatalog().filter((provider) => Boolean(process.env[API_KEY_ENV[provider.id]]?.trim()));
}

export function isAiSelectionConfigured(selection: AiSelection): boolean {
  return getAiProvidersWithKeys().some(
    (provider) =>
      provider.id === selection.provider && provider.models.some((model) => model.id === selection.model)
  );
}

export function getDefaultAiSelection(): AiSelection {
  return { provider: 'gemini', model: 'gemini-3.8-flash' };
}

export function isValidAiSelection(value: unknown): value is AiSelection {
  if (!value || typeof value !== 'object') return false;
  const selection = value as Partial<AiSelection>;
  return MODEL_CATALOG.some(
    (provider) => provider.id === selection.provider && provider.models.some((model) => model.id === selection.model)
  );
}

export function getAiProviderKeyName(provider: AiProvider): string {
  return API_KEY_ENV[provider];
}

function getApiKey(provider: AiProvider): string {
  const key = process.env[API_KEY_ENV[provider]]?.trim();
  if (!key) {
    throw new Error(`A variável ${API_KEY_ENV[provider]} não está configurada no ambiente do servidor.`);
  }
  return key;
}

function assertModel(provider: AiProvider, model: string): void {
  if (!MODEL_CATALOG.find((entry) => entry.id === provider)?.models.some((entry) => entry.id === model)) {
    throw new Error('Fornecedor ou modelo de IA não suportado.');
  }
}

function safeProviderError(provider: AiProvider, error: unknown): Error {
  const status =
    typeof error === 'object' && error !== null && 'status' in error && typeof error.status === 'number'
      ? error.status
      : undefined;
  const providerName = PROVIDER_LABELS[provider];
  const statusText = status ? ` (HTTP ${status})` : '';
  return new Error(
    `${providerName} não conseguiu concluir a chamada${statusText}. Confirme a chave API, acesso ao modelo, faturação e limites.`
  );
}

function uniqueReferences(references: AiReference[]): AiReference[] {
  const byUrl = new Map<string, AiReference>();
  for (const reference of references) {
    if (reference.url.startsWith('https://') && !byUrl.has(reference.url)) {
      byUrl.set(reference.url, {
        title: reference.title.trim() || 'Fonte Web',
        url: reference.url,
      });
    }
  }
  return [...byUrl.values()];
}

export async function researchWithAi(
  selection: AiSelection,
  prompt: string
): Promise<{ text: string; references: AiReference[] }> {
  assertModel(selection.provider, selection.model);
  const apiKey = getApiKey(selection.provider);

  try {
    if (selection.provider === 'gemini') {
      const ai = new GoogleGenAI({ apiKey });
      const response = await ai.models.generateContent({
        model: selection.model,
        contents: prompt,
        config: { tools: [{ googleSearch: {} }] },
      });
      const references = (response.candidates?.[0]?.groundingMetadata?.groundingChunks ?? []).flatMap((chunk) =>
        chunk.web?.uri
          ? [{ title: chunk.web.title || 'Fonte Web', url: chunk.web.uri }]
          : []
      );
      return { text: response.text ?? '', references: uniqueReferences(references) };
    }

    if (selection.provider === 'openai') {
      const response = await new OpenAI({ apiKey }).responses.create({
        model: selection.model,
        tools: [{ type: 'web_search' }],
        tool_choice: 'required',
        input: prompt,
      });
      const references = response.output.flatMap((item) =>
        item.type === 'message'
          ? item.content.flatMap((block) =>
              block.type === 'output_text'
                ? block.annotations.flatMap((annotation) =>
                    annotation.type === 'url_citation'
                      ? [{ title: annotation.title || 'Fonte Web', url: annotation.url }]
                      : []
                  )
                : []
            )
          : []
      );
      return { text: response.output_text, references: uniqueReferences(references) };
    }

    const response = await new Anthropic({ apiKey }).messages.create({
      model: selection.model,
      max_tokens: 4096,
      tools: [{ type: 'web_search_20250305', name: 'web_search', max_uses: 4 }],
      messages: [{ role: 'user', content: prompt }],
    });
    const text = response.content.flatMap((block) => (block.type === 'text' ? [block.text] : [])).join('\n');
    const references = response.content.flatMap((block) => {
      if (block.type === 'web_search_tool_result' && Array.isArray(block.content)) {
        return block.content.map((result) => ({ title: result.title, url: result.url }));
      }
      if (block.type === 'text') {
        return (block.citations ?? []).flatMap((citation) =>
          citation.type === 'web_search_result_location'
            ? [{ title: citation.title || 'Fonte Web', url: citation.url }]
            : []
        );
      }
      return [];
    });
    return { text, references: uniqueReferences(references) };
  } catch (error) {
    if (error instanceof Error && error.message.startsWith('A variável ')) throw error;
    throw safeProviderError(selection.provider, error);
  }
}

export async function generateStructuredWithAi(
  selection: AiSelection,
  prompt: string,
  schemas: { standard: Record<string, unknown>; gemini: Record<string, unknown> }
): Promise<string> {
  assertModel(selection.provider, selection.model);
  const apiKey = getApiKey(selection.provider);

  try {
    if (selection.provider === 'gemini') {
      const response = await new GoogleGenAI({ apiKey }).models.generateContent({
        model: selection.model,
        contents: prompt,
        config: {
          responseMimeType: 'application/json',
          responseSchema: schemas.gemini,
        },
      });
      return response.text ?? '';
    }

    if (selection.provider === 'openai') {
      const response = await new OpenAI({ apiKey }).responses.create({
        model: selection.model,
        input: prompt,
        text: {
          format: {
            type: 'json_schema',
            name: 'cve_rule_synthesis',
            strict: true,
            schema: schemas.standard,
          },
        },
      });
      return response.output_text;
    }

    const response = await new Anthropic({ apiKey }).messages.create({
      model: selection.model,
      max_tokens: 4096,
      output_config: {
        format: {
          type: 'json_schema',
          schema: schemas.standard,
        },
      },
      messages: [{ role: 'user', content: prompt }],
    });
    return response.content.flatMap((block) => (block.type === 'text' ? [block.text] : [])).join('\n');
  } catch (error) {
    if (error instanceof Error && error.message.startsWith('A variável ')) throw error;
    throw safeProviderError(selection.provider, error);
  }
}
