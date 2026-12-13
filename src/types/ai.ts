export type AiProvider = 'gemini' | 'openai' | 'anthropic';

export interface AiSelection {
  provider: AiProvider;
  model: string;
}

export interface AiModelOption {
  id: string;
  label: string;
}

export interface AiProviderOption {
  id: AiProvider;
  label: string;
  models: AiModelOption[];
}

export interface AiConfigSnapshot {
  selection: AiSelection;
  providers: AiProviderOption[];
}
