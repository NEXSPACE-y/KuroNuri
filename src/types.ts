export type Language = "jp" | "en";
export type ImageMaskMode = "solid" | "dummy_mosaic";
export type RouteTab = "editor" | "secure_input" | "unmask" | "settings";

export interface AppConfig {
  language: Language;
  capture_hotkey: string;
  text_mask_hotkey: string;
  unmask_hotkey: string;
  vault_ttl_secs: number;
  clipboard_auto_clear_secs: number;
  default_image_mask_mode: ImageMaskMode;
  solid_fill_rgba: [number, number, number, number];
  dummy_mosaic_block_size: number;
  snipping_watch_enabled: boolean;
  snipping_autosave_warned: boolean;
  ai_timeout_ms: number;
  ai_caution_threshold: number;
  max_ai_input_bytes: number;
}

export interface HardeningReport {
  cpu_affinity_applied: boolean;
  cpu_allowed_cores: number;
  cpu_total_cores: number;
  dynamic_code_acg: boolean;
  signature_policy: boolean;
  extension_point_disable: boolean;
  image_load_policy: boolean;
  process_dacl_hardened: boolean;
  window_capture_excluded: boolean;
  physical_hooks_active: boolean;
  notes: string[];
}

export interface DictStatusInfo {
  corrupted: boolean;
  error: string | null;
  entry_count: number;
}

export interface VaultStatsInfo {
  entry_count: number;
  virtual_locked_count: number;
  ttl_secs: number;
  remaining_ttl_secs: number;
  wiped_generation: number;
  rejected_injected_count: number;
}

export interface TextMaskResponse {
  masked_text: string;
  masked_count: number;
  categories: string[];
  copied_to_clipboard: boolean;
}

export interface RedactRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface ImagePreviewResponse {
  width: number;
  height: number;
  source: string;
  generation: number;
  png_data_url: string;
}

export interface OcrSuggestion {
  x: number;
  y: number;
  width: number;
  height: number;
  category: string;
}

export interface ToggleSnippingResponse {
  enabled: boolean;
  show_autosave_warning: boolean;
}
