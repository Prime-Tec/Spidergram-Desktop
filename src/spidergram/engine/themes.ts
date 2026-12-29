/**
 * SpiderThemes (.spidertheme ZIP archive format) parser, validator, and DOM CSS applicator (v2.5).
 * Compatible with Android theme/SpiderThemeFormat.java (commit 808ec7f3).
 *
 * Security invariants enforced:
 *  - Zip-bomb limits: MAX_ZIP = 60 MiB, MAX_UNPACKED = 90 MiB, MAX_FILES = 80, MAX_MANIFEST = 256 KiB.
 *  - Path traversal rejection and strict extension allowlist.
 *  - Never overrides `.spider-msg-lock` or `.spider-lock-btn` (a theme cannot hide or fake E2E lock indicators).
 */
import { unzipSync } from 'fflate';

import { toBase64, utf8Decode } from '../core/bytes';
import { quarantineCorruptSlot } from '../core/accountSlots';
import type { SecureStoreBackend } from '../core/keys';

const THEMES_SLOT = 'spider_themes_v1';
const STYLE_ELEMENT_ID = 'spidergram-custom-theme-style';

export const THEME_MAX_ZIP = 60 * 1024 * 1024;
export const THEME_MAX_UNPACKED = 90 * 1024 * 1024;
export const THEME_MAX_FILES = 80;
export const THEME_MAX_MANIFEST = 256 * 1024;
export const THEME_MAX_IMAGE = 12 * 1024 * 1024;
export const THEME_MAX_FONT = 6 * 1024 * 1024;

const ALLOWED_EXTENSIONS = new Set([
  'json', 'attheme', 'txt', 'md', 'jpg', 'jpeg', 'png', 'webp', 'mp4', 'webm', 'glsl', 'agsl', 'ttf', 'otf',
]);

export interface ParsedSpiderTheme {
  id: string;
  name: string;
  author?: string;
  dark: boolean;
  app: {
    background?: string;
    surface?: string;
    text?: string;
    accent?: string;
  };
  background?: {
    type: 'solid' | 'gradient' | 'mesh' | 'image';
    colors?: string[];
    angle?: number;
    imageDataUri?: string;
  };
  bubbles?: {
    inBg?: string;
    outBg?: string;
    inText?: string;
    outText?: string;
  };
  colors: Record<string, string>;
}

interface StoredThemesState {
  activeThemeId?: string;
  themes: ParsedSpiderTheme[];
}

function normalizeColor(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const s = value.trim();
  if (/^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/.test(s)) return s;
  if (/^rgba?\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}(\s*,\s*(0|1|0?\.\d+))?\s*\)$/.test(s)) return s;
  return undefined;
}

function isSafeArchivePath(p: string): boolean {
  if (!p || p.startsWith('/') || p.startsWith('\\') || p.includes('..') || p.includes('\0')) return false;
  const dot = p.lastIndexOf('.');
  if (dot < 0) return false;
  const ext = p.slice(dot + 1).toLowerCase();
  return ALLOWED_EXTENSIONS.has(ext);
}

function mimeFromExt(filePath: string): string {
  const ext = filePath.split('.').pop()?.toLowerCase();
  if (ext === 'png') return 'image/png';
  if (ext === 'webp') return 'image/webp';
  return 'image/jpeg';
}

/** Validates and parses a `.spidertheme` ZIP archive into a safe ParsedSpiderTheme object. */
export function parseSpiderThemeArchive(zipBytes: Uint8Array, fileName = 'theme.spidertheme'): ParsedSpiderTheme {
  if (zipBytes.length === 0 || zipBytes.length > THEME_MAX_ZIP) {
    throw new Error('Размер архива .spidertheme превышает лимит 60 МБ');
  }
  const files = unzipSync(zipBytes);
  const entries = Object.entries(files).filter(([, data]) => data.length > 0);
  if (entries.length === 0 || entries.length > THEME_MAX_FILES) {
    throw new Error(`Архив .spidertheme должен содержать от 1 до ${THEME_MAX_FILES} файлов`);
  }

  let totalUnpacked = 0;
  for (const [name, data] of entries) {
    if (!isSafeArchivePath(name)) {
      throw new Error(`Запрещённый путь или расширение в теме: ${name}`);
    }
    totalUnpacked += data.length;
    if (totalUnpacked > THEME_MAX_UNPACKED) {
      throw new Error('Распакованный размер темы превышает 90 МБ');
    }
  }

  const manifestBytes = files['theme.json'];
  if (!manifestBytes || manifestBytes.length > THEME_MAX_MANIFEST) {
    throw new Error('В архиве .spidertheme отсутствует корректный theme.json');
  }

  const manifest = JSON.parse(utf8Decode(manifestBytes)) as Record<string, unknown>;
  const name = typeof manifest.name === 'string' && manifest.name.trim()
    ? manifest.name.trim().slice(0, 80)
    : fileName.replace(/\.spidertheme$/i, '');
  const author = typeof manifest.author === 'string' ? manifest.author.trim().slice(0, 80) : undefined;
  const dark = Boolean(manifest.dark);

  const appObj = (manifest.app && typeof manifest.app === 'object' ? manifest.app : {}) as Record<string, unknown>;
  const app = {
    background: normalizeColor(appObj.background),
    surface: normalizeColor(appObj.surface),
    text: normalizeColor(appObj.text),
    accent: normalizeColor(appObj.accent),
  };

  const colors: Record<string, string> = {};
  if (manifest.colors && typeof manifest.colors === 'object') {
    for (const [k, v] of Object.entries(manifest.colors as Record<string, unknown>)) {
      const c = normalizeColor(v);
      if (c) colors[k] = c;
    }
  }

  let background: ParsedSpiderTheme['background'];
  if (manifest.background && typeof manifest.background === 'object') {
    const bg = manifest.background as Record<string, unknown>;
    const type = bg.type === 'gradient' || bg.type === 'mesh' || bg.type === 'image' ? bg.type : 'solid';
    const bgColors = Array.isArray(bg.colors)
      ? bg.colors.map(normalizeColor).filter((c): c is string => Boolean(c))
      : (normalizeColor(bg.color) ? [normalizeColor(bg.color)!] : undefined);
    const angle = typeof bg.angle === 'number' && Number.isFinite(bg.angle) ? bg.angle : 180;
    let imageDataUri: string | undefined;
    if (type === 'image' && typeof bg.file === 'string' && files[bg.file]) {
      const imgBytes = files[bg.file];
      if (imgBytes.length <= THEME_MAX_IMAGE) {
        imageDataUri = `data:${mimeFromExt(bg.file)};base64,${toBase64(imgBytes)}`;
      }
    }
    background = { type, colors: bgColors, angle, imageDataUri };
  }

  let bubbles: ParsedSpiderTheme['bubbles'];
  if (manifest.bubbles && typeof manifest.bubbles === 'object') {
    const b = manifest.bubbles as Record<string, unknown>;
    const inObj = (b.in && typeof b.in === 'object' ? b.in : {}) as Record<string, unknown>;
    const outObj = (b.out && typeof b.out === 'object' ? b.out : {}) as Record<string, unknown>;
    bubbles = {
      inBg: normalizeColor(inObj.background) || normalizeColor(inObj.color) || colors.chat_inBubble,
      outBg: normalizeColor(outObj.background) || normalizeColor(outObj.color) || colors.chat_outBubble,
      inText: normalizeColor(inObj.text) || colors.chat_messageTextIn,
      outText: normalizeColor(outObj.text) || colors.chat_messageTextOut,
    };
  }

  return {
    id: `theme_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
    name,
    author,
    dark,
    app,
    background,
    bubbles,
    colors,
  };
}

/** Generates safe CSS rules for Web A (never touching `.spider-msg-lock` / `.spider-lock-btn`). */
export function buildThemeCss(theme: ParsedSpiderTheme): string {
  const vars: string[] = [];
  if (theme.app.background) vars.push(`--color-background: ${theme.app.background};`);
  if (theme.app.surface) vars.push(`--color-background-secondary: ${theme.app.surface};`);
  if (theme.app.text) vars.push(`--color-text: ${theme.app.text};`);
  if (theme.app.accent) vars.push(`--color-primary: ${theme.app.accent};`);
  if (theme.bubbles?.outBg) vars.push(`--color-background-own: ${theme.bubbles.outBg};`);
  if (theme.bubbles?.inBg) vars.push(`--color-background-compact-menu: ${theme.bubbles.inBg};`);

  let bgRule = '';
  if (theme.background) {
    if (theme.background.type === 'image' && theme.background.imageDataUri) {
      bgRule = `.MessageList { background-image: url("${theme.background.imageDataUri}") !important; background-size: cover !important; background-position: center !important; }`;
    } else if ((theme.background.type === 'gradient' || theme.background.type === 'mesh') && theme.background.colors && theme.background.colors.length >= 2) {
      bgRule = `.MessageList { background: linear-gradient(${theme.background.angle ?? 180}deg, ${theme.background.colors.join(', ')}) !important; }`;
    } else if (theme.background.colors?.[0]) {
      bgRule = `.MessageList { background: ${theme.background.colors[0]} !important; }`;
    }
  }

  return `:root {\n  ${vars.join('\n  ')}\n}\n${bgRule}\n`;
}

export class SpiderThemesManager {
  private readonly backend: SecureStoreBackend;
  private themes: ParsedSpiderTheme[] = [];
  private activeThemeId: string | undefined;
  private loaded = false;

  constructor(backend: SecureStoreBackend) {
    this.backend = backend;
  }

  async load(): Promise<void> {
    if (this.loaded) return;
    let raw: string | undefined;
    try {
      raw = await this.backend.load(THEMES_SLOT);
    } catch {
      raw = undefined;
    }
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Partial<StoredThemesState>;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('corrupt themes');
        }
        this.themes = Array.isArray(parsed.themes) ? parsed.themes : [];
        this.activeThemeId = parsed.activeThemeId;
      } catch {
        this.themes = [];
        this.activeThemeId = undefined;
        await quarantineCorruptSlot(this.backend, THEMES_SLOT, raw);
      }
    }
    this.loaded = true;
    this.applyActiveToDom();
  }

  private async persist(): Promise<void> {
    const state: StoredThemesState = {
      activeThemeId: this.activeThemeId,
      themes: this.themes,
    };
    await this.backend.save(THEMES_SLOT, JSON.stringify(state));
  }

  listThemes(): ParsedSpiderTheme[] {
    return this.themes;
  }

  getActiveThemeId(): string | undefined {
    return this.activeThemeId;
  }

  async importTheme(zipBytes: Uint8Array, fileName?: string): Promise<ParsedSpiderTheme> {
    await this.load();
    const theme = parseSpiderThemeArchive(zipBytes, fileName);
    this.themes.push(theme);
    this.activeThemeId = theme.id;
    await this.persist();
    this.applyActiveToDom();
    return theme;
  }

  async activateTheme(themeId: string | undefined): Promise<void> {
    await this.load();
    this.activeThemeId = themeId;
    await this.persist();
    this.applyActiveToDom();
  }

  async deleteTheme(themeId: string): Promise<void> {
    await this.load();
    this.themes = this.themes.filter((t) => t.id !== themeId);
    if (this.activeThemeId === themeId) this.activeThemeId = undefined;
    await this.persist();
    this.applyActiveToDom();
  }

  applyActiveToDom(): void {
    if (typeof document === 'undefined') return;
    let el = document.getElementById(STYLE_ELEMENT_ID) as HTMLStyleElement | null;
    const active = this.activeThemeId ? this.themes.find((t) => t.id === this.activeThemeId) : undefined;
    if (!active) {
      el?.remove();
      return;
    }
    if (!el) {
      el = document.createElement('style');
      el.id = STYLE_ELEMENT_ID;
      document.head.appendChild(el);
    }
    el.textContent = buildThemeCss(active);
  }
}
