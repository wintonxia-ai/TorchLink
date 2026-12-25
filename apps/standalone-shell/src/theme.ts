export type UiAppearancePreference = 'light' | 'dark' | 'system';
export type ResolvedThemeMode = 'light' | 'dark';

export const UI_APPEARANCE_STORAGE_KEY = 'rakazo.uiAppearance';

export function resolveThemeMode(pref: string | null | undefined): ResolvedThemeMode {
  if (pref === 'dark') return 'dark';
  if (pref === 'light') return 'light';
  if (pref === 'system') {
    if (
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-color-scheme: dark)').matches
    ) {
      return 'dark';
    }
    return 'light';
  }
  return 'light';
}

export function applyTorchlinkTheme(mode: ResolvedThemeMode): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.dataset.torchlingTheme = 'v3';
  root.dataset.theme = mode;
  root.style.colorScheme = mode;
  root.style.backgroundColor = mode === 'dark' ? '#0f1115' : '#faf9f7';
}

/**
 * Called at standalone bootstrap (before React mounts) to apply saved theme preference
 * from localStorage['rakazo.uiAppearance'] without first-paint flash.
 */
export function initTorchlinkThemeFromStorage(): ResolvedThemeMode {
  let saved: string | null = null;
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      saved = window.localStorage.getItem(UI_APPEARANCE_STORAGE_KEY);
    }
  } catch {
    saved = null;
  }
  const resolved = resolveThemeMode(saved);
  applyTorchlinkTheme(resolved);
  return resolved;
}

export function persistTorchlinkTheme(mode: ResolvedThemeMode): void {
  applyTorchlinkTheme(mode);
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(UI_APPEARANCE_STORAGE_KEY, mode);
    }
  } catch {
    // Ignore storage quota/privacy restrictions
  }
}
