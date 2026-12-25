import { useEffect, useState } from 'react';

export type ResolvedTheme = 'light' | 'dark';

export function readHostTheme(): ResolvedTheme {
  if (typeof document !== 'undefined' && document.documentElement.dataset.theme === 'dark') {
    return 'dark';
  }
  return 'light';
}

/**
 * Detects whether the embedding host already declares Scheme A CSS variables on :root.
 * When true, .torchlink-mount-root sets data-host-tokens="inherited" so host CSS variables
 * cascade live without being shadowed by fallback tokens.
 */
export function detectHostTokensInherited(): boolean {
  if (typeof window === 'undefined' || typeof document === 'undefined') return false;
  try {
    const val = window.getComputedStyle(document.documentElement).getPropertyValue('--canvas').trim();
    return val.length > 0;
  } catch {
    return false;
  }
}

/**
 * Passively observes host document.documentElement.dataset.theme (NEVER mutates host DOM).
 */
export function useResolvedHostTheme(controlledTheme?: ResolvedTheme): {
  resolvedTheme: ResolvedTheme;
  hostTokensInherited: boolean;
} {
  const [observedTheme, setObservedTheme] = useState<ResolvedTheme>(readHostTheme);
  const [hostTokensInherited, setHostTokensInherited] = useState<boolean>(detectHostTokensInherited);

  useEffect(() => {
    if (typeof document === 'undefined') return;
    setHostTokensInherited(detectHostTokensInherited());
    if (controlledTheme) return;

    setObservedTheme(readHostTheme());
    if (typeof MutationObserver === 'undefined') return;
    const observer = new MutationObserver(() => {
      setObservedTheme(readHostTheme());
      setHostTokensInherited(detectHostTokensInherited());
    });
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme', 'style', 'class'],
    });
    return () => observer.disconnect();
  }, [controlledTheme]);

  return {
    resolvedTheme: controlledTheme ?? observedTheme,
    hostTokensInherited: controlledTheme ? false : hostTokensInherited,
  };
}
