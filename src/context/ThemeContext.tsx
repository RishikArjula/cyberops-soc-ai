import React, { createContext, useContext, useEffect, useState, ReactNode } from 'react';

export type ThemeMode = 'light' | 'dark';

export const THEME_STORAGE_KEY = 'theme_preference';

type ThemeListener = (theme: ThemeMode) => void;

const themeListeners = new Set<ThemeListener>();
let storageListenerAttached = false;

/**
 * Reads the persisted theme preference from localStorage.
 * Defaults to 'light' for first-time visitors or invalid values.
 */
export function getStoredThemePreference(): ThemeMode {
  if (typeof window === 'undefined') return 'light';
  try {
    const stored = window.localStorage?.getItem(THEME_STORAGE_KEY);
    if (stored === 'dark' || stored === 'light') {
      return stored;
    }
  } catch {
    // Ignore storage access errors in restricted environments
  }
  return 'light';
}

/**
 * Applies the active theme class ('dark' or 'light') onto document.documentElement.
 */
export function applyThemeToDocument(theme: ThemeMode): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  if (theme === 'dark') {
    root.classList.add('dark');
    root.classList.remove('light');
  } else {
    root.classList.add('light');
    root.classList.remove('dark');
  }
}

function notifyThemeListeners(theme: ThemeMode): void {
  themeListeners.forEach((listener) => {
    try {
      listener(theme);
    } catch {
      // Prevent one listener failure from blocking sibling components
    }
  });
}

function handleCrossTabStorageEvent(event: StorageEvent): void {
  if (event.key !== THEME_STORAGE_KEY && event.key !== null) return;
  const nextTheme: ThemeMode =
    event.newValue === 'dark'
      ? 'dark'
      : event.newValue === 'light'
      ? 'light'
      : getStoredThemePreference();
  applyThemeToDocument(nextTheme);
  notifyThemeListeners(nextTheme);
}

function ensureStorageListener(): void {
  if (storageListenerAttached || typeof window === 'undefined') return;
  if (typeof window.addEventListener === 'function') {
    window.addEventListener('storage', handleCrossTabStorageEvent);
    storageListenerAttached = true;
  }
}

/**
 * Updates theme preference in localStorage, updates the DOM root class,
 * and synchronizes all mounted components within the current tab.
 */
export function setThemePreference(nextTheme: ThemeMode): void {
  const normalized: ThemeMode = nextTheme === 'dark' ? 'dark' : 'light';
  if (typeof window !== 'undefined') {
    try {
      window.localStorage?.setItem(THEME_STORAGE_KEY, normalized);
    } catch {
      // Ignore storage access errors in restricted environments
    }
  }
  applyThemeToDocument(normalized);
  notifyThemeListeners(normalized);
}

/**
 * Toggles between 'light' and 'dark' and synchronizes all consumers.
 */
export function toggleThemePreference(): ThemeMode {
  const current = getStoredThemePreference();
  const next: ThemeMode = current === 'dark' ? 'light' : 'dark';
  setThemePreference(next);
  return next;
}

/**
 * Subscribes to same-tab and cross-tab theme preference updates.
 */
export function subscribeToThemePreference(listener: ThemeListener): () => void {
  ensureStorageListener();
  themeListeners.add(listener);
  return () => {
    themeListeners.delete(listener);
  };
}

/**
 * Shared React hook usable both inside ThemeProvider and standalone components.
 * Ensures all mounted ThemeToggle instances and Profile preference controls stay synchronized.
 */
export function useThemePreference(): {
  theme: ThemeMode;
  setTheme: (theme: ThemeMode) => void;
  toggleTheme: () => void;
} {
  const [theme, setThemeState] = useState<ThemeMode>(getStoredThemePreference);

  useEffect(() => {
    const current = getStoredThemePreference();
    setThemeState(current);
    applyThemeToDocument(current);

    const unsubscribe = subscribeToThemePreference((updatedTheme) => {
      setThemeState(updatedTheme);
    });

    return unsubscribe;
  }, []);

  return {
    theme,
    setTheme: setThemePreference,
    toggleTheme: () => {
      toggleThemePreference();
    },
  };
}

export interface ThemeContextValue {
  theme: ThemeMode;
  setTheme: (theme: ThemeMode) => void;
  toggleTheme: () => void;
}

const ThemeContext = createContext<ThemeContextValue | undefined>(undefined);

export const ThemeProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const value = useThemePreference();
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
};

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  const shared = useThemePreference();
  return ctx ?? shared;
}
