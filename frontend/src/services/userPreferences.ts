export type LayoutDirection = 'TB' | 'LR'
export type EdgeRoutingMode = 'curved' | 'orthogonal'

export interface UserViewPreferences {
  hideUnnamedEndpoints: boolean
  showInferredLinks: boolean
  showHypervisors: boolean
  showGuests: boolean
  showClients: boolean
  edgeRoutingMode: EdgeRoutingMode
  layoutDirection: LayoutDirection
  leftDrawerOpen: boolean
}

export interface PreferencesStorageAdapter {
  load(): Partial<UserViewPreferences> | null
  save(prefs: UserViewPreferences): void
}

export const USER_PREFERENCES_STORAGE_KEY = 'networkgrapher:userPreferences:v1'
const LEGACY_LAYOUT_DIR_STORAGE_KEY = 'networkgrapher:layoutDirection'

export const DEFAULT_VIEW_PREFERENCES: UserViewPreferences = {
  hideUnnamedEndpoints: true,
  showInferredLinks: true,
  showHypervisors: true,
  showGuests: false,
  showClients: false,
  edgeRoutingMode: 'curved',
  layoutDirection: 'TB',
  leftDrawerOpen: true,
}

export function sanitizeViewPreferences(
  raw: Partial<UserViewPreferences> | null | undefined
): UserViewPreferences {
  const base: UserViewPreferences = { ...DEFAULT_VIEW_PREFERENCES }
  if (!raw || typeof raw !== 'object') {
    return base
  }

  if (typeof raw.hideUnnamedEndpoints === 'boolean') {
    base.hideUnnamedEndpoints = raw.hideUnnamedEndpoints
  }
  if (typeof raw.showInferredLinks === 'boolean') {
    base.showInferredLinks = raw.showInferredLinks
  }
  if (typeof raw.showHypervisors === 'boolean') {
    base.showHypervisors = raw.showHypervisors
  }
  if (typeof raw.showGuests === 'boolean') {
    base.showGuests = raw.showGuests
  }
  if (typeof raw.showClients === 'boolean') {
    base.showClients = raw.showClients
  }
  if (raw.edgeRoutingMode === 'curved' || raw.edgeRoutingMode === 'orthogonal') {
    base.edgeRoutingMode = raw.edgeRoutingMode
  }
  if (raw.layoutDirection === 'TB' || raw.layoutDirection === 'LR') {
    base.layoutDirection = raw.layoutDirection
  }
  if (typeof raw.leftDrawerOpen === 'boolean') {
    base.leftDrawerOpen = raw.leftDrawerOpen
  }

  if (base.showGuests && !base.showHypervisors) {
    base.showHypervisors = true
  }

  return base
}

export const localStoragePreferencesAdapter: PreferencesStorageAdapter = {
  load(): Partial<UserViewPreferences> | null {
    try {
      const raw = window.localStorage.getItem(USER_PREFERENCES_STORAGE_KEY)
      if (raw !== null) {
        const parsed: unknown = JSON.parse(raw)
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          return parsed as Partial<UserViewPreferences>
        }
      }

      const legacyDir = window.localStorage.getItem(LEGACY_LAYOUT_DIR_STORAGE_KEY)
      if (legacyDir === 'LR' || legacyDir === 'TB') {
        return { layoutDirection: legacyDir }
      }
      return null
    } catch {
      return null
    }
  },

  save(prefs: UserViewPreferences): void {
    try {
      window.localStorage.setItem(USER_PREFERENCES_STORAGE_KEY, JSON.stringify(prefs))
    } catch {
      // Ignore storage errors (e.g., private browsing or quota restrictions)
    }
  },
}

let activeAdapter: PreferencesStorageAdapter = localStoragePreferencesAdapter

/** Swap the persistence backend (e.g., to an authenticated user-profile API adapter). */
export function setPreferencesAdapter(adapter: PreferencesStorageAdapter): void {
  activeAdapter = adapter
}

export function loadUserViewPreferences(): UserViewPreferences {
  return sanitizeViewPreferences(activeAdapter.load())
}

export function saveUserViewPreferences(prefs: UserViewPreferences): void {
  activeAdapter.save(sanitizeViewPreferences(prefs))
}
