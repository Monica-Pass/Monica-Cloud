/**
 * Login state. Tokens survive a reload (sessionStorage, this tab only) but the
 * decrypted account key lives in memory only, so a reload or inactivity locks
 * the vault until the master password is entered again.
 */

import { computed, ref, shallowRef } from "vue";
import { ApiError, MonicaClient, type ServerConfig, type TokenResponse } from "./client";
import * as mc from "./crypto";
import type { UserKey } from "./crypto";

export type SessionState = "loading" | "offline" | "auth" | "locked" | "unlocked";

const SESSION_KEY = "monica.session";
const DEVICE_KEY = "monica.deviceId";
const EMAIL_KEY = "monica.lastEmail";

export const client = new MonicaClient("");
export const serverConfig = ref<ServerConfig | null>(null);
export const sessionState = ref<SessionState>("loading");
export const userKey = shallowRef<UserKey | null>(null);
export const account = ref(client.session?.account ?? null);
export const isAdmin = computed(() => account.value?.role === "owner" || account.value?.role === "admin");
export const lastEmail = ref(safeGet(localStorage, EMAIL_KEY) ?? "");

/** Minutes of inactivity before the vault locks; persisted per browser. */
const TIMEOUT_KEY = "monica.vaultTimeout";
export const timeoutOptions = [1, 5, 15, 30, 60, 240];
export const vaultTimeout = ref(readTimeout());

function readTimeout(): number {
  const stored = Number(safeGet(localStorage, TIMEOUT_KEY));
  return timeoutOptions.includes(stored) ? stored : 15;
}

export function setVaultTimeout(minutes: number) {
  vaultTimeout.value = minutes;
  safeSet(localStorage, TIMEOUT_KEY, String(minutes));
  touch();
}

const lockListeners: (() => void)[] = [];

/** Register cleanup (e.g. clearing decrypted vault data) that runs on lock and logout. */
export function onLock(listener: () => void) {
  lockListeners.push(listener);
}

client.onSession = (session) => {
  account.value = session?.account ?? null;
  if (session) safeSet(sessionStorage, SESSION_KEY, JSON.stringify(session));
  else {
    safeRemove(sessionStorage, SESSION_KEY);
    if (sessionState.value === "unlocked" || sessionState.value === "locked") {
      clearKeys();
      sessionState.value = "auth";
    }
  }
};

export async function initSession() {
  try {
    serverConfig.value = await client.config();
  } catch {
    sessionState.value = "offline";
    return;
  }
  const stored = safeGet(sessionStorage, SESSION_KEY);
  if (stored) {
    try {
      client.session = JSON.parse(stored) as TokenResponse;
      account.value = client.session.account;
      sessionState.value = "locked";
      return;
    } catch {
      safeRemove(sessionStorage, SESSION_KEY);
    }
  }
  sessionState.value = "auth";
}

function deviceInfo() {
  let identifier = safeGet(localStorage, DEVICE_KEY);
  if (!identifier) {
    identifier = crypto.randomUUID();
    safeSet(localStorage, DEVICE_KEY, identifier);
  }
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return { identifier, name: [browser, os].filter(Boolean).join(" · "), type: "web" as const, appVersion: "webui" };
}

/** Log in and unlock. With a second factor, the first call throws `TwoFactorRequiredError`. */
export async function login(email: string, password: string, twoFactorToken?: string) {
  userKey.value = await client.login(email.trim(), password, deviceInfo(), twoFactorToken);
  lastEmail.value = email.trim();
  safeSet(localStorage, EMAIL_KEY, lastEmail.value);
  sessionState.value = "unlocked";
  touch();
}

/**
 * Create an account and unlock it. When the server verifies email addresses first, the account
 * is created but not signed in; the caller shows the confirmation screen instead.
 */
export async function register(email: string, name: string, password: string) {
  const config = serverConfig.value;
  const kdf = config ? mc.kdfFromJson(config) : mc.PBKDF2_DEFAULT;
  const { emailVerificationRequired } = await client.register(email.trim(), name.trim(), password, kdf);
  lastEmail.value = email.trim();
  safeSet(localStorage, EMAIL_KEY, lastEmail.value);
  serverConfig.value = await client.config();
  if (!emailVerificationRequired) await login(email, password);
  return emailVerificationRequired;
}

export async function unlock(password: string) {
  userKey.value = await client.unlock(password);
  // Make sure the session is still valid before showing the vault.
  try {
    await client.revisionDate();
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) {
      clearKeys();
      sessionState.value = "auth";
      throw error;
    }
  }
  sessionState.value = "unlocked";
  touch();
}

export function lock() {
  if (sessionState.value !== "unlocked") return;
  clearKeys();
  sessionState.value = "locked";
}

export async function logout() {
  clearKeys();
  try {
    await client.logout();
  } catch {
    // Already invalid on the server; local state is cleared either way.
  }
  sessionState.value = "auth";
}

/** Called after a password change or account deletion: the server already revoked every session. */
export function endSession() {
  clearKeys();
  client.session = null;
  safeRemove(sessionStorage, SESSION_KEY);
  sessionState.value = "auth";
}

function clearKeys() {
  userKey.value?.raw.fill(0);
  userKey.value = null;
  for (const listener of lockListeners) listener();
}

// Auto-lock after inactivity ------------------------------------------------

let lastActivity = Date.now();
function touch() {
  lastActivity = Date.now();
}
for (const event of ["pointerdown", "keydown", "wheel", "touchstart"]) {
  window.addEventListener(event, touch, { passive: true });
}
window.setInterval(() => {
  if (sessionState.value === "unlocked" && Date.now() - lastActivity > vaultTimeout.value * 60_000) lock();
}, 30_000);

// Storage access can throw in private mode or when site data is blocked.
function safeGet(storage: Storage, key: string) {
  try {
    return storage.getItem(key);
  } catch {
    return null;
  }
}
function safeSet(storage: Storage, key: string, value: string) {
  try {
    storage.setItem(key, value);
  } catch {
    /* ignore */
  }
}
function safeRemove(storage: Storage, key: string) {
  try {
    storage.removeItem(key);
  } catch {
    /* ignore */
  }
}
