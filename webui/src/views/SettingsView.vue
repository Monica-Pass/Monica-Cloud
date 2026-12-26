<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import QRCode from "qrcode";
import AppearancePanel from "../components/AppearancePanel.vue";
import DataPanel from "../components/DataPanel.vue";
import PasswordInput from "../components/PasswordInput.vue";
import { t, type MessageKey } from "../i18n";
import type { AccountStats, Profile } from "../lib/client";
import * as mc from "../lib/crypto";
import { formatBytes, formatDateTime } from "../lib/format";
import {
  changeEmail as changeAccountEmail,
  changeMasterPassword,
  client,
  deleteAccount as deleteOwnAccount,
  serverConfig,
  setVaultTimeout,
  timeoutOptions,
  updateAccountName,
  vaultTimeout
} from "../lib/session";
import { confirm, copy, errorMessage, toast, toastError } from "../lib/ui";

const profile = ref<Profile | null>(null);
const stats = ref<AccountStats | null>(null);
const name = ref("");
const serverUrl = computed(() => location.origin + location.pathname.replace(/\/$/, ""));
const usage = computed(() => (stats.value?.storageQuotaBytes ? Math.min(1, stats.value.storageUsedBytes / stats.value.storageQuotaBytes) : 0));

async function load() {
  try {
    const [p, s] = await Promise.all([client.profile(), client.stats()]);
    profile.value = p;
    stats.value = s;
    name.value = p.name;
  } catch (e) {
    toastError(e);
  }
}

async function saveName() {
  try {
    profile.value = await client.updateProfile(name.value);
    name.value = profile.value.name;
    updateAccountName(profile.value.name);
    toast(t("settings.saved"));
  } catch (e) {
    toastError(e);
  }
}

// Password -------------------------------------------------------------------

const current = ref("");
const next = ref("");
const repeat = ref("");
const passwordError = ref("");
const busy = ref(false);

async function changePassword() {
  passwordError.value = "";
  if (!current.value) return (passwordError.value = t("settings.currentRequired"));
  if (next.value.length < 12) return (passwordError.value = t("auth.errorShort"));
  if (next.value !== repeat.value) return (passwordError.value = t("auth.errorMismatch"));
  if (!(await confirm(t("settings.changePassword"), t("settings.changePasswordConfirm"), { confirmLabel: t("settings.changePassword") }))) return;
  busy.value = true;
  try {
    await changeMasterPassword(current.value, next.value, kdfValue.value);
    toast(t("settings.passwordChanged"));
  } catch (e) {
    passwordError.value = errorMessage(e);
  } finally {
    busy.value = false;
    current.value = next.value = repeat.value = "";
  }
}

async function deleteAccount() {
  if (!deletePassword.value) return;
  if (!(await confirm(t("settings.deleteTitle"), t("settings.deleteBody"), { danger: true, confirmLabel: t("settings.deleteAccount") }))) return;
  try {
    await deleteOwnAccount(deletePassword.value);
  } catch (e) {
    toastError(e);
  } finally {
    deletePassword.value = "";
  }
}

const deletePassword = ref("");

// Key derivation -------------------------------------------------------------

const argon2idSupported = computed(() => serverConfig.value?.features.includes("argon2id-kdf") ?? false);
const kdfMode = ref<"pbkdf2" | "argon2id">("pbkdf2");
const kdfIterations = ref(600_000);
const kdfArgonIterations = ref(3);
const kdfMemoryMiB = ref(64);
const kdfParallelism = ref(4);

function resetKdfForm() {
  const p = profile.value;
  if (p?.kdf === mc.KDF_ARGON2ID) {
    kdfMode.value = "argon2id";
    kdfArgonIterations.value = p.kdfIterations;
    kdfMemoryMiB.value = Math.round((p.kdfMemoryKib ?? 65_536) / 1024);
    kdfParallelism.value = p.kdfParallelism ?? 4;
  } else {
    kdfMode.value = "pbkdf2";
    kdfIterations.value = p?.kdfIterations ?? 600_000;
  }
}

const kdfSummary = computed(() => {
  const p = profile.value;
  if (!p) return "";
  return p.kdf === mc.KDF_ARGON2ID
    ? `${Math.round((p.kdfMemoryKib ?? 65_536) / 1024)} MiB · ${p.kdfParallelism ?? 1} lanes · ${p.kdfIterations} passes`
    : `${p.kdfIterations.toLocaleString()} iterations`;
});

/** The key derivation that the change-password form will apply. */
const kdfValue = computed<mc.Kdf>(() =>
  kdfMode.value === "argon2id"
    ? { kdf: mc.KDF_ARGON2ID, iterations: kdfArgonIterations.value, memoryKib: kdfMemoryMiB.value * 1024, parallelism: kdfParallelism.value }
    : { kdf: mc.KDF_PBKDF2, iterations: kdfIterations.value, memoryKib: null, parallelism: null }
);

// Email ----------------------------------------------------------------------

const emailPassword = ref("");
const newEmail = ref("");
const emailError = ref("");
const emailBusy = ref(false);
const emailTwoFactorToken = ref("");

async function changeEmail() {
  emailError.value = "";
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(newEmail.value.trim())) {
    emailError.value = t("auth.errorEmail");
    return;
  }
  if (!(await confirm(t("settings.changeEmail"), t("settings.changeEmailConfirm"), { confirmLabel: t("settings.changeEmail") }))) return;
  emailBusy.value = true;
  try {
    await changeAccountEmail(emailPassword.value, newEmail.value.trim(), emailTwoFactorToken.value || undefined);
    toast(t("settings.emailChanged"));
  } catch (e) {
    emailError.value = errorMessage(e);
  } finally {
    emailBusy.value = false;
    emailPassword.value = emailTwoFactorToken.value = "";
  }
}

// Two-factor authentication ---------------------------------------------------

const twoFactor = ref<"off" | "setup" | "on">("off");
const twoFactorSecret = ref("");
const twoFactorQr = ref("");
const twoFactorCode = ref("");
const twoFactorPassword = ref("");
const twoFactorError = ref("");
const twoFactorBusy = ref(false);

async function startTwoFactor() {
  twoFactorError.value = "";
  twoFactorBusy.value = true;
  try {
    const setup = await client.twoFactorSetup(profile.value?.email ?? "");
    twoFactorSecret.value = setup.secret;
    twoFactorQr.value = await QRCode.toString(setup.uri, { type: "svg", margin: 1, width: 168 });
    twoFactor.value = "setup";
  } catch (e) {
    twoFactorError.value = errorMessage(e);
  } finally {
    twoFactorBusy.value = false;
  }
}

async function enableTwoFactor() {
  twoFactorError.value = "";
  twoFactorBusy.value = true;
  try {
    profile.value = await client.twoFactorEnable(twoFactorSecret.value, twoFactorCode.value.trim(), twoFactorPassword.value);
    twoFactor.value = "on";
    twoFactorSecret.value = twoFactorCode.value = twoFactorPassword.value = "";
    toast(t("settings.twoFactorEnabled"));
  } catch (e) {
    twoFactorError.value = errorMessage(e);
  } finally {
    twoFactorBusy.value = false;
  }
}

async function disableTwoFactor() {
  twoFactorError.value = "";
  twoFactorBusy.value = true;
  try {
    profile.value = await client.twoFactorDisable(twoFactorPassword.value, twoFactorCode.value.trim());
    twoFactor.value = "off";
    twoFactorPassword.value = twoFactorCode.value = "";
    toast(t("settings.twoFactorDisabled"));
  } catch (e) {
    twoFactorError.value = errorMessage(e);
  } finally {
    twoFactorBusy.value = false;
  }
}

onMounted(async () => {
  await load();
  twoFactor.value = profile.value?.twoFactorEnabled ? "on" : "off";
  resetKdfForm();
});
</script>

<template>
  <div class="page">
    <header class="page-header">
      <div>
        <h1>{{ t("nav.settings") }}</h1>
        <p class="muted">{{ profile?.email }}</p>
      </div>
    </header>

    <div class="settings-grid">
      <section class="settings-card">
        <h2>{{ t("settings.profile") }}</h2>
        <form class="input-row" @submit.prevent="saveName">
          <label class="field grow"><span>{{ t("auth.name") }}</span><input v-model="name" /></label>
          <m3e-button variant="tonal" type="submit">{{ t("common.save") }}</m3e-button>
        </form>
        <dl class="facts">
          <div><dt>{{ t("auth.email") }}</dt><dd>{{ profile?.email }}<small v-if="profile && !profile.emailVerified" class="warn"> · {{ t("settings.emailUnverified") }}</small></dd></div>
          <div><dt>{{ t("settings.role") }}</dt><dd>{{ profile ? t(`role.${profile.role}` as MessageKey) : "" }}</dd></div>
          <div><dt>{{ t("settings.memberSince") }}</dt><dd>{{ formatDateTime(profile?.creationDate) }}</dd></div>
          <div><dt>{{ t("settings.kdf") }}</dt><dd>{{ profile?.kdf === mc.KDF_ARGON2ID ? "Argon2id" : "PBKDF2-SHA256" }} · {{ kdfSummary }}</dd></div>
        </dl>
        <label class="field">
          <span>{{ t("settings.vaultTimeout") }}</span>
          <select :value="vaultTimeout" @change="setVaultTimeout(Number(($event.target as HTMLSelectElement).value))">
            <option v-for="minutes in timeoutOptions" :key="minutes" :value="minutes">{{ t("settings.timeoutMinutes", { minutes }) }}</option>
          </select>
        </label>
      </section>

      <section class="settings-card">
        <h2>{{ t("settings.usage") }}</h2>
        <div class="stat-row">
          <div><strong>{{ stats?.items ?? "—" }}</strong><small>{{ t("settings.items") }}</small></div>
          <div><strong>{{ stats?.devices ?? "—" }}</strong><small>{{ t("nav.devices") }}</small></div>
          <div><strong>{{ formatBytes(stats?.storageUsedBytes ?? 0) }}</strong><small>{{ t("settings.storage") }}</small></div>
        </div>
        <div v-if="stats?.storageQuotaBytes" class="meter"><span :style="{ width: `${usage * 100}%` }"></span></div>
        <small class="muted">{{ stats?.storageQuotaBytes ? t("settings.quota", { quota: formatBytes(stats.storageQuotaBytes) }) : t("settings.noQuota") }}</small>
      </section>

      <section class="settings-card">
        <h2>{{ t("settings.twoFactor") }}</h2>
        <template v-if="twoFactor === 'on'">
          <p class="muted">{{ t("settings.twoFactorOn") }}</p>
          <form class="form-group" @submit.prevent="disableTwoFactor">
            <div class="field-pair">
              <label class="field"><span>{{ t("settings.currentPassword") }}</span><PasswordInput v-model="twoFactorPassword" autocomplete="current-password" /></label>
              <label class="field"><span>{{ t("auth.twoFactorCode") }}</span><input v-model="twoFactorCode" inputmode="numeric" maxlength="6" autocomplete="one-time-code" /></label>
            </div>
            <m3e-button variant="outlined" type="submit" class="danger" :disabled="twoFactorBusy">{{ t("settings.twoFactorDisable") }}</m3e-button>
          </form>
        </template>
        <template v-else-if="twoFactor === 'setup'">
          <p class="muted">{{ t("settings.twoFactorSetupHint") }}</p>
          <div class="two-factor-setup">
            <!-- QRCode renders an SVG of the otpauth URI; nothing in it is user-controlled markup. -->
            <div class="qr" v-html="twoFactorQr"></div>
            <div class="grow">
              <label class="field"><span>{{ t("settings.twoFactorSecret") }}</span><code class="share-link">{{ twoFactorSecret }}</code></label>
              <m3e-button variant="text" type="button" @click="copy(twoFactorSecret)">{{ t("common.copy") }}</m3e-button>
            </div>
          </div>
          <form class="form-group" @submit.prevent="enableTwoFactor">
            <label class="field"><span>{{ t("settings.currentPassword") }}</span><PasswordInput v-model="twoFactorPassword" autocomplete="current-password" /></label>
            <label class="field"><span>{{ t("auth.twoFactorCode") }}</span><input v-model="twoFactorCode" inputmode="numeric" maxlength="6" autocomplete="one-time-code" autofocus /></label>
            <p v-if="twoFactorError" class="form-error">{{ twoFactorError }}</p>
            <div class="input-row">
              <m3e-button variant="filled" type="submit" :disabled="twoFactorBusy">{{ t("settings.twoFactorEnable") }}</m3e-button>
              <m3e-button variant="text" type="button" @click="twoFactor = 'off'">{{ t("common.cancel") }}</m3e-button>
            </div>
          </form>
        </template>
        <template v-else>
          <p class="muted">{{ t("settings.twoFactorOff") }}</p>
          <p v-if="twoFactorError" class="form-error">{{ twoFactorError }}</p>
          <m3e-button variant="filled" :disabled="twoFactorBusy" @click="startTwoFactor">{{ t("settings.twoFactorEnable") }}</m3e-button>
        </template>
      </section>

      <section class="settings-card">
        <h2>{{ t("settings.changeEmail") }}</h2>
        <p class="muted">{{ t("settings.changeEmailHint") }}</p>
        <form class="form-group" @submit.prevent="changeEmail">
          <label class="field"><span>{{ t("settings.currentPassword") }}</span><PasswordInput v-model="emailPassword" autocomplete="current-password" /></label>
              <label class="field"><span>{{ t("settings.newEmail") }}</span><input v-model="newEmail" type="email" autocomplete="email" /></label>
              <label v-if="profile?.twoFactorEnabled" class="field"><span>{{ t("auth.twoFactorCode") }}</span><input v-model="emailTwoFactorToken" inputmode="numeric" maxlength="6" autocomplete="one-time-code" /></label>
          <p v-if="emailError" class="form-error">{{ emailError }}</p>
          <m3e-button variant="filled" type="submit" :disabled="emailBusy">{{ t("settings.changeEmail") }}</m3e-button>
        </form>
      </section>

      <section class="settings-card">
        <h2>{{ t("settings.changePassword") }}</h2>
        <form class="form-group" @submit.prevent="changePassword">
          <label class="field"><span>{{ t("settings.currentPassword") }}</span><PasswordInput v-model="current" autocomplete="current-password" /></label>
          <label class="field"><span>{{ t("settings.newPassword") }}</span><PasswordInput v-model="next" autocomplete="new-password" /></label>
          <label class="field"><span>{{ t("auth.confirmPassword") }}</span><PasswordInput v-model="repeat" autocomplete="new-password" /></label>
          <fieldset class="kdf-options">
            <legend>{{ t("settings.kdf") }}</legend>
            <label class="switch-field"><input v-model="kdfMode" type="radio" value="pbkdf2" /><span>PBKDF2-SHA256</span></label>
            <label v-if="kdfMode === 'pbkdf2'" class="field">
              <span>{{ t("settings.kdfIterations") }}</span>
              <select v-model.number="kdfIterations">
                <option :value="600_000">600,000</option>
                <option :value="1_000_000">1,000,000</option>
                <option :value="2_000_000">2,000,000</option>
              </select>
            </label>
            <label class="switch-field"><input v-model="kdfMode" type="radio" value="argon2id" :disabled="!argon2idSupported" /><span>Argon2id</span></label>
            <template v-if="kdfMode === 'argon2id'">
              <div class="field-pair">
                <label class="field"><span>{{ t("settings.kdfArgonIterations") }}</span><select v-model.number="kdfArgonIterations"><option v-for="passes in [1, 2, 3, 4, 5, 10]" :key="passes" :value="passes">{{ passes }}</option></select></label>
                <label class="field"><span>{{ t("settings.kdfMemory") }}</span><select v-model.number="kdfMemoryMiB"><option :value="64">64 MiB</option><option :value="128">128 MiB</option><option :value="256">256 MiB</option><option :value="512">512 MiB</option><option :value="1024">1024 MiB</option></select></label>
                <label class="field"><span>{{ t("settings.kdfParallelism") }}</span><select v-model.number="kdfParallelism"><option :value="1">1</option><option :value="2">2</option><option :value="4">4</option><option :value="8">8</option><option :value="16">16</option></select></label>
              </div>
            </template>
          </fieldset>
          <p v-if="passwordError" class="form-error">{{ passwordError }}</p>
          <p class="notice"><m3e-icon name="info"></m3e-icon>{{ t("settings.changePasswordHint") }}</p>
          <m3e-button variant="filled" type="submit" :disabled="busy">{{ t("settings.changePassword") }}</m3e-button>
          <button type="submit" hidden tabindex="-1"></button>
        </form>
      </section>

      <DataPanel />

      <section class="settings-card">
        <h2>{{ t("settings.connectApp") }}</h2>
        <p class="muted">{{ t("settings.connectAppBody") }}</p>
        <div class="input-row">
          <code class="share-link grow">{{ serverUrl }}</code>
          <m3e-icon-button :aria-label="t('common.copy')" @click="copy(serverUrl)"><m3e-icon name="content_copy"></m3e-icon></m3e-icon-button>
        </div>
      </section>

      <AppearancePanel />

      <section class="settings-card danger-zone">
        <h2>{{ t("settings.dangerZone") }}</h2>
        <p class="muted">{{ t("settings.deleteHint") }}</p>
        <form class="form-group" @submit.prevent="deleteAccount">
          <label class="field"><span>{{ t("auth.masterPassword") }}</span><PasswordInput v-model="deletePassword" autocomplete="current-password" /></label>
          <m3e-button variant="outlined" type="submit" class="danger">{{ t("settings.deleteAccount") }}</m3e-button>
          <button type="submit" hidden tabindex="-1"></button>
        </form>
      </section>
    </div>
  </div>
</template>
