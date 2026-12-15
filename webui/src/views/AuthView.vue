<script setup lang="ts">
import { computed, ref } from "vue";
import PasswordInput from "../components/PasswordInput.vue";
import { t } from "../i18n";
import { ApiError, TwoFactorRequiredError } from "../lib/client";
import { client, lastEmail, login, register, serverConfig } from "../lib/session";
import { errorMessage, toast } from "../lib/ui";

const firstRun = computed(() => serverConfig.value?.initialized === false);
const mode = ref<"login" | "register">(firstRun.value ? "register" : "login");
/** `two-factor`: the password was accepted, an authenticator code is needed. `verify-email`: the
 * account exists but its address was not confirmed yet. */
const stage = ref<"credentials" | "two-factor" | "verify-email">("credentials");
const email = ref(lastEmail.value);
const name = ref("");
const password = ref("");
const confirmPassword = ref("");
const code = ref("");
const token = ref("");
const busy = ref(false);
const error = ref("");

const strength = computed(() => {
  const value = password.value;
  let score = 0;
  if (value.length >= 12) score++;
  if (value.length >= 16) score++;
  if (/[a-z]/.test(value) && /[A-Z]/.test(value)) score++;
  if (/\d/.test(value)) score++;
  if (/[^A-Za-z0-9]/.test(value)) score++;
  return Math.min(4, score);
});

async function submit() {
  error.value = "";
  if (stage.value === "two-factor") {
    if (!code.value.trim()) {
      error.value = t("auth.errorCodeRequired");
      return;
    }
    busy.value = true;
    try {
      await login(email.value, password.value, code.value.trim());
    } catch (e) {
      error.value = errorMessage(e);
      code.value = "";
    } finally {
      busy.value = false;
    }
    return;
  }
  if (!email.value.trim() || !password.value) {
    error.value = t("auth.errorRequired");
    return;
  }
  if (mode.value === "register") {
    if (password.value.length < 12) {
      error.value = t("auth.errorShort");
      return;
    }
    if (password.value !== confirmPassword.value) {
      error.value = t("auth.errorMismatch");
      return;
    }
  }
  busy.value = true;
  try {
    if (mode.value === "login") {
      try {
        await login(email.value, password.value);
      } catch (e) {
        if (e instanceof TwoFactorRequiredError) {
          stage.value = "two-factor";
          return;
        }
        if (e instanceof ApiError && e.code === "email_not_verified") {
          stage.value = "verify-email";
          return;
        }
        throw e;
      }
    } else if (await register(email.value, name.value, password.value)) {
      stage.value = "verify-email";
      return;
    }
  } catch (e) {
    error.value = errorMessage(e);
  } finally {
    busy.value = false;
    if (stage.value !== "two-factor" && mode.value === "login") password.value = "";
  }
}

async function resend() {
  error.value = "";
  busy.value = true;
  try {
    await client.resendVerification(email.value.trim());
    toast(t("auth.emailSent", { email: email.value.trim() }));
  } catch (e) {
    error.value = errorMessage(e);
  } finally {
    busy.value = false;
  }
}

async function verifyToken() {
  error.value = "";
  if (!token.value.trim()) {
    error.value = t("auth.errorTokenRequired");
    return;
  }
  busy.value = true;
  try {
    await client.verifyEmail(token.value.trim());
    stage.value = "credentials";
    mode.value = "login";
    toast(t("auth.emailVerified"));
  } catch (e) {
    error.value = errorMessage(e);
  } finally {
    busy.value = false;
    token.value = "";
  }
}

function switchMode(next: "login" | "register") {
  mode.value = next;
  stage.value = "credentials";
  error.value = "";
}
</script>

<template>
  <div class="auth-page">
    <section class="auth-hero">
      <div class="brand"><img src="/monica-logo.png" alt="" /><span>Monica Cloud</span></div>
      <div class="hero-copy">
        <h1>{{ t("auth.heroTitle") }}</h1>
        <p>{{ t("auth.heroBody") }}</p>
      </div>
      <ul class="hero-points">
        <li><span class="hero-icon"><m3e-icon name="lock"></m3e-icon></span>{{ t("auth.pointZeroKnowledge") }}</li>
        <li><span class="hero-icon"><m3e-icon name="devices"></m3e-icon></span>{{ t("auth.pointSync") }}</li>
        <li><span class="hero-icon"><m3e-icon name="dns"></m3e-icon></span>{{ t("auth.pointSelfHosted") }}</li>
      </ul>
      <small v-if="serverConfig" class="hero-version">{{ serverConfig.name }} {{ serverConfig.version }}</small>
    </section>

    <section class="auth-panel">
      <form class="auth-card" @submit.prevent="submit">
        <div class="auth-mobile-brand"><img src="/monica-logo.png" alt="" /><span>Monica Cloud</span></div>
        <div>
          <h2>{{
            stage === "two-factor"
              ? t("auth.twoFactorTitle")
              : stage === "verify-email"
                ? t("auth.verifyEmailTitle")
                : mode === "login"
                  ? t("auth.loginTitle")
                  : firstRun
                    ? t("auth.ownerTitle")
                    : t("auth.registerTitle")
          }}</h2>
          <p class="muted">{{
            stage === "two-factor"
              ? t("auth.twoFactorSubtitle")
              : stage === "verify-email"
                ? t("auth.verifyEmailSubtitle", { email: email.trim() })
                : mode === "login"
                  ? t("auth.loginSubtitle")
                  : firstRun
                    ? t("auth.ownerSubtitle")
                    : t("auth.registerSubtitle")
          }}</p>
        </div>

        <template v-if="stage === 'two-factor'">
          <label class="field">
            <span>{{ t("auth.twoFactorCode") }}</span>
            <input v-model="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" autofocus />
          </label>
          <p class="notice"><m3e-icon name="info"></m3e-icon>{{ t("auth.twoFactorHint") }}</p>
        </template>

        <template v-else-if="stage === 'verify-email'">
          <label class="field">
            <span>{{ t("auth.verifyToken") }}</span>
            <input v-model="token" autocomplete="off" />
          </label>
          <p class="muted">{{ t("auth.verifyTokenHint") }}</p>
          <m3e-button variant="filled" class="wide" type="button" :disabled="busy || !token.trim()" @click="verifyToken">
            {{ t("auth.verifyEmail") }}
          </m3e-button>
          <m3e-button variant="tonal" class="wide" type="button" :disabled="busy" @click="resend">{{ t("auth.resendEmail") }}</m3e-button>
          <m3e-button variant="text" class="wide" type="button" @click="switchMode('login')">{{ t("auth.backToLogin") }}</m3e-button>
        </template>

        <template v-else>
          <label class="field">
            <span>{{ t("auth.email") }}</span>
            <input v-model="email" type="email" autocomplete="username" required />
          </label>
          <label v-if="mode === 'register'" class="field">
            <span>{{ t("auth.name") }}</span>
            <input v-model="name" autocomplete="name" />
          </label>
          <label class="field">
            <span>{{ t("auth.masterPassword") }}</span>
            <PasswordInput v-model="password" :autocomplete="mode === 'login' ? 'current-password' : 'new-password'" />
          </label>
          <template v-if="mode === 'register'">
            <div class="strength" :data-score="strength">
              <span v-for="i in 4" :key="i" :class="{ on: i <= strength }"></span>
              <small>{{ t(`strength.${strength}` as never) }}</small>
            </div>
            <label class="field">
              <span>{{ t("auth.confirmPassword") }}</span>
              <PasswordInput v-model="confirmPassword" autocomplete="new-password" />
            </label>
            <p class="notice"><m3e-icon name="info"></m3e-icon>{{ t("auth.noRecovery") }}</p>
          </template>
        </template>

        <p v-if="error" class="form-error" role="alert">{{ error }}</p>

        <m3e-button
          v-if="stage !== 'verify-email'"
          variant="filled"
          class="wide"
          type="submit"
          :disabled="busy"
        >
          <m3e-circular-progress-indicator v-if="busy" slot="icon" indeterminate diameter="18"></m3e-circular-progress-indicator>
          {{ busy ? t("auth.deriving") : stage === "two-factor" ? t("auth.unlockVault") : mode === "login" ? t("auth.unlockVault") : t("auth.createAccount") }}
        </m3e-button>

        <button type="submit" hidden tabindex="-1"></button>
        <p v-if="stage === 'credentials' && mode === 'login' && serverConfig?.signupsAllowed" class="switch-line">
          {{ t("auth.noAccount") }} <a href="#" @click.prevent="switchMode('register')">{{ t("auth.createAccount") }}</a>
        </p>
        <p v-if="stage === 'credentials' && mode === 'register' && !firstRun" class="switch-line">
          {{ t("auth.haveAccount") }} <a href="#" @click.prevent="switchMode('login')">{{ t("auth.loginTitle") }}</a>
        </p>
      </form>
    </section>
  </div>
</template>
