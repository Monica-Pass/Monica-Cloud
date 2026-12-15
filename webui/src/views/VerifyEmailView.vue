<script setup lang="ts">
import { onMounted, ref } from "vue";
import { t } from "../i18n";
import { client } from "../lib/session";
import { go } from "../lib/router";
import { errorMessage } from "../lib/ui";

const props = defineProps<{ token?: string }>();
const state = ref<"working" | "done" | "failed">("working");
const token = ref(props.token ?? "");
const error = ref("");

onMounted(async () => {
  if (token.value) await verify();
});

async function verify() {
  state.value = "working";
  error.value = "";
  try {
    await client.verifyEmail(token.value.trim());
    state.value = "done";
  } catch (e) {
    state.value = "failed";
    error.value = errorMessage(e);
  }
}
</script>

<template>
  <div class="auth-page single">
    <section class="auth-panel">
      <div class="auth-card">
        <div class="lock-badge"><m3e-icon name="mark_email_read"></m3e-icon></div>
        <div class="center">
          <h2>{{ state === "done" ? t("verify.doneTitle") : t("verify.title") }}</h2>
          <p v-if="state === 'working'" class="muted">{{ t("verify.working") }}</p>
          <p v-else-if="state === 'done'" class="muted">{{ t("verify.doneBody") }}</p>
        </div>
        <template v-if="state === 'failed'">
          <p class="form-error" role="alert">{{ error }}</p>
          <label class="field">
            <span>{{ t("auth.verifyToken") }}</span>
            <input v-model="token" autocomplete="off" />
          </label>
          <p class="muted">{{ t("auth.verifyTokenHint") }}</p>
          <m3e-button variant="filled" class="wide" type="button" :disabled="!token.trim()" @click="verify">{{ t("auth.verifyEmail") }}</m3e-button>
        </template>
        <m3e-button v-if="state !== 'working'" variant="tonal" class="wide" type="button" @click="go('')">{{ t("verify.openVault") }}</m3e-button>
      </div>
    </section>
  </div>
</template>
