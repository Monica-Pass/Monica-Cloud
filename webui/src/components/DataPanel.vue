<script setup lang="ts">
import { ref } from "vue";
import { t, type MessageKey } from "../i18n";
import { utf8 } from "../lib/crypto";
import { client, userKey } from "../lib/session";
import { ImportError, exportFileName, exportVault, importVault, previewImport, type ImportPreview } from "../lib/transfer";
import { saveFile, syncVault, vault } from "../lib/vault";
import { errorMessage, toast, toastError } from "../lib/ui";
import PasswordInput from "./PasswordInput.vue";

const exportPassword = ref("");
const exportRepeat = ref("");
const exportError = ref("");
const exporting = ref(false);

const file = ref<File | null>(null);
const passphrase = ref("");
const preview = ref<ImportPreview | null>(null);
const previewError = ref("");
const importing = ref(false);

const sources: Record<ImportPreview["source"], MessageKey> = {
  "monica-cloud": "data.source.monica-cloud",
  "bitwarden-json": "data.source.bitwarden-json",
  "bitwarden-csv": "data.source.bitwarden-csv",
  "keepass-csv": "data.source.keepass-csv"
};

async function doExport() {
  exportError.value = "";
  if (exportPassword.value.length < 8) {
    exportError.value = t("data.errorShortPassphrase");
    return;
  }
  if (exportPassword.value !== exportRepeat.value) {
    exportError.value = t("auth.errorMismatch");
    return;
  }
  exporting.value = true;
  try {
    const json = await exportVault(vault.items, vault.folders, exportPassword.value);
    saveFile(exportFileName(), utf8(json));
    toast(t("data.exported", { items: vault.items.length }));
  } catch (e) {
    exportError.value = errorMessage(e);
  } finally {
    exporting.value = false;
    exportPassword.value = exportRepeat.value = "";
  }
}

function onFile(event: Event) {
  const input = event.target as HTMLInputElement;
  file.value = input.files?.[0] ?? null;
  passphrase.value = "";
  void read();
}

async function read(usePassphrase = false) {
  preview.value = null;
  previewError.value = "";
  if (!file.value) return;
  try {
    preview.value = await previewImport(file.value, usePassphrase ? passphrase.value : "");
  } catch (e) {
    previewError.value = e instanceof ImportError ? t(e.key) : errorMessage(e);
  }
}

async function readFile() {
  await read(true);
}

async function doImport() {
  if (!preview.value) return;
  importing.value = true;
  try {
    const count = await importVault(preview.value, userKey.value!.key, client);
    await syncVault();
    toast(t("data.imported", { items: count }));
    preview.value = null;
    passphrase.value = "";
  } catch (e) {
    toastError(e);
  } finally {
    importing.value = false;
  }
}
</script>

<template>
  <section class="settings-card">
    <h2>{{ t("data.title") }}</h2>
    <p class="muted">{{ t("data.body") }}</p>

    <h3>{{ t("data.exportTitle") }}</h3>
    <form class="form-group" @submit.prevent="doExport">
      <label class="field"><span>{{ t("data.exportPassphrase") }}</span><PasswordInput v-model="exportPassword" autocomplete="new-password" /></label>
      <label class="field"><span>{{ t("auth.confirmPassword") }}</span><PasswordInput v-model="exportRepeat" autocomplete="new-password" /></label>
      <p v-if="exportError" class="form-error">{{ exportError }}</p>
      <p class="notice"><m3e-icon name="info"></m3e-icon>{{ t("data.exportHint") }}</p>
      <m3e-button variant="filled" type="submit" :disabled="exporting">{{ t("data.export") }}</m3e-button>
      <button type="submit" hidden tabindex="-1"></button>
    </form>

    <h3>{{ t("data.importTitle") }}</h3>
    <form class="form-group" @submit.prevent="doImport">
      <label class="field">
        <span>{{ t("data.importFile") }}</span>
        <input type="file" accept=".json,.csv,application/json,text/csv" @change="onFile" />
      </label>
      <template v-if="preview?.needsPassphrase">
        <label class="field"><span>{{ t("data.importPassphrase") }}</span><PasswordInput v-model="passphrase" autocomplete="off" /></label>
        <m3e-button variant="tonal" type="button" :disabled="!passphrase" @click="readFile">{{ t("data.readFile") }}</m3e-button>
      </template>
      <p v-else-if="preview" class="muted">
        {{ t("data.preview", { items: preview.items.length, folders: preview.folders.length, source: t(sources[preview.source]) }) }}
      </p>
      <p v-if="previewError" class="form-error">{{ previewError }}</p>
      <m3e-button v-if="preview && !preview.needsPassphrase" variant="filled" type="submit" :disabled="importing">
        {{ t("data.import") }}
      </m3e-button>
      <button type="submit" hidden tabindex="-1"></button>
    </form>
  </section>
</template>
