<script setup lang="ts">
// Upload one or more .eml/.msg files. Each becomes a sample and is analysed in the background.
import { ref } from "vue";
import { api, ApiError } from "@/api/client";
import type { EmailListItem } from "@/api/types";
import { formatBytes } from "@/utils/format";
import AppIcon from "./AppIcon.vue";
import ErrorBanner from "./ErrorBanner.vue";

const emit = defineEmits<{ close: []; uploaded: [items: EmailListItem[]] }>();
const files = ref<File[]>([]);
const caseRef = ref("");
const notes = ref("");
const busy = ref(false);
const error = ref<string | null>(null);
const over = ref(false);
const input = ref<HTMLInputElement | null>(null);

function add(list: FileList | null) {
  error.value = null;
  for (const f of Array.from(list ?? [])) {
    if (!/\.(eml|msg)$/i.test(f.name)) { error.value = `${f.name}: only .eml and .msg files are accepted.`; continue; }
    if (!files.value.some((x) => x.name === f.name && x.size === f.size)) files.value.push(f);
  }
}

async function submit() {
  busy.value = true;
  error.value = null;
  const done: EmailListItem[] = [];
  try {
    for (const f of files.value) {
      const form = new FormData();
      form.append("file", f);
      if (caseRef.value) form.append("case_reference", caseRef.value);
      if (notes.value) form.append("notes", notes.value);
      done.push(await api.post<EmailListItem>("/api/emails/", form));
    }
    emit("uploaded", done);
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "Upload failed.";
    if (done.length) emit("uploaded", done);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div class="fixed inset-0 z-50 flex items-start justify-center bg-black/50 p-4 pt-[10vh]" @mousedown.self="emit('close')">
    <div class="panel w-full max-w-lg shadow-2xl" role="dialog" aria-modal="true" aria-label="Upload emails">
      <div class="panel-header">
        <h2 class="font-semibold">Upload suspicious emails</h2>
        <button class="text-ink-400 hover:text-ink-100" aria-label="Close" @click="emit('close')"><AppIcon name="x" /></button>
      </div>
      <form class="space-y-4 p-5" @submit.prevent="submit">
        <button type="button" :class="['flex w-full flex-col items-center gap-2 rounded-xl border-2 border-dashed px-4 py-8 text-center transition',
                                       over ? 'border-accent-500 bg-accent-50' : 'border-ink-600 hover:border-accent-500']"
          @click="input?.click()" @dragover.prevent="over = true" @dragleave="over = false" @drop.prevent="over = false; add($event.dataTransfer?.files ?? null)">
          <span class="flex h-11 w-11 items-center justify-center rounded-xl bg-accent-50 text-accent-400"><AppIcon name="upload" :size="20" /></span>
          <span class="font-medium text-ink-100">Drop .eml or .msg files here, or click to choose</span>
          <span class="text-xs text-ink-400">Export the message from your mail client with full headers. Max 25 MB each.</span>
        </button>
        <input ref="input" type="file" accept=".eml,.msg,message/rfc822,application/vnd.ms-outlook" multiple class="hidden" @change="add(($event.target as HTMLInputElement).files)" />
        <ul v-if="files.length" class="space-y-1">
          <li v-for="(f, i) in files" :key="f.name + f.size" class="flex items-center gap-2 rounded-lg bg-ink-800 px-3 py-2">
            <AppIcon name="mail" class="text-ink-400" />
            <span class="min-w-0 flex-1 truncate">{{ f.name }}</span>
            <span class="text-xs text-ink-400">{{ formatBytes(f.size) }}</span>
            <button type="button" class="text-ink-400 hover:text-red-300" :aria-label="`Remove ${f.name}`" @click="files.splice(i, 1)"><AppIcon name="x" :size="14" /></button>
          </li>
        </ul>
        <div class="grid gap-3 sm:grid-cols-2">
          <div>
            <label class="label" for="up-case">Case reference</label>
            <input id="up-case" v-model="caseRef" class="input" maxlength="128" placeholder="IR-2026-042" />
          </div>
          <div>
            <label class="label" for="up-notes">Notes</label>
            <input id="up-notes" v-model="notes" class="input" placeholder="Reported by finance" />
          </div>
        </div>
        <ErrorBanner :message="error" />
        <div class="flex justify-end gap-2">
          <button type="button" class="btn-ghost" @click="emit('close')">Cancel</button>
          <button class="btn-primary" :disabled="!files.length || busy">
            <AppIcon name="upload" /> {{ busy ? "Uploading…" : `Analyse ${files.length || ""} ${files.length === 1 ? "email" : "emails"}` }}
          </button>
        </div>
      </form>
    </div>
  </div>
</template>
