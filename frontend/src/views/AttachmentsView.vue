<script setup lang="ts">
// Every attachment across the caller's emails, with triage, YARA and VirusTotal results.
import { computed, ref, watch } from "vue";
import { useRouter } from "vue-router";
import { api, ApiError } from "@/api/client";
import type { AttachmentRow, Paginated, Severity } from "@/api/types";
import { formatBytes, relativeTime } from "@/utils/format";
import AppIcon from "@/components/AppIcon.vue";
import CopyText from "@/components/CopyText.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import SegmentedTabs from "@/components/SegmentedTabs.vue";
import SeverityBadge from "@/components/SeverityBadge.vue";
import VerdictBadge from "@/components/VerdictBadge.vue";

const router = useRouter();
const flagged = ref("1");
const search = ref("");
const pageNo = ref(1);
const data = ref<Paginated<AttachmentRow> | null>(null);
const error = ref<string | null>(null);

async function load() {
  try {
    data.value = await api.get<Paginated<AttachmentRow>>("/api/attachments/", { flagged: flagged.value || undefined, search: search.value || undefined, page: pageNo.value });
    error.value = null;
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "Could not load attachments.";
  }
}
watch([flagged, pageNo], load, { immediate: true });
watch(flagged, () => (pageNo.value = 1));
let timer: ReturnType<typeof setTimeout> | undefined;
watch(search, () => { clearTimeout(timer); timer = setTimeout(() => { pageNo.value = 1; load(); }, 300); });
const pages = computed(() => (data.value ? Math.max(1, Math.ceil(data.value.count / 25)) : 1));
const vt = (o: Record<string, unknown>) => o as { malicious?: number; found?: boolean };
</script>

<template>
  <div class="page">
    <header>
      <h1 class="page-title">Attachments</h1>
      <p class="page-subtitle">Files carried by reported emails. They are hashed and scanned, never opened or served back.</p>
    </header>
    <ErrorBanner :message="error" />

    <div class="panel overflow-hidden">
      <div class="flex flex-wrap items-center justify-between gap-3 border-b border-ink-700 p-4">
        <SegmentedTabs v-model="flagged" :options="[{ value: '1', label: 'Flagged' }, { value: '', label: 'All' }]" />
        <input v-model="search" class="input !w-72" placeholder="File name, type or hash" aria-label="Search attachments" />
      </div>
      <div class="overflow-x-auto">
        <table v-if="data?.results.length" class="w-full">
          <thead class="border-b border-ink-700"><tr>
            <th class="table-th">File</th><th class="table-th">SHA-256</th><th class="table-th">Detections</th>
            <th class="table-th">From email</th><th class="table-th">Uploaded</th>
          </tr></thead>
          <tbody class="divide-y divide-ink-700">
            <tr v-for="a in data.results" :key="a.id" class="hover:bg-ink-850">
              <td class="table-td">
                <div class="flex items-center gap-2"><AppIcon name="paperclip" class="text-ink-400" /><span class="min-w-[10rem] break-words font-medium text-ink-100">{{ a.filename || "(unnamed)" }}</span></div>
                <div class="mt-0.5 text-xs text-ink-400">{{ a.detected_type || a.content_type || "unknown" }} · {{ formatBytes(a.size) }}</div>
              </td>
              <td class="table-td whitespace-nowrap text-xs"><CopyText :value="a.sha256" :label="`${a.sha256.slice(0, 16)}…`" /></td>
              <td class="table-td">
                <div class="flex flex-wrap items-center gap-1">
                  <span v-if="a.is_suspicious" class="chip bg-orange-500/10 text-orange-300">suspicious type</span>
                  <span v-for="m in a.yara_matches" :key="m.rule" class="inline-flex items-center gap-1">
                    <SeverityBadge v-if="m.meta.severity" :severity="m.meta.severity as Severity" /><span class="mono text-xs text-ink-200">{{ m.rule }}</span>
                  </span>
                  <span v-if="vt(a.virustotal).malicious" class="chip bg-red-500/10 text-red-300">VT {{ vt(a.virustotal).malicious }}</span>
                  <span v-if="!a.is_suspicious && !a.yara_matches.length && !vt(a.virustotal).malicious" class="text-xs text-ink-500">none</span>
                </div>
              </td>
              <td class="table-td max-w-xs">
                <button class="block max-w-full truncate text-left text-ink-100 hover:text-accent-400" @click="router.push(`/emails/${a.email_id}`)">{{ a.email_subject || "(no subject)" }}</button>
                <div class="mt-0.5 flex items-center gap-2"><VerdictBadge :verdict="a.email_verdict" /><button class="text-xs text-accent-400 hover:underline" @click="router.push({ path: '/emails', query: { attachment_sha256: a.sha256 } })">all emails with this file</button></div>
              </td>
              <td class="table-td whitespace-nowrap text-xs">{{ relativeTime(a.email_created_at) }}</td>
            </tr>
          </tbody>
        </table>
        <EmptyState v-else-if="data" icon="paperclip" :title="flagged ? 'No flagged attachments' : 'No attachments'"
          :description="flagged ? 'Nothing was flagged by file-type checks, YARA or VirusTotal. Switch to All to see every file.' : 'None of your emails had attachments.'" />
      </div>
      <div v-if="pages > 1" class="flex items-center justify-end gap-2 border-t border-ink-700 p-3 text-sm">
        <button class="btn-ghost !py-1" :disabled="pageNo <= 1" @click="pageNo--">Previous</button>
        <span class="text-ink-400">{{ pageNo }} / {{ pages }}</span>
        <button class="btn-ghost !py-1" :disabled="pageNo >= pages" @click="pageNo++">Next</button>
      </div>
    </div>
  </div>
</template>
