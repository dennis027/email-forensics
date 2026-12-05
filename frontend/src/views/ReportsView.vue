<script setup lang="ts">
// Investigation reports: one per completed analysis, downloadable as HTML, Markdown or JSON,
// plus an IOC CSV for blocklists.
import { computed, ref, watch } from "vue";
import { useRouter } from "vue-router";
import { api, ApiError } from "@/api/client";
import type { EmailListItem, Paginated } from "@/api/types";
import { formatDateTime } from "@/utils/format";
import AppIcon from "@/components/AppIcon.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import VerdictBadge from "@/components/VerdictBadge.vue";

const router = useRouter();
const data = ref<Paginated<EmailListItem> | null>(null);
const error = ref<string | null>(null);
const search = ref("");
const pageNo = ref(1);

async function load() {
  try {
    data.value = await api.get<Paginated<EmailListItem>>("/api/emails/", { status: "completed", search: search.value || undefined, page: pageNo.value });
    error.value = null;
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "Could not load reports.";
  }
}
watch(pageNo, load, { immediate: true });
let timer: ReturnType<typeof setTimeout> | undefined;
watch(search, () => { clearTimeout(timer); timer = setTimeout(() => { pageNo.value = 1; load(); }, 300); });
const pages = computed(() => (data.value ? Math.max(1, Math.ceil(data.value.count / 25)) : 1));

async function download(e: EmailListItem, output: "html" | "md" | "json" | "csv") {
  try {
    if (output === "csv") await api.download(`/api/emails/${e.id}/iocs/`, { output: "csv" }, `iocs-${e.id}.csv`);
    else await api.download(`/api/emails/${e.id}/report/`, { output, download: output === "json" ? undefined : 1 }, `phishing-report-${e.id}.${output}`);
  } catch (err) {
    error.value = err instanceof ApiError ? err.message : "Download failed.";
  }
}
</script>

<template>
  <div class="page">
    <header>
      <h1 class="page-title">Reports</h1>
      <p class="page-subtitle">An investigation report for every completed analysis: verdict, evidence, authentication, routing and IOCs.</p>
    </header>
    <ErrorBanner :message="error" />

    <div class="panel overflow-hidden">
      <div class="flex items-center justify-between gap-3 border-b border-ink-700 p-4">
        <h2 class="panel-title">Completed analyses<span v-if="data" class="ml-2 text-ink-400">{{ data.count }}</span></h2>
        <input v-model="search" class="input !w-72" placeholder="Subject, sender or file" aria-label="Search reports" />
      </div>
      <div class="overflow-x-auto">
        <table v-if="data?.results.length" class="w-full">
          <thead class="border-b border-ink-700"><tr>
            <th class="table-th">Email</th><th class="table-th">Verdict</th><th class="table-th">Case</th><th class="table-th">Analysed</th><th class="table-th text-right">Download</th>
          </tr></thead>
          <tbody class="divide-y divide-ink-700">
            <tr v-for="e in data.results" :key="e.id" class="hover:bg-ink-850">
              <td class="table-td max-w-md">
                <button class="flex items-center gap-2 text-left font-medium text-ink-100 hover:text-accent-400" @click="router.push({ path: `/emails/${e.id}` })">
                  <AppIcon name="report" class="shrink-0 text-ink-400" /><span class="truncate">{{ e.subject || "(no subject)" }}</span>
                </button>
                <div class="ml-6 truncate text-xs text-ink-400">{{ e.from_address || "unknown sender" }}</div>
              </td>
              <td class="table-td"><VerdictBadge :verdict="e.verdict" /> <span class="ml-1 text-xs tabular-nums text-ink-400">{{ e.risk_score }}</span></td>
              <td class="table-td mono text-xs">{{ e.case_reference || "—" }}</td>
              <td class="table-td whitespace-nowrap text-xs">{{ formatDateTime(e.analyzed_at) }}</td>
              <td class="table-td">
                <div class="flex justify-end gap-1">
                  <button class="btn-ghost !px-2 !py-1 text-xs" @click="download(e, 'html')"><AppIcon name="download" :size="13" /> HTML</button>
                  <button class="btn-ghost !px-2 !py-1 text-xs" @click="download(e, 'md')">MD</button>
                  <button class="btn-ghost !px-2 !py-1 text-xs" @click="download(e, 'json')">JSON</button>
                  <button class="btn-ghost !px-2 !py-1 text-xs" title="Indicators of compromise for blocklists" @click="download(e, 'csv')">IOC CSV</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
        <EmptyState v-else-if="data" icon="report" :title="search ? 'Nothing matches' : 'No reports yet'" description="Reports are available once an analysis completes." />
      </div>
      <div v-if="pages > 1" class="flex items-center justify-end gap-2 border-t border-ink-700 p-3 text-sm">
        <button class="btn-ghost !py-1" :disabled="pageNo <= 1" @click="pageNo--">Previous</button>
        <span class="text-ink-400">{{ pageNo }} / {{ pages }}</span>
        <button class="btn-ghost !py-1" :disabled="pageNo >= pages" @click="pageNo++">Next</button>
      </div>
    </div>
  </div>
</template>
