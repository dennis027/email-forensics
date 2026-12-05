<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { api, ApiError } from "@/api/client";
import { IN_PROGRESS, VERDICT_LABEL, type EmailListItem, type Paginated, type Summary, type Verdict } from "@/api/types";
import { defang, formatDateTime, relativeTime } from "@/utils/format";
import { usePoll } from "@/utils/poll";
import AppIcon from "@/components/AppIcon.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import SegmentedTabs from "@/components/SegmentedTabs.vue";
import StatCard from "@/components/StatCard.vue";
import StatusBadge from "@/components/StatusBadge.vue";
import UploadModal from "@/components/UploadModal.vue";
import VerdictBadge from "@/components/VerdictBadge.vue";

const route = useRoute();
const router = useRouter();
const page = ref<Paginated<EmailListItem> | null>(null);
const summary = ref<Summary | null>(null);
const error = ref<string | null>(null);
const loading = ref(false);
const uploading = ref(false);

const q = computed(() => route.query as Record<string, string | undefined>);
const verdict = computed({
  get: () => q.value.verdict ?? "",
  set: (v: string) => setQuery({ verdict: v || undefined }),
});
const searchDraft = ref(q.value.search ?? "");
const caseDraft = ref(q.value.case_reference ?? "");
const pageNo = computed(() => Number(q.value.page ?? 1));
// Filters set by the Indicators, Cases and Attachments pages ("emails that contain X").
const PIVOTS: Record<string, string> = {
  domain: "Link domain", url: "Link", origin_ip: "Origin IP", from_address: "Sender", attachment_sha256: "Attachment SHA-256",
};
const pivot = computed(() => Object.entries(PIVOTS).filter(([k]) => q.value[k]).map(([k, label]) => ({ k, label, value: q.value[k] as string })));

function setQuery(patch: Record<string, string | undefined>, keepPage = false) {
  const next: Record<string, string> = {};
  for (const [k, v] of Object.entries({ ...q.value, ...patch, ...(keepPage ? {} : { page: undefined }), refresh: undefined })) if (v) next[k] = v;
  router.replace({ query: next });
}

async function load() {
  loading.value = true;
  try {
    const filters: Record<string, string | undefined> = { search: q.value.search, case_reference: q.value.case_reference };
    for (const k of Object.keys(PIVOTS)) filters[k] = q.value[k];
    [page.value, summary.value] = await Promise.all([
      api.get<Paginated<EmailListItem>>("/api/emails/", { ...filters, verdict: q.value.verdict, page: pageNo.value }),
      api.get<Summary>("/api/emails/summary/", filters),
    ]);
    error.value = null;
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "Could not load emails.";
  } finally {
    loading.value = false;
  }
}
onMounted(load);
watch(() => route.fullPath, () => {
  searchDraft.value = q.value.search ?? "";
  load();
});
const inProgress = computed(() => IN_PROGRESS.reduce((n, s) => n + (summary.value?.by_status[s] ?? 0), 0));
usePoll(load, () => inProgress.value > 0, 3000);

const ORDER: Verdict[] = ["malicious", "phishing", "suspicious", "clean", "pending"];
const tabs = computed(() => [
  { value: "", label: "All", count: summary.value?.total ?? null },
  ...ORDER.map((k) => ({ value: k, label: VERDICT_LABEL[k], count: summary.value?.by_verdict[k] ?? 0 })),
]);
const totalPages = computed(() => (page.value ? Math.max(1, Math.ceil(page.value.count / 25)) : 1));
const v = (k: Verdict) => summary.value?.by_verdict[k] ?? 0;
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">Emails</h1>
        <p class="page-subtitle">Every reported email, its verdict and the evidence behind it.</p>
      </div>
      <button class="btn-primary" @click="uploading = true"><AppIcon name="upload" /> Upload emails</button>
    </header>

    <section v-if="summary" class="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <StatCard label="Emails" :value="summary.total" icon="mail" tone="blue" />
      <StatCard label="Malicious or phishing" :value="v('malicious') + v('phishing')" icon="alert" tone="rose" :sub="`${v('malicious')} with a payload`" />
      <StatCard label="Suspicious" :value="v('suspicious')" icon="shield" tone="amber" />
      <StatCard label="In progress" :value="inProgress" icon="refresh" tone="violet" :sub="summary.by_status.failed ? `${summary.by_status.failed} failed` : undefined" />
    </section>
    <ErrorBanner :message="error" />
    <div v-if="pivot.length" class="flex flex-wrap items-center gap-2 text-sm">
      <span class="text-ink-400">Emails containing</span>
      <span v-for="p in pivot" :key="p.k" class="chip gap-1.5 bg-accent-50 text-accent-400">
        {{ p.label }}: <span class="mono max-w-[28rem] truncate">{{ defang(p.value) }}</span>
        <button class="hover:text-ink-100" :aria-label="`Clear ${p.label} filter`" @click="setQuery({ [p.k]: undefined })"><AppIcon name="x" :size="12" /></button>
      </span>
    </div>

    <div class="panel overflow-hidden">
      <div class="flex flex-wrap items-center justify-between gap-3 border-b border-ink-700 p-4">
        <SegmentedTabs v-model="verdict" :options="tabs" />
        <form class="flex flex-wrap items-center gap-2" @submit.prevent="setQuery({ search: searchDraft || undefined, case_reference: caseDraft || undefined })">
          <input v-model="caseDraft" class="input w-40" placeholder="Case reference" aria-label="Case reference" />
          <div class="relative w-64">
            <input v-model="searchDraft" class="input pr-9" placeholder="Subject, sender or file" aria-label="Search" />
            <AppIcon name="search" class="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-ink-400" />
          </div>
          <button class="btn-ghost">Filter</button>
        </form>
      </div>
      <div class="overflow-x-auto">
        <table v-if="page && page.results.length" class="w-full">
          <thead class="border-b border-ink-700">
            <tr>
              <th class="table-th">Email</th><th class="table-th">Sender</th><th class="table-th">Verdict</th>
              <th class="table-th">Risk</th><th class="table-th">Case</th><th class="table-th">Uploaded</th><th class="table-th" />
            </tr>
          </thead>
          <tbody class="divide-y divide-ink-700">
            <tr v-for="e in page.results" :key="e.id" class="cursor-pointer hover:bg-ink-850" @click="router.push(`/emails/${e.id}`)">
              <td class="table-td">
                <div class="flex items-center gap-3">
                  <span class="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-accent-50 text-accent-400"><AppIcon name="mail" /></span>
                  <div class="min-w-0">
                    <div class="max-w-md truncate font-medium text-ink-100">{{ e.subject || "(no subject)" }}</div>
                    <div class="max-w-md truncate text-xs text-ink-400">{{ e.original_filename }} · {{ e.file_type.toUpperCase() }}</div>
                  </div>
                </div>
              </td>
              <td class="table-td max-w-[16rem] truncate">{{ e.from_address || "—" }}</td>
              <td class="table-td">
                <VerdictBadge v-if="e.status === 'completed'" :verdict="e.verdict" />
                <StatusBadge v-else :status="e.status" />
              </td>
              <td class="table-td">
                <div v-if="e.status === 'completed'" class="flex items-center gap-2">
                  <div class="h-1.5 w-16 overflow-hidden rounded-full bg-ink-700">
                    <div :class="['h-full', e.risk_score >= 45 ? 'bg-orange-500' : e.risk_score >= 20 ? 'bg-amber-400' : 'bg-emerald-500']" :style="{ width: `${e.risk_score}%` }" />
                  </div>
                  <span class="tabular-nums text-xs">{{ e.risk_score }}</span>
                </div>
                <span v-else class="text-ink-500">—</span>
              </td>
              <td class="table-td mono text-xs">{{ e.case_reference || "—" }}</td>
              <td class="table-td whitespace-nowrap text-ink-400" :title="formatDateTime(e.created_at)">{{ relativeTime(e.created_at) }}<div class="text-[11px]">{{ e.uploaded_by }}</div></td>
              <td class="table-td text-right"><RouterLink :to="`/emails/${e.id}`" class="btn-ghost !px-3 !py-1.5" @click.stop>Open</RouterLink></td>
            </tr>
          </tbody>
        </table>
        <EmptyState v-else-if="!loading" icon="mail" :title="q.search || q.verdict || q.case_reference || pivot.length ? 'No emails match' : 'No emails yet'"
          :description="q.search || q.verdict || q.case_reference || pivot.length ? 'Try clearing a filter.' : 'Upload a reported email to analyse it.'">
          <button v-if="!(q.search || q.verdict || q.case_reference || pivot.length)" class="btn-primary" @click="uploading = true"><AppIcon name="upload" /> Upload emails</button>
        </EmptyState>
      </div>
      <div v-if="page && page.count > 25" class="flex items-center justify-between border-t border-ink-700 px-4 py-3 text-ink-400">
        <span>{{ page.count }} emails</span>
        <div class="flex items-center gap-2">
          <button class="btn-ghost !py-1.5" :disabled="pageNo <= 1" @click="setQuery({ page: String(pageNo - 1) }, true)">Previous</button>
          <span>Page {{ pageNo }} / {{ totalPages }}</span>
          <button class="btn-ghost !py-1.5" :disabled="pageNo >= totalPages" @click="setQuery({ page: String(pageNo + 1) }, true)">Next</button>
        </div>
      </div>
    </div>
    <UploadModal v-if="uploading" @close="uploading = false" @uploaded="(i) => { uploading = false; i.length === 1 ? router.push(`/emails/${i[0].id}`) : load(); }" />
  </div>
</template>
