<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { useRouter } from "vue-router";
import { api, ApiError } from "@/api/client";
import { IN_PROGRESS, VERDICT_LABEL, type EmailListItem, type Paginated, type Summary, type Verdict } from "@/api/types";
import { relativeTime } from "@/utils/format";
import { usePoll } from "@/utils/poll";
import AppIcon from "@/components/AppIcon.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import StatCard from "@/components/StatCard.vue";
import StatusBadge from "@/components/StatusBadge.vue";
import UploadModal from "@/components/UploadModal.vue";
import VerdictBadge from "@/components/VerdictBadge.vue";
import { useAuth } from "@/stores/auth";

const auth = useAuth();
const router = useRouter();
const summary = ref<Summary | null>(null);
const recent = ref<EmailListItem[]>([]);
const error = ref<string | null>(null);
const uploading = ref(false);

async function load() {
  try {
    const [s, r] = await Promise.all([
      api.get<Summary>("/api/emails/summary/"),
      api.get<Paginated<EmailListItem>>("/api/emails/", { page_size: 8 }),
    ]);
    summary.value = s;
    recent.value = r.results.slice(0, 8);
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "Could not load the dashboard.";
  }
}
onMounted(load);
const inProgress = computed(() => IN_PROGRESS.reduce((n, s) => n + (summary.value?.by_status[s] ?? 0), 0));
usePoll(load, () => inProgress.value > 0, 4000);

const v = (k: Verdict) => summary.value?.by_verdict[k] ?? 0;
const ORDER: Verdict[] = ["malicious", "phishing", "suspicious", "clean", "pending"];
const BAR: Record<Verdict, string> = { malicious: "bg-red-500", phishing: "bg-orange-500", suspicious: "bg-amber-400", clean: "bg-emerald-500", pending: "bg-ink-500" };
const risky = computed(() => recent.value.filter((e) => ["malicious", "phishing"].includes(e.verdict)));
</script>

<template>
  <div class="page">
    <header class="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 class="page-title">Welcome, {{ auth.user?.display_name }}</h1>
        <p class="page-subtitle">Reported emails you can see, and how they were classified.</p>
      </div>
      <button class="btn-primary" @click="uploading = true"><AppIcon name="upload" /> Upload emails</button>
    </header>
    <ErrorBanner :message="error" />

    <section v-if="summary" class="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <StatCard label="Emails analysed" :value="summary.total" icon="mail" tone="blue" :sub="inProgress ? `${inProgress} in progress` : undefined" />
      <StatCard label="Malicious" :value="v('malicious')" icon="alert" tone="rose" sub="payload found" />
      <StatCard label="Likely phishing" :value="v('phishing')" icon="hunt" tone="orange" />
      <StatCard label="Suspicious" :value="v('suspicious')" icon="shield" tone="amber" :sub="`${v('clean')} likely clean`" />
    </section>

    <div v-if="summary && summary.total" class="grid gap-5 xl:grid-cols-3">
      <section class="panel xl:col-span-1">
        <div class="panel-header"><h2 class="panel-title">Verdicts</h2></div>
        <div class="space-y-4 p-5">
          <div class="flex h-3 overflow-hidden rounded-full bg-ink-800">
            <div v-for="k in ORDER" :key="k" :class="BAR[k]" :style="{ width: `${(v(k) / summary.total) * 100}%` }" :title="`${VERDICT_LABEL[k]}: ${v(k)}`" />
          </div>
          <ul class="space-y-2">
            <li v-for="k in ORDER" :key="k">
              <RouterLink :to="{ path: '/emails', query: { verdict: k } }" class="flex items-center gap-2 rounded-lg px-2 py-1.5 hover:bg-ink-800">
                <span :class="['h-2.5 w-2.5 rounded-full', BAR[k]]" />
                <span class="text-ink-200">{{ VERDICT_LABEL[k] }}</span>
                <span class="ml-auto font-semibold tabular-nums text-ink-100">{{ v(k) }}</span>
              </RouterLink>
            </li>
          </ul>
          <p v-if="risky.length" class="rounded-lg bg-orange-500/10 px-3 py-2 text-xs text-orange-300">
            {{ risky.length }} recent {{ risky.length === 1 ? "email needs" : "emails need" }} a response: block the senders and links, and check who clicked.
          </p>
        </div>
      </section>

      <section class="panel overflow-hidden xl:col-span-2">
        <div class="panel-header">
          <h2 class="panel-title">Recent emails</h2>
          <RouterLink to="/emails" class="text-xs font-medium text-accent-400 hover:underline">View all →</RouterLink>
        </div>
        <ul class="divide-y divide-ink-700">
          <li v-for="e in recent" :key="e.id">
            <button class="flex w-full items-center gap-3 px-5 py-3 text-left hover:bg-ink-850" @click="router.push(`/emails/${e.id}`)">
              <span class="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-accent-50 text-accent-400"><AppIcon name="mail" /></span>
              <span class="min-w-0 flex-1">
                <span class="block truncate font-medium text-ink-100">{{ e.subject || e.original_filename }}</span>
                <span class="block truncate text-xs text-ink-400">{{ e.from_address || "—" }}</span>
              </span>
              <StatusBadge v-if="e.status !== 'completed'" :status="e.status" />
              <VerdictBadge v-else :verdict="e.verdict" />
              <span class="hidden w-20 text-right text-xs text-ink-400 sm:block">{{ relativeTime(e.created_at) }}</span>
            </button>
          </li>
        </ul>
      </section>
    </div>

    <section v-else-if="summary" class="panel">
      <EmptyState icon="mail" title="No emails yet" description="Upload a reported email (.eml or .msg, with full headers) to get a verdict with the evidence behind it.">
        <button class="btn-primary" @click="uploading = true"><AppIcon name="upload" /> Upload emails</button>
      </EmptyState>
    </section>
    <UploadModal v-if="uploading" @close="uploading = false" @uploaded="(i) => { uploading = false; i.length === 1 ? router.push(`/emails/${i[0].id}`) : load(); }" />
  </div>
</template>
