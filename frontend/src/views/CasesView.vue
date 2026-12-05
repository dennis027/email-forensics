<script setup lang="ts">
// Emails grouped by case reference, with the worst verdict in each case.
import { computed, onMounted, ref } from "vue";
import { useRouter } from "vue-router";
import { api, ApiError } from "@/api/client";
import { VERDICT_LABEL, type CaseRow, type Verdict } from "@/api/types";
import { relativeTime, formatDateTime } from "@/utils/format";
import AppIcon from "@/components/AppIcon.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import StatCard from "@/components/StatCard.vue";
import VerdictBadge from "@/components/VerdictBadge.vue";

const router = useRouter();
const rows = ref<CaseRow[] | null>(null);
const error = ref<string | null>(null);
const filter = ref("");

onMounted(async () => {
  try {
    rows.value = (await api.get<{ results: CaseRow[] }>("/api/cases/")).results;
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "Could not load cases.";
  }
});

const named = computed(() => (rows.value ?? []).filter((r) => r.case_reference));
const unassigned = computed(() => rows.value?.find((r) => !r.case_reference) ?? null);
const shown = computed(() => named.value.filter((r) => !filter.value || r.case_reference.toLowerCase().includes(filter.value.toLowerCase())));
const openCases = computed(() => named.value.filter((r) => ["malicious", "phishing"].includes(r.worst_verdict)).length);
const BAR: [Verdict, string][] = [["malicious", "bg-red-500"], ["phishing", "bg-orange-500"], ["suspicious", "bg-amber-400"], ["clean", "bg-emerald-500"], ["pending", "bg-ink-500"]];
const open = (ref: string) => router.push({ path: "/emails", query: { case_reference: ref } });
</script>

<template>
  <div class="page">
    <header>
      <h1 class="page-title">Cases</h1>
      <p class="page-subtitle">Emails grouped by their case reference. Set the reference when uploading, or edit it on an email.</p>
    </header>
    <ErrorBanner :message="error" />

    <section v-if="rows" class="grid gap-4 sm:grid-cols-3">
      <StatCard label="Cases" :value="named.length" icon="case" tone="blue" />
      <StatCard label="With phishing or malware" :value="openCases" icon="alert" tone="rose" />
      <StatCard label="Emails without a case" :value="unassigned?.total ?? 0" icon="mail" tone="slate" />
    </section>

    <div class="panel overflow-x-auto">
      <div class="flex items-center justify-between gap-3 border-b border-ink-700 p-4">
        <h2 class="panel-title">All cases</h2>
        <input v-model="filter" class="input !w-64" placeholder="Filter by reference" aria-label="Filter cases" />
      </div>
      <table v-if="shown.length" class="w-full">
        <thead class="border-b border-ink-700"><tr>
          <th class="table-th">Case</th><th class="table-th">Worst verdict</th><th class="table-th">Emails</th>
          <th class="table-th w-1/4">Breakdown</th><th class="table-th">Highest score</th><th class="table-th">Last upload</th>
        </tr></thead>
        <tbody class="divide-y divide-ink-700">
          <tr v-for="r in shown" :key="r.case_reference" class="cursor-pointer hover:bg-ink-850" @click="open(r.case_reference)">
            <td class="table-td"><span class="flex items-center gap-2 font-medium text-ink-100"><AppIcon name="case" class="text-ink-400" />{{ r.case_reference }}</span></td>
            <td class="table-td"><VerdictBadge :verdict="r.worst_verdict" /></td>
            <td class="table-td tabular-nums">{{ r.total }}<span v-if="r.in_progress" class="ml-1 text-xs text-ink-400">({{ r.in_progress }} running)</span></td>
            <td class="table-td">
              <div class="flex h-2 overflow-hidden rounded-full bg-ink-800" :title="BAR.map(([k]) => `${VERDICT_LABEL[k]}: ${r.by_verdict[k]}`).join(' · ')">
                <div v-for="[k, c] in BAR" :key="k" :class="c" :style="{ width: `${(r.by_verdict[k] / r.total) * 100}%` }" />
              </div>
            </td>
            <td class="table-td tabular-nums">{{ r.max_risk }}</td>
            <td class="table-td whitespace-nowrap text-xs" :title="formatDateTime(r.last_activity)">{{ relativeTime(r.last_activity) }}</td>
          </tr>
        </tbody>
      </table>
      <EmptyState v-else-if="rows" icon="case" :title="filter ? 'No case matches' : 'No cases yet'"
        description="Give uploads a case reference (e.g. INC-2026-014) to group related emails here." />
      <button v-if="unassigned" class="w-full border-t border-ink-700 px-5 py-3 text-left text-sm text-accent-400 hover:bg-ink-850"
        @click="router.push('/emails')">{{ unassigned.total }} email(s) without a case reference →</button>
    </div>
  </div>
</template>
