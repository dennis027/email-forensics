<script setup lang="ts">
// Indicators across all emails: which domains, links, IPs, senders and files recur, and how bad
// the emails that carry them are. Values are always shown defanged; click a row to see the emails.
import { computed, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { api, ApiError } from "@/api/client";
import type { IndicatorResponse, IndicatorType } from "@/api/types";
import { defang, relativeTime, formatDateTime } from "@/utils/format";
import CopyText from "@/components/CopyText.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import SegmentedTabs from "@/components/SegmentedTabs.vue";
import VerdictBadge from "@/components/VerdictBadge.vue";

const route = useRoute();
const router = useRouter();
const TYPES: { value: IndicatorType; label: string; pivot: string; help: string }[] = [
  { value: "domain", label: "Link domains", pivot: "domain", help: "Registered domains of links in the bodies and attachments." },
  { value: "url", label: "Links", pivot: "url", help: "Full links (tracking/safe-link wrappers removed)." },
  { value: "ip", label: "Origin IPs", pivot: "origin_ip", help: "First public IP in each email's Received chain." },
  { value: "sender", label: "Senders", pivot: "from_address", help: "From addresses. 'Flagged' counts emails rated phishing or malicious." },
  { value: "hash", label: "Attachment hashes", pivot: "attachment_sha256", help: "SHA-256 of attachments. Hunt for these on endpoints." },
];
const kind = ref<IndicatorType>((route.query.type as IndicatorType) || "domain");
const search = ref(String(route.query.search ?? ""));
const shared = ref(route.query.shared === "1");
const data = ref<IndicatorResponse | null>(null);
const error = ref<string | null>(null);
const loading = ref(false);

async function load() {
  loading.value = true;
  router.replace({ query: { type: kind.value, ...(search.value ? { search: search.value } : {}), ...(shared.value ? { shared: "1" } : {}) } });
  try {
    data.value = await api.get<IndicatorResponse>("/api/indicators/", { type: kind.value, search: search.value || undefined, shared: shared.value ? 1 : undefined });
    error.value = null;
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "Could not load indicators.";
  } finally {
    loading.value = false;
  }
}
watch([kind, shared], load, { immediate: true });
let timer: ReturnType<typeof setTimeout> | undefined;
watch(search, () => { clearTimeout(timer); timer = setTimeout(load, 300); });

const tabs = computed(() => TYPES.map((t) => ({ value: t.value, label: t.label, count: data.value?.counts[t.value] ?? null })));
const current = computed(() => TYPES.find((t) => t.value === kind.value)!);
const open = (value: string) => router.push({ path: "/emails", query: { [current.value.pivot]: value } });
</script>

<template>
  <div class="page">
    <header>
      <h1 class="page-title">Indicators</h1>
      <p class="page-subtitle">Indicators from completed analyses across all your emails. Recurring ones tie separate reports to one campaign.</p>
    </header>
    <ErrorBanner :message="error" />

    <div class="panel overflow-hidden">
      <div class="flex flex-wrap items-center justify-between gap-3 border-b border-ink-700 p-4">
        <SegmentedTabs v-model="kind" :options="tabs" />
        <div class="flex items-center gap-3">
          <label class="flex items-center gap-2 text-sm text-ink-300"><input v-model="shared" type="checkbox" class="accent-accent-500" /> In 2+ emails</label>
          <input v-model="search" class="input !w-60" placeholder="Search" aria-label="Search indicators" />
        </div>
      </div>
      <p class="border-b border-ink-700 px-5 py-2.5 text-xs text-ink-400">{{ current.help }} Shown defanged and never clickable; use the copy button for the real value.</p>
      <div class="overflow-x-auto">
        <table v-if="data?.results.length" class="w-full">
          <thead class="border-b border-ink-700"><tr>
            <th class="table-th">Indicator</th><th class="table-th">Emails</th><th class="table-th">Worst verdict</th>
            <th class="table-th">Highest score</th><th class="table-th">{{ kind === "sender" ? "Phishing/malicious" : "Flagged" }}</th><th class="table-th">Last seen</th><th class="table-th" />
          </tr></thead>
          <tbody class="divide-y divide-ink-700">
            <tr v-for="r in data.results" :key="r.value" class="hover:bg-ink-850">
              <td class="table-td max-w-xl text-xs">
                <CopyText :value="r.value" :label="defang(r.value)" />
                <div v-if="r.label" class="mt-0.5 text-[11px] text-ink-400">{{ r.label }}</div>
              </td>
              <td class="table-td tabular-nums"><span :class="r.emails > 1 && 'font-semibold text-ink-100'">{{ r.emails }}</span></td>
              <td class="table-td"><VerdictBadge :verdict="r.worst_verdict" /></td>
              <td class="table-td tabular-nums">{{ r.max_risk }}</td>
              <td class="table-td tabular-nums"><span :class="r.flagged ? 'text-orange-300' : 'text-ink-500'">{{ r.flagged }}</span></td>
              <td class="table-td whitespace-nowrap text-xs" :title="formatDateTime(r.last_seen)">{{ relativeTime(r.last_seen) }}</td>
              <td class="table-td text-right"><button class="whitespace-nowrap text-xs font-medium text-accent-400 hover:underline" @click="open(r.value)">View emails →</button></td>
            </tr>
          </tbody>
        </table>
        <EmptyState v-else-if="data && !loading" icon="intel" :title="search || shared ? 'Nothing matches' : 'No indicators yet'"
          :description="search || shared ? 'Try clearing the search or the 2+ filter.' : 'Indicators appear when an analysis completes.'" />
      </div>
      <p v-if="data?.truncated" class="border-t border-ink-700 px-5 py-2.5 text-xs text-ink-400">Showing the first 500. Search to narrow down.</p>
    </div>
  </div>
</template>
