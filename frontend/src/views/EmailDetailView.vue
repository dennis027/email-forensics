<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { useRouter } from "vue-router";
import { api, ApiError } from "@/api/client";
import { CATEGORY_LABEL, IN_PROGRESS, type Category, type EmailDetail, type Severity } from "@/api/types";
import { defang, formatBytes, formatDateTime } from "@/utils/format";
import { usePoll } from "@/utils/poll";
import AppIcon from "@/components/AppIcon.vue";
import CopyText from "@/components/CopyText.vue";
import EmptyState from "@/components/EmptyState.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import ScoreRing from "@/components/ScoreRing.vue";
import SegmentedTabs from "@/components/SegmentedTabs.vue";
import SeverityBadge from "@/components/SeverityBadge.vue";
import StatusBadge from "@/components/StatusBadge.vue";
import VerdictBadge from "@/components/VerdictBadge.vue";

const props = defineProps<{ id: string }>();
const router = useRouter();
const e = ref<EmailDetail | null>(null);
const error = ref<string | null>(null);
const notice = ref<string | null>(null);
const tab = ref("overview");

async function load() {
  try {
    e.value = await api.get<EmailDetail>(`/api/emails/${props.id}/`);
    error.value = null;
  } catch (err) {
    error.value = err instanceof ApiError ? (err.status === 404 ? "This email doesn't exist, or it isn't yours." : err.message) : "Could not load.";
  }
}
onMounted(load);
const busy = computed(() => !!e.value && IN_PROGRESS.includes(e.value.status));
usePoll(load, () => busy.value, 2500);

// --- tabs ---------------------------------------------------------------------------------
const tabs = computed(() => {
  const d = e.value;
  return [
    { value: "overview", label: "Overview" },
    { value: "findings", label: "Findings", count: d?.findings.length ?? null },
    { value: "auth", label: "Authentication" },
    { value: "routing", label: "Received chain", count: d?.received_hops.length ?? null },
    { value: "links", label: "Links", count: d?.urls.length ?? null },
    { value: "attachments", label: "Attachments", count: d?.attachments.length ?? null },
    { value: "headers", label: "Headers" },
    { value: "iocs", label: "IOCs" },
    { value: "report", label: "Report" },
  ];
});

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const keyFindings = computed(() => (e.value?.findings ?? []).filter((f) => ["critical", "high"].includes(f.severity)).slice(0, 6));
const byCategory = computed(() => {
  const groups = new Map<Category, EmailDetail["findings"]>();
  for (const f of e.value?.findings ?? []) groups.set(f.category, [...(groups.get(f.category) ?? []), f]);
  return [...groups.entries()].sort((a, b) => Math.max(...b[1].map((f) => f.score)) - Math.max(...a[1].map((f) => f.score)));
});
const sevCount = computed(() => Object.fromEntries(SEV_ORDER.map((s) => [s, (e.value?.findings ?? []).filter((f) => f.severity === s).length])));

// --- authentication ------------------------------------------------------------------------
const auth = computed(() => e.value?.authentication ?? {});
function resultTone(r: string | undefined) {
  if (!r) return "text-ink-400";
  if (r === "pass") return "text-emerald-300";
  if (["fail", "permerror", "softfail"].includes(r)) return "text-red-300";
  return "text-amber-300";
}
const authCards = computed(() => [
  { k: "SPF", result: auth.value.spf?.result, aligned: auth.value.spf?.aligned, detail: auth.value.spf?.mailfrom_domain ? `MAIL FROM ${auth.value.spf.mailfrom_domain}` : "" },
  { k: "DKIM", result: auth.value.dkim?.results?.[0]?.result, aligned: auth.value.dkim?.aligned,
    detail: (auth.value.dkim?.results ?? []).filter((r) => r.domain).map((r) => `d=${r.domain}${r.selector ? ` s=${r.selector}` : ""}`).join(", ") },
  { k: "DMARC", result: auth.value.dmarc?.result, aligned: auth.value.dmarc_alignment_pass, detail: auth.value.dmarc?.policy ? `policy ${auth.value.dmarc.policy}` : "" },
]);

// --- lazily loaded tabs ----------------------------------------------------------------------
const headers = ref<[string, string][] | null>(null);
const headerFilter = ref("");
interface Iocs { sender_address: string; reply_to: string; return_path: string; origin_ip: string; message_id: string; urls: string[]; domains: string[]; attachments: { filename: string; sha256: string; md5: string }[] }
const iocs = ref<Iocs | null>(null);
const reportHtml = ref<string | null>(null);
const tabError = ref<string | null>(null);

watch([tab, () => e.value?.status], async () => {
  tabError.value = null;
  try {
    if (tab.value === "headers" && !headers.value) headers.value = (await api.get<{ headers: [string, string][] }>(`/api/emails/${props.id}/headers/`)).headers;
    if (tab.value === "iocs" && !iocs.value && e.value?.status === "completed") iocs.value = await api.get<Iocs>(`/api/emails/${props.id}/iocs/`);
    if (tab.value === "report" && !reportHtml.value && e.value?.status === "completed") reportHtml.value = await api.text(`/api/emails/${props.id}/report/`, { output: "html" });
  } catch (err) {
    tabError.value = err instanceof ApiError ? err.message : "Could not load this tab.";
  }
});
const shownHeaders = computed(() => {
  const f = headerFilter.value.toLowerCase();
  return (headers.value ?? []).filter(([n, val]) => !f || n.toLowerCase().includes(f) || val.toLowerCase().includes(f));
});

// --- actions -------------------------------------------------------------------------------------
const editing = ref(false);
const draft = ref({ case_reference: "", notes: "" });
function startEdit() {
  draft.value = { case_reference: e.value?.case_reference ?? "", notes: e.value?.notes ?? "" };
  editing.value = true;
}
async function saveEdit() {
  try {
    e.value = await api.patch<EmailDetail>(`/api/emails/${props.id}/`, draft.value);
    editing.value = false;
  } catch (err) {
    error.value = err instanceof ApiError ? err.message : "Could not save.";
  }
}
async function reanalyze() {
  try {
    await api.post(`/api/emails/${props.id}/reanalyze/`);
    notice.value = "Re-analysis queued.";
    headers.value = iocs.value = reportHtml.value = null;
    await load();
  } catch (err) {
    error.value = err instanceof ApiError ? err.message : "Could not re-analyse.";
  }
}
async function remove() {
  if (!confirm("Delete this email and its analysis? This cannot be undone.")) return;
  try {
    await api.del(`/api/emails/${props.id}/`);
    router.push("/emails");
  } catch (err) {
    error.value = err instanceof ApiError ? err.message : "Could not delete.";
  }
}
async function download(output: string, ext: string) {
  try {
    if (output === "csv") await api.download(`/api/emails/${props.id}/iocs/`, { output: "csv" }, `iocs-${props.id}.csv`);
    else await api.download(`/api/emails/${props.id}/report/`, { output, download: output === "json" ? undefined : 1 }, `phishing-report-${props.id}.${ext}`);
  } catch (err) {
    error.value = err instanceof ApiError ? err.message : "Download failed.";
  }
}
const vt = (o: Record<string, unknown>) => o as { malicious?: number; suspicious?: number; harmless?: number; undetected?: number; error?: string; found?: boolean };
</script>

<template>
  <div class="page">
    <RouterLink to="/emails" class="inline-flex items-center gap-1 text-sm text-ink-400 hover:text-ink-100">← All emails</RouterLink>
    <ErrorBanner :message="error" />
    <p v-if="notice" class="rounded-lg border border-accent-500/30 bg-accent-50 px-3 py-2 text-accent-400">{{ notice }}</p>

    <template v-if="e">
      <!-- Header card -->
      <section class="panel p-5">
        <div class="flex flex-wrap items-start gap-5">
          <ScoreRing v-if="e.status === 'completed'" :score="e.risk_score" />
          <span v-else class="flex h-[72px] w-[72px] items-center justify-center rounded-full bg-accent-50 text-accent-400"><AppIcon name="refresh" :size="26" :class="busy && 'animate-spin'" /></span>
          <div class="min-w-0 flex-1">
            <div class="mb-1 flex flex-wrap items-center gap-2">
              <VerdictBadge v-if="e.status === 'completed'" :verdict="e.verdict" large />
              <StatusBadge v-else :status="e.status" />
              <span v-if="e.case_reference" class="chip bg-ink-800 text-ink-300">{{ e.case_reference }}</span>
              <span class="text-xs text-ink-400">{{ e.original_filename }} · {{ formatBytes(e.file_size) }} · uploaded by {{ e.uploaded_by }}</span>
            </div>
            <h1 class="break-words text-xl font-semibold text-ink-100">{{ e.subject || "(no subject)" }}</h1>
            <p class="mt-1 text-ink-300">
              From <span class="font-medium text-ink-100">{{ e.from_display_name || e.from_address || "—" }}</span>
              <span v-if="e.from_display_name && e.from_address" class="mono text-ink-400"> &lt;{{ e.from_address }}&gt;</span>
              <template v-if="e.to_addresses.length"> · to {{ e.to_addresses.join(", ") }}</template>
              <template v-if="e.sent_date"> · {{ formatDateTime(e.sent_date) }}</template>
            </p>
          </div>
          <div class="flex flex-wrap gap-2">
            <button class="btn-ghost" :disabled="busy || e.status !== 'completed'" @click="download('html', 'html')"><AppIcon name="download" /> Report</button>
            <button class="btn-ghost" :disabled="busy" title="Run the analysis again (e.g. after new YARA rules)" @click="reanalyze"><AppIcon name="refresh" /> Re-analyse</button>
            <button class="btn-ghost !text-red-300" aria-label="Delete" title="Delete" @click="remove"><AppIcon name="trash" /></button>
          </div>
        </div>
        <p v-if="e.status === 'failed'" class="mt-4 rounded-lg bg-red-500/10 px-3 py-2 text-red-300">Analysis failed: {{ e.error }}</p>
        <p v-else-if="busy" class="mt-4 text-ink-400">
          {{ e.status === "enriching" ? "Offline analysis is done; looking up attachments and links on VirusTotal (rate-limited, can take a few minutes)…" : "Parsing and analysing…" }}
          This page updates by itself.
        </p>
      </section>

      <SegmentedTabs v-model="tab" :options="tabs" />
      <ErrorBanner :message="tabError" />

      <!-- Overview -->
      <div v-if="tab === 'overview'" class="grid gap-5 xl:grid-cols-3">
        <section class="panel xl:col-span-2">
          <div class="panel-header"><h2 class="panel-title">Why this verdict</h2>
            <span class="text-xs text-ink-400"><template v-for="s in SEV_ORDER" :key="s"><span v-if="sevCount[s]" class="ml-2">{{ sevCount[s] }} {{ s }}</span></template></span>
          </div>
          <ul v-if="keyFindings.length" class="divide-y divide-ink-700">
            <li v-for="f in keyFindings" :key="f.id" class="flex gap-3 px-5 py-3">
              <SeverityBadge :severity="f.severity" class="mt-0.5 h-fit" />
              <div class="min-w-0">
                <div class="font-medium text-ink-100">{{ f.title }}</div>
                <p class="text-ink-300">{{ f.description }}</p>
                <span class="text-xs text-ink-400">{{ CATEGORY_LABEL[f.category] }} · +{{ f.score }}</span>
              </div>
            </li>
          </ul>
          <EmptyState v-else-if="e.status === 'completed'" icon="check" title="No high-severity findings" description="Nothing strong pointed to phishing. Check the other tabs if the report came from a trusted user." />
          <p v-else class="p-5 text-ink-400">Findings appear when the analysis finishes.</p>
          <button v-if="e.findings.length > keyFindings.length" class="w-full border-t border-ink-700 px-5 py-2.5 text-left text-sm font-medium text-accent-400 hover:bg-ink-850" @click="tab = 'findings'">
            All {{ e.findings.length }} findings →
          </button>
        </section>

        <div class="space-y-5">
          <section class="panel">
            <div class="panel-header"><h2 class="panel-title">Envelope</h2></div>
            <dl class="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-2 p-5 text-sm">
              <dt class="text-ink-400">From</dt><dd class="break-all">{{ e.from_address || "—" }}</dd>
              <dt class="text-ink-400">Reply-To</dt><dd :class="['break-all', e.reply_to && e.reply_to !== e.from_address && 'text-orange-300']">{{ e.reply_to || "—" }}</dd>
              <dt class="text-ink-400">Return-Path</dt><dd class="break-all">{{ e.return_path || "—" }}</dd>
              <dt class="text-ink-400">Origin IP</dt><dd>{{ e.origin_ip || "—" }}</dd>
              <dt class="text-ink-400">Message-ID</dt><dd class="mono break-all text-xs">{{ e.message_id || "—" }}</dd>
              <dt class="text-ink-400">SHA-256</dt><dd class="text-xs"><CopyText :value="e.file_sha256" :label="`${e.file_sha256.slice(0, 20)}…`" /></dd>
            </dl>
          </section>
          <section class="panel">
            <div class="panel-header"><h2 class="panel-title">Authentication</h2><button class="text-xs text-accent-400 hover:underline" @click="tab = 'auth'">Details</button></div>
            <div class="grid grid-cols-3 divide-x divide-ink-700">
              <div v-for="c in authCards" :key="c.k" class="p-4 text-center">
                <div class="text-xs text-ink-400">{{ c.k }}</div>
                <div :class="['text-lg font-semibold capitalize', resultTone(c.result)]">{{ c.result ?? "—" }}</div>
              </div>
            </div>
          </section>
          <section class="panel">
            <div class="panel-header"><h2 class="panel-title">Notes</h2><button v-if="!editing" class="text-xs text-accent-400 hover:underline" @click="startEdit">Edit</button></div>
            <div v-if="!editing" class="whitespace-pre-wrap p-5 text-ink-300">{{ e.notes || "No notes." }}</div>
            <form v-else class="space-y-3 p-5" @submit.prevent="saveEdit">
              <input v-model="draft.case_reference" class="input" maxlength="128" placeholder="Case reference" aria-label="Case reference" />
              <textarea v-model="draft.notes" class="input min-h-[90px]" placeholder="What did you check? Who reported it?" aria-label="Notes" />
              <div class="flex justify-end gap-2"><button type="button" class="btn-ghost" @click="editing = false">Cancel</button><button class="btn-primary">Save</button></div>
            </form>
          </section>
        </div>
      </div>

      <!-- Findings -->
      <div v-else-if="tab === 'findings'" class="space-y-5">
        <section v-for="[cat, list] in byCategory" :key="cat" class="panel">
          <div class="panel-header"><h2 class="panel-title">{{ CATEGORY_LABEL[cat] }}</h2><span class="text-xs text-ink-400">{{ list.length }}</span></div>
          <ul class="divide-y divide-ink-700">
            <li v-for="f in list" :key="f.id" class="px-5 py-3">
              <div class="flex flex-wrap items-center gap-2"><SeverityBadge :severity="f.severity" /><span class="font-medium text-ink-100">{{ f.title }}</span><span class="text-xs text-ink-400">+{{ f.score }}</span></div>
              <p v-if="f.description" class="mt-1 text-ink-300">{{ f.description }}</p>
              <details v-if="Object.keys(f.evidence).length" class="mt-1 text-xs">
                <summary class="cursor-pointer text-ink-400 hover:text-ink-200">Evidence</summary>
                <pre class="mono mt-1 overflow-x-auto whitespace-pre-wrap break-all rounded-lg bg-ink-850 p-3 text-ink-300">{{ JSON.stringify(f.evidence, null, 2) }}</pre>
              </details>
            </li>
          </ul>
        </section>
        <section v-if="!byCategory.length" class="panel"><EmptyState icon="check" title="No findings" /></section>
      </div>

      <!-- Authentication -->
      <div v-else-if="tab === 'auth'" class="space-y-5">
        <div class="grid gap-4 md:grid-cols-3">
          <section v-for="c in authCards" :key="c.k" class="panel p-5">
            <div class="text-xs text-ink-400">{{ c.k }}</div>
            <div :class="['text-2xl font-semibold capitalize', resultTone(c.result)]">{{ c.result ?? "not recorded" }}</div>
            <div class="mt-1 text-sm text-ink-300">{{ c.detail }}</div>
            <div v-if="c.aligned !== undefined" :class="['mt-2 text-xs font-medium', c.aligned ? 'text-emerald-300' : 'text-red-300']">
              {{ c.aligned ? "Aligned with From domain" : "Not aligned with From domain" }}
            </div>
          </section>
        </div>
        <section class="panel">
          <div class="panel-header"><h2 class="panel-title">Authentication-Results</h2>
            <span class="text-xs text-ink-400">Only the top-most header is trusted (RFC 8601 §5)<template v-if="auth.untrusted_authentication_results">; {{ auth.untrusted_authentication_results }} lower header(s) ignored</template></span>
          </div>
          <div class="p-5 text-sm">
            <p class="mb-3 text-ink-300">From domain <span class="mono text-ink-100">{{ auth.from_domain || "—" }}</span> · recorded by <span class="mono">{{ auth.authserv_id || "—" }}</span></p>
            <div v-for="(block, i) in auth.all_authentication_results ?? []" :key="i" :class="['mb-3 rounded-lg border p-3', i === 0 ? 'border-accent-500/30' : 'border-ink-700 opacity-70']">
              <div class="mb-1 text-xs text-ink-400">{{ block.authserv_id }} {{ i === 0 ? "(trusted)" : "(untrusted)" }}</div>
              <div v-for="r in block.results" :key="r.raw" class="mono break-all text-xs"><span :class="resultTone(r.result)">{{ r.method }}={{ r.result }}</span> <span class="text-ink-400">{{ r.raw }}</span></div>
            </div>
            <p v-if="!(auth.all_authentication_results ?? []).length" class="text-ink-400">No Authentication-Results header. Results were not recorded by a receiving server.</p>
            <details v-if="auth.live && Object.keys(auth.live).length" class="mt-3">
              <summary class="cursor-pointer text-ink-400">Live DNS checks (current records)</summary>
              <pre class="mono mt-1 overflow-x-auto whitespace-pre-wrap break-all rounded-lg bg-ink-850 p-3 text-xs">{{ JSON.stringify(auth.live, null, 2) }}</pre>
            </details>
          </div>
        </section>
      </div>

      <!-- Received chain -->
      <section v-else-if="tab === 'routing'" class="panel p-5">
        <p class="mb-4 text-ink-400">Origin → destination. The originating IP is the first public address: <span class="mono text-ink-100">{{ e.origin_ip || "unknown" }}</span>.</p>
        <ol class="relative space-y-3 border-l border-ink-700 pl-6">
          <li v-for="h in e.received_hops" :key="h.hop" class="relative">
            <span class="absolute -left-[31px] top-3 flex h-4 w-4 items-center justify-center rounded-full bg-accent-500 text-[9px] font-bold text-white">{{ h.hop }}</span>
            <div class="rounded-lg border border-ink-700 p-3">
              <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
                <span class="mono text-ink-100">{{ h.from_ip || "—" }}</span>
                <span class="text-ink-400">→ {{ h.by || "?" }}</span>
                <span v-if="h.with" class="chip bg-ink-800 text-ink-300">{{ h.with }}</span>
                <span class="ml-auto text-xs text-ink-400">{{ formatDateTime(h.timestamp) }}<template v-if="h.delay_seconds !== null"> · +{{ h.delay_seconds }} s</template></span>
              </div>
              <div class="mono mt-1 break-all text-xs text-ink-400">{{ h.raw }}</div>
            </div>
          </li>
        </ol>
        <EmptyState v-if="!e.received_hops.length" icon="route" title="No Received headers" description="Unsent drafts and some exports have no transport headers." />
      </section>

      <!-- Links -->
      <section v-else-if="tab === 'links'" class="panel overflow-x-auto">
        <p class="border-b border-ink-700 px-5 py-3 text-xs text-ink-400">Links are shown defanged and are never clickable. Copy the original value with the copy button.</p>
        <table v-if="e.urls.length" class="w-full">
          <thead class="border-b border-ink-700"><tr><th class="table-th">Link</th><th class="table-th">Shown as</th><th class="table-th">Source</th><th class="table-th">Indicators</th><th class="table-th">VirusTotal</th></tr></thead>
          <tbody class="divide-y divide-ink-700">
            <tr v-for="u in e.urls" :key="u.id" :class="u.is_suspicious && 'bg-orange-500/5'">
              <td class="table-td max-w-md text-xs">
                <CopyText :value="u.unwrapped_url || u.url" :label="defang(u.unwrapped_url || u.url)" />
                <div v-if="u.unwrapped_url" class="mt-0.5 text-[11px] text-ink-400">unwrapped from {{ defang(u.url).slice(0, 60) }}…</div>
              </td>
              <td class="table-td max-w-[12rem] break-all text-xs">{{ u.anchor_text ? defang(u.anchor_text) : "—" }}</td>
              <td class="table-td text-xs capitalize">{{ u.source }}</td>
              <td class="table-td">
                <div class="flex flex-wrap gap-1">
                  <span v-for="i in u.indicators" :key="i.indicator" class="chip bg-orange-500/10 text-orange-300" :title="i.detail">{{ i.indicator.replace(/_/g, " ") }}</span>
                  <span v-if="!u.indicators.length" class="text-xs text-ink-500">none</span>
                </div>
              </td>
              <td class="table-td text-xs">
                <template v-if="vt(u.virustotal).malicious !== undefined"><span :class="vt(u.virustotal).malicious ? 'text-red-300' : 'text-emerald-300'">{{ vt(u.virustotal).malicious }} malicious</span></template>
                <span v-else class="text-ink-500">{{ vt(u.virustotal).error ? "error" : "not checked" }}</span>
              </td>
            </tr>
          </tbody>
        </table>
        <EmptyState v-else icon="link" title="No links" />
      </section>

      <!-- Attachments -->
      <div v-else-if="tab === 'attachments'" class="space-y-4">
        <section v-for="a in e.attachments" :key="a.id" :class="['panel p-5', a.is_suspicious && '!border-orange-500/40']">
          <div class="flex flex-wrap items-center gap-2">
            <AppIcon name="paperclip" class="text-ink-400" />
            <span class="font-medium text-ink-100 break-all">{{ a.filename || "(unnamed)" }}</span>
            <span class="chip bg-ink-800 text-ink-300">{{ a.detected_type || "unknown" }}</span>
            <span class="text-xs text-ink-400">{{ a.content_type }} · {{ formatBytes(a.size) }}</span>
            <span v-if="a.is_suspicious" class="chip bg-orange-500/10 text-orange-300">suspicious</span>
          </div>
          <dl class="mt-3 grid grid-cols-[4rem_1fr] gap-x-3 gap-y-1 text-xs">
            <dt class="text-ink-400">SHA-256</dt><dd><CopyText :value="a.sha256" /></dd>
            <dt class="text-ink-400">SHA-1</dt><dd><CopyText :value="a.sha1" /></dd>
            <dt class="text-ink-400">MD5</dt><dd><CopyText :value="a.md5" /></dd>
            <dt class="text-ink-400">VT</dt><dd>
              <template v-if="vt(a.virustotal).malicious !== undefined"><span :class="vt(a.virustotal).malicious ? 'text-red-300' : 'text-emerald-300'">{{ vt(a.virustotal).malicious }} engines flag it as malicious</span></template>
              <span v-else class="text-ink-500">{{ vt(a.virustotal).found === false ? "unknown to VirusTotal" : "not checked" }}</span>
            </dd>
          </dl>
          <div v-if="a.yara_matches.length" class="mt-3 space-y-1">
            <div v-for="m in a.yara_matches" :key="m.rule" class="flex flex-wrap items-center gap-2 rounded-lg bg-ink-850 px-3 py-2 text-sm">
              <AppIcon name="shield" class="text-red-300" />
              <span class="mono text-ink-100">{{ m.rule }}</span>
              <SeverityBadge v-if="m.meta.severity" :severity="m.meta.severity as Severity" />
              <span class="text-ink-400">{{ m.meta.description }}</span>
            </div>
          </div>
        </section>
        <section v-if="!e.attachments.length" class="panel"><EmptyState icon="paperclip" title="No attachments" /></section>
        <p v-else class="text-xs text-ink-400">Attachments are never served back or opened by this tool. Use the hashes to hunt for them on endpoints.</p>
      </div>

      <!-- Headers -->
      <section v-else-if="tab === 'headers'" class="panel">
        <div class="panel-header"><h2 class="panel-title">Raw headers (wire order)</h2><input v-model="headerFilter" class="input !w-56 !py-1.5" placeholder="Filter" aria-label="Filter headers" /></div>
        <div v-if="headers" class="divide-y divide-ink-700">
          <div v-for="([n, val], i) in shownHeaders" :key="i" class="grid gap-2 px-5 py-2 text-xs md:grid-cols-[12rem_1fr]">
            <span class="mono font-medium text-ink-100">{{ n }}</span><span class="mono whitespace-pre-wrap break-all text-ink-300">{{ val }}</span>
          </div>
        </div>
        <p v-else class="p-5 text-ink-400">Loading…</p>
      </section>

      <!-- IOCs -->
      <section v-else-if="tab === 'iocs'" class="panel">
        <div class="panel-header"><h2 class="panel-title">Indicators of compromise</h2>
          <button class="btn-ghost !py-1.5" :disabled="e.status !== 'completed'" @click="download('csv', 'csv')"><AppIcon name="download" /> CSV</button>
        </div>
        <div v-if="iocs" class="grid gap-5 p-5 md:grid-cols-2">
          <dl class="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-2 text-sm">
            <template v-for="k in (['sender_address', 'reply_to', 'return_path', 'origin_ip', 'message_id'] as const)" :key="k">
              <dt class="text-ink-400">{{ k.replace('_', ' ') }}</dt><dd class="text-xs"><CopyText v-if="iocs[k]" :value="iocs[k]" :label="defang(iocs[k])" /><span v-else class="text-ink-500">—</span></dd>
            </template>
          </dl>
          <div class="space-y-4 text-xs">
            <div><div class="label">Domains</div><div v-for="d in iocs.domains" :key="d"><CopyText :value="d" :label="defang(d)" /></div></div>
            <div><div class="label">URLs</div><div v-for="u in iocs.urls" :key="u"><CopyText :value="u" :label="defang(u)" /></div></div>
            <div><div class="label">Attachment hashes</div><div v-for="a in iocs.attachments" :key="a.sha256"><CopyText :value="a.sha256" :label="`${a.sha256} (${a.filename})`" /></div></div>
          </div>
        </div>
        <p v-else class="p-5 text-ink-400">{{ e.status === "completed" ? "Loading…" : "Available when the analysis finishes." }}</p>
      </section>

      <!-- Report -->
      <section v-else-if="tab === 'report'" class="panel overflow-hidden">
        <div class="panel-header"><h2 class="panel-title">Investigation report</h2>
          <div class="flex gap-2">
            <button class="btn-ghost !py-1.5" :disabled="e.status !== 'completed'" @click="download('html', 'html')">HTML</button>
            <button class="btn-ghost !py-1.5" :disabled="e.status !== 'completed'" @click="download('md', 'md')">Markdown</button>
            <button class="btn-ghost !py-1.5" :disabled="e.status !== 'completed'" @click="download('json', 'json')">JSON</button>
          </div>
        </div>
        <!-- The report quotes attacker-controlled text: show it in a fully sandboxed frame (no scripts, no same-origin). -->
        <iframe v-if="reportHtml" :srcdoc="reportHtml" sandbox="" referrerpolicy="no-referrer" title="Report preview" class="h-[75vh] w-full bg-white" />
        <p v-else class="p-5 text-ink-400">{{ e.status === "completed" ? "Loading…" : "Available when the analysis finishes." }}</p>
      </section>
    </template>
  </div>
</template>
