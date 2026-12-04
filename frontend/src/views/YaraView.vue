<script setup lang="ts">
import { onMounted, ref } from "vue";
import { api, ApiError } from "@/api/client";
import AppIcon from "@/components/AppIcon.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import StatCard from "@/components/StatCard.vue";

interface Yara { rule_files: string[]; compile_errors: Record<string, string> | string[]; rule_count: number }
const data = ref<Yara | null>(null);
const error = ref<string | null>(null);
onMounted(async () => {
  try {
    data.value = await api.get<Yara>("/api/yara/");
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "Could not load the rules.";
  }
});
const errorsList = (d: Yara) => (Array.isArray(d.compile_errors) ? d.compile_errors.map(String) : Object.entries(d.compile_errors).map(([f, m]) => `${f}: ${m}`));
</script>

<template>
  <div class="page">
    <header>
      <h1 class="page-title">YARA rules</h1>
      <p class="page-subtitle">Every attachment and HTML body is scanned with these rules. A broken file is reported here and doesn't disable the others.</p>
    </header>
    <ErrorBanner :message="error" />
    <template v-if="data">
      <section class="grid gap-4 sm:grid-cols-3">
        <StatCard label="Rule files" :value="data.rule_files.length" icon="code" tone="blue" />
        <StatCard label="Rules loaded" :value="data.rule_count" icon="shield" tone="green" />
        <StatCard label="Compile errors" :value="errorsList(data).length" icon="alert" :tone="errorsList(data).length ? 'rose' : 'slate'" />
      </section>
      <section class="panel">
        <div class="panel-header"><h2 class="panel-title">Rule files</h2></div>
        <ul class="divide-y divide-ink-700">
          <li v-for="f in data.rule_files" :key="f" class="flex items-center gap-3 px-5 py-3"><AppIcon name="code" class="text-ink-400" /><span class="mono">{{ f }}</span></li>
        </ul>
      </section>
      <section v-if="errorsList(data).length" class="panel border-red-500/40">
        <div class="panel-header"><h2 class="panel-title">Compile errors</h2></div>
        <ul class="space-y-1 p-5 text-sm text-red-300"><li v-for="m in errorsList(data)" :key="m" class="mono">{{ m }}</li></ul>
      </section>
      <p class="text-xs text-ink-400">To add rules, drop a <span class="mono">.yar</span> file into <span class="mono">yara_rules/</span> and redeploy. Set <span class="mono">meta: severity</span> to control scoring.</p>
    </template>
  </div>
</template>
