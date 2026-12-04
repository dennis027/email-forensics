<script setup lang="ts">
import { VERDICT_LABEL, type Verdict } from "@/api/types";

defineProps<{ verdict: Verdict; large?: boolean }>();
const CLS: Record<Verdict, string> = {
  malicious: "bg-red-500/10 text-red-300 ring-red-500/30",
  phishing: "bg-orange-500/10 text-orange-300 ring-orange-500/30",
  suspicious: "bg-amber-500/10 text-amber-300 ring-amber-500/30",
  clean: "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30",
  pending: "bg-ink-800 text-ink-300 ring-ink-600",
};
</script>

<template>
  <span :class="['inline-flex items-center whitespace-nowrap rounded-md font-medium ring-1 ring-inset', large ? 'px-3 py-1 text-sm' : 'px-2 py-0.5 text-xs', CLS[verdict]]">
    {{ VERDICT_LABEL[verdict] }}
  </span>
</template>
