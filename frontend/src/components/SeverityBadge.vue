<script setup lang="ts">
import type { Severity } from "@/api/types";

defineProps<{ severity: Severity }>();
const CLS: Record<Severity, string> = {
  critical: "bg-red-500/10 text-red-300 ring-red-500/30",
  high: "bg-orange-500/10 text-orange-300 ring-orange-500/30",
  medium: "bg-amber-500/10 text-amber-300 ring-amber-500/30",
  low: "bg-sky-500/10 text-sky-300 ring-sky-500/30",
  info: "bg-ink-800 text-ink-300 ring-ink-600",
};
</script>

<template>
  <span :class="['inline-flex rounded-md px-2 py-0.5 text-xs font-medium capitalize ring-1 ring-inset', CLS[severity]]">{{ severity }}</span>
</template>
