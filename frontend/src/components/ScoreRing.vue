<script setup lang="ts">
import { computed } from "vue";

const props = defineProps<{ score: number; size?: number }>();
const r = 26;
const c = 2 * Math.PI * r;
const colour = computed(() => (props.score >= 45 ? "#f97316" : props.score >= 20 ? "#eab308" : "#10b981"));
</script>

<template>
  <svg :width="size ?? 72" :height="size ?? 72" viewBox="0 0 64 64" role="img" :aria-label="`Risk score ${score} of 100`">
    <circle cx="32" cy="32" :r="r" fill="none" class="stroke-ink-700" stroke-width="6" />
    <circle cx="32" cy="32" :r="r" fill="none" :stroke="colour" stroke-width="6" stroke-linecap="round"
      :stroke-dasharray="`${(score / 100) * c} ${c}`" transform="rotate(-90 32 32)" />
    <text x="32" y="36" text-anchor="middle" class="fill-ink-100" font-size="15" font-weight="600">{{ score }}</text>
  </svg>
</template>
