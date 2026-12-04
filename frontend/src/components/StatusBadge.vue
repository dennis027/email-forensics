<script setup lang="ts">
import { IN_PROGRESS, STATUS_LABEL, type Status } from "@/api/types";

defineProps<{ status: Status }>();
</script>

<template>
  <span :class="['inline-flex items-center gap-1.5 text-xs font-medium',
                 status === 'failed' ? 'text-red-300' : status === 'completed' ? 'text-ink-300' : 'text-accent-400']">
    <span :class="['h-1.5 w-1.5 rounded-full', status === 'failed' ? 'bg-red-500' : status === 'completed' ? 'bg-emerald-500' : 'animate-pulse bg-accent-500']" />
    {{ STATUS_LABEL[status] }}<template v-if="IN_PROGRESS.includes(status)">…</template>
  </span>
</template>
