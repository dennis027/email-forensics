<script setup lang="ts">
import AppIcon from "./AppIcon.vue";

defineProps<{ icon: string; title: string; description?: string }>();
</script>

<template>
  <div class="flex flex-col items-center justify-center px-6 py-14 text-center">
    <span class="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-accent-50 text-accent-400"><AppIcon :name="icon" :size="22" /></span>
    <div class="font-medium text-ink-100">{{ title }}</div>
    <p v-if="description" class="mt-1 max-w-md text-ink-400">{{ description }}</p>
    <div class="mt-4"><slot /></div>
  </div>
</template>
