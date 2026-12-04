<script setup lang="ts">
import { ref } from "vue";
import AppIcon from "./AppIcon.vue";

const props = defineProps<{ value: string; label?: string }>();
const copied = ref(false);
async function copy() {
  await navigator.clipboard.writeText(props.value);
  copied.value = true;
  setTimeout(() => (copied.value = false), 1200);
}
</script>

<template>
  <span class="group inline-flex min-w-0 items-center gap-1">
    <span class="mono min-w-0 break-all">{{ label ?? value }}</span>
    <button type="button" class="shrink-0 text-ink-500 opacity-60 hover:text-accent-400 group-hover:opacity-100" :title="copied ? 'Copied' : 'Copy'" :aria-label="`Copy ${label ?? value}`" @click="copy">
      <AppIcon :name="copied ? 'check' : 'copy'" :size="13" />
    </button>
  </span>
</template>
