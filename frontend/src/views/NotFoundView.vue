<script setup lang="ts">
import EmptyState from "@/components/EmptyState.vue";
</script>

<template>
  <div class="page">
    <EmptyState icon="search" title="Page not found" description="That address doesn't match anything here.">
      <RouterLink to="/" class="btn-primary">Go to the dashboard</RouterLink>
    </EmptyState>
  </div>
</template>
