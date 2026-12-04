<script setup lang="ts">
import { ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { ApiError } from "@/api/client";
import AppIcon from "@/components/AppIcon.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import { useAuth } from "@/stores/auth";
import { theme, toggleTheme } from "@/utils/theme";

const auth = useAuth();
const route = useRoute();
const router = useRouter();
const username = ref("");
const password = ref("");
const busy = ref(false);
const error = ref<string | null>(route.query.expired ? "Your session expired. Sign in again." : null);
const DEMO_USER = import.meta.env.VITE_DEMO_USERNAME;
const DEMO_PASS = import.meta.env.VITE_DEMO_PASSWORD;

async function submit() {
  busy.value = true;
  error.value = null;
  try {
    await auth.login(username.value.trim(), password.value);
    const next = typeof route.query.next === "string" && route.query.next.startsWith("/") ? route.query.next : "/";
    router.push(next);
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : "Sign-in failed.";
  } finally {
    busy.value = false;
  }
}
function useDemo() {
  username.value = DEMO_USER ?? "";
  password.value = DEMO_PASS ?? "";
  submit();
}
</script>

<template>
  <div class="grid min-h-screen lg:grid-cols-2">
    <section class="relative hidden flex-col justify-between overflow-hidden bg-accent-600 p-12 text-white lg:flex">
      <div class="flex items-center gap-3">
        <span class="flex h-10 w-10 items-center justify-center rounded-xl bg-white/15"><AppIcon name="mail" :size="22" /></span>
        <span class="text-xl font-semibold">Email Forensics</span>
      </div>
      <div class="max-w-md space-y-4">
        <h2 class="text-3xl font-semibold leading-tight !text-white">Explainable phishing analysis, from header to payload.</h2>
        <ul class="space-y-2 text-white/85">
          <li class="flex gap-2"><AppIcon name="check" class="mt-0.5" /> Received-chain tracing and SPF / DKIM / DMARC with alignment</li>
          <li class="flex gap-2"><AppIcon name="check" class="mt-0.5" /> Lookalike domains, display-name spoofing and BEC indicators</li>
          <li class="flex gap-2"><AppIcon name="check" class="mt-0.5" /> Links unwrapped and scored; attachments hashed and YARA-scanned</li>
          <li class="flex gap-2"><AppIcon name="check" class="mt-0.5" /> A defanged investigation report and IOC export</li>
        </ul>
      </div>
      <p class="text-xs text-white/60">Indicators are always shown defanged. Nothing you upload is shared with third parties.</p>
    </section>

    <section class="flex items-center justify-center p-6">
      <div class="w-full max-w-sm space-y-6">
        <div class="flex items-center justify-between">
          <div>
            <h1 class="text-2xl font-semibold">Sign in</h1>
            <p class="text-ink-400">Investigate a suspicious email.</p>
          </div>
          <button class="flex h-10 w-10 items-center justify-center rounded-lg border border-ink-700 text-ink-300 hover:bg-ink-800" aria-label="Toggle theme" @click="toggleTheme">
            <AppIcon :name="theme === 'dark' ? 'sun' : 'moon'" :size="18" />
          </button>
        </div>
        <form class="space-y-4" @submit.prevent="submit">
          <div>
            <label class="label" for="u">Username</label>
            <input id="u" v-model="username" class="input" autocomplete="username" required />
          </div>
          <div>
            <label class="label" for="p">Password</label>
            <input id="p" v-model="password" class="input" type="password" autocomplete="current-password" required />
          </div>
          <ErrorBanner :message="error" />
          <button class="btn-primary w-full" :disabled="busy">{{ busy ? "Signing in…" : "Sign in" }}</button>
        </form>
        <div v-if="DEMO_USER && DEMO_PASS" class="rounded-xl border border-accent-500/25 bg-accent-50 p-4">
          <div class="font-medium text-ink-100">Try the demo</div>
          <p class="mt-1 text-xs text-ink-300">
            Shared account <span class="mono">{{ DEMO_USER }}</span> / <span class="mono">{{ DEMO_PASS }}</span>, with five sample emails
            already analysed. Anyone using it can see what you upload, so don't upload real mail.
          </p>
          <button class="btn-ghost mt-3 w-full" :disabled="busy" @click="useDemo">Sign in as demo</button>
          <p class="mt-2 text-[11px] text-ink-400">The free server sleeps when idle: the first sign-in can take up to a minute.</p>
        </div>
      </div>
    </section>
  </div>
</template>
