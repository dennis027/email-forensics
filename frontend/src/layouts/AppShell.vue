<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import AppIcon from "@/components/AppIcon.vue";
import UploadModal from "@/components/UploadModal.vue";
import { useAuth } from "@/stores/auth";
import { theme, toggleTheme } from "@/utils/theme";

const auth = useAuth();
const route = useRoute();
const router = useRouter();
const collapsed = ref(localStorage.getItem("ef.sidebar") === "collapsed");
const mobileOpen = ref(false);
const userMenu = ref(false);
const uploading = ref(false);
const search = ref("");
watch(collapsed, (c) => localStorage.setItem("ef.sidebar", c ? "collapsed" : "open"));
watch(() => route.fullPath, () => { mobileOpen.value = false; userMenu.value = false; });

const sections = [
  { title: "Overview", items: [{ to: "/", label: "Dashboard", icon: "dashboard" }] },
  { title: "Investigate", items: [
    { to: "/emails", label: "Emails", icon: "mail" },
    { to: "/cases", label: "Cases", icon: "case" },
  ] },
  { title: "Intelligence", items: [
    { to: "/indicators", label: "Indicators", icon: "intel" },
    { to: "/attachments", label: "Attachments", icon: "paperclip" },
  ] },
  { title: "Detection", items: [{ to: "/yara", label: "YARA rules", icon: "shield" }] },
  { title: "Reporting", items: [{ to: "/reports", label: "Reports", icon: "report" }] },
];
const isActive = (to: string) => (to === "/" ? route.path === "/" : route.path.startsWith(to));
const title = computed(() => route.meta.title ?? "Email Forensics");

// "Step n of 3" guide, as on the other investigation tools.
const STEPS = [
  { match: (p: string) => p === "/emails", text: "Upload a suspicious email exported with full headers. Analysis starts automatically.", next: "Open a result" },
  { match: (p: string) => p.startsWith("/emails/"), text: "Read the verdict, then check authentication, the Received chain, links and attachments.", next: "Export the report" },
];
const dismissed = ref<string[]>(JSON.parse(localStorage.getItem("ef.guide") ?? "[]"));
const step = computed(() => {
  const i = STEPS.findIndex((s) => s.match(route.path));
  return i < 0 ? null : { n: i + 1, ...STEPS[i] };
});
function dismiss() {
  if (!step.value) return;
  dismissed.value = [...dismissed.value, String(step.value.n)];
  localStorage.setItem("ef.guide", JSON.stringify(dismissed.value));
}

function doSearch() {
  router.push({ path: "/emails", query: search.value.trim() ? { search: search.value.trim() } : {} });
}
function uploaded(items: { id: string }[]) {
  uploading.value = false;
  if (items.length === 1) router.push(`/emails/${items[0].id}`);
  else router.push({ path: "/emails", query: { refresh: String(Date.now()) } });
}
async function logout() {
  await auth.logout();
  router.push({ name: "login" });
}
</script>

<template>
  <div class="flex min-h-screen">
    <div v-if="mobileOpen" class="fixed inset-0 z-30 bg-black/40 lg:hidden" @click="mobileOpen = false" />
    <aside :class="['fixed inset-y-0 left-0 z-40 flex shrink-0 flex-col border-r border-ink-700 bg-ink-900 transition-all lg:sticky lg:top-0 lg:h-screen lg:translate-x-0',
                    collapsed ? 'w-[76px]' : 'w-64', mobileOpen ? 'translate-x-0' : '-translate-x-full']">
      <RouterLink to="/" class="flex h-16 shrink-0 items-center gap-3 px-5">
        <span class="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-accent-500 text-white shadow-sm"><AppIcon name="mail" :size="20" /></span>
        <span v-if="!collapsed" class="leading-tight">
          <span class="block text-lg font-semibold tracking-tight text-ink-100">Email Forensics</span>
          <span class="block text-[10px] uppercase tracking-widest text-ink-400">Phishing investigation</span>
        </span>
      </RouterLink>
      <div class="px-3 pt-2">
        <button :class="['btn-primary w-full', collapsed && '!px-0']" title="Upload emails" @click="uploading = true">
          <AppIcon name="upload" /><span v-if="!collapsed">Upload emails</span>
        </button>
      </div>
      <nav class="flex-1 space-y-5 overflow-y-auto px-3 pb-6 pt-5">
        <div v-for="s in sections" :key="s.title">
          <div v-if="!collapsed" class="px-3 pb-1.5 text-[11px] font-medium uppercase tracking-wider text-ink-400">{{ s.title }}</div>
          <div v-else class="mx-3 mb-2 border-t border-ink-700" />
          <RouterLink v-for="item in s.items" :key="item.to" :to="item.to" :title="collapsed ? item.label : undefined"
            :class="['flex items-center gap-3 rounded-lg px-3 py-2.5 font-medium transition', collapsed && 'justify-center',
                     isActive(item.to) ? 'bg-accent-50 text-accent-400' : 'text-ink-300 hover:bg-ink-800 hover:text-ink-100']">
            <AppIcon :name="item.icon" :size="18" /><span v-if="!collapsed">{{ item.label }}</span>
          </RouterLink>
        </div>
      </nav>
    </aside>

    <div class="flex min-w-0 flex-1 flex-col">
      <header class="sticky top-0 z-20 flex h-16 shrink-0 items-center gap-3 border-b border-ink-700 bg-ink-900/90 px-4 backdrop-blur sm:px-6">
        <button class="flex h-10 w-10 items-center justify-center rounded-lg border border-ink-700 text-ink-300 hover:bg-ink-800 lg:hidden" aria-label="Open menu" @click="mobileOpen = true">
          <AppIcon name="menu" :size="18" />
        </button>
        <button class="hidden h-10 w-10 items-center justify-center rounded-lg border border-ink-700 text-ink-300 hover:bg-ink-800 lg:flex"
          :aria-label="collapsed ? 'Expand sidebar' : 'Collapse sidebar'" @click="collapsed = !collapsed">
          <AppIcon :name="collapsed ? 'chevrons-right' : 'chevrons-left'" :size="18" />
        </button>
        <h1 class="hidden truncate text-lg font-semibold md:block md:w-44">{{ title }}</h1>
        <form class="flex flex-1 justify-center" role="search" @submit.prevent="doSearch">
          <label class="flex h-10 w-full max-w-md items-center gap-2 rounded-lg border border-ink-700 bg-ink-850 px-3 text-ink-400 focus-within:border-accent-500 focus-within:ring-2 focus-within:ring-accent-500/20">
            <AppIcon name="search" />
            <input v-model="search" class="min-w-0 flex-1 bg-transparent text-sm text-ink-100 placeholder:text-ink-500 focus:outline-none" placeholder="Search subject, sender, file name…" aria-label="Search emails" />
          </label>
        </form>
        <button class="flex h-10 w-10 items-center justify-center rounded-lg border border-ink-700 bg-ink-900 text-ink-300 hover:bg-ink-800 hover:text-ink-100"
          :aria-label="theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'" @click="toggleTheme">
          <AppIcon :name="theme === 'dark' ? 'sun' : 'moon'" :size="18" />
        </button>
        <div class="relative">
          <button class="flex h-10 items-center gap-2 rounded-full border border-ink-700 bg-ink-900 py-1 pl-1 pr-3 hover:bg-ink-800" aria-label="Account menu" @click="userMenu = !userMenu">
            <span class="flex h-8 w-8 items-center justify-center rounded-full bg-accent-500 text-xs font-semibold uppercase text-white">{{ auth.user?.username.slice(0, 1) }}</span>
            <span class="hidden font-medium text-ink-100 sm:inline">{{ auth.user?.username }}</span>
            <AppIcon name="chevron-down" :size="14" class="text-ink-400" />
          </button>
          <div v-if="userMenu" class="fixed inset-0 z-40" @click="userMenu = false" />
          <div v-if="userMenu" class="panel absolute right-0 top-12 z-50 w-60 overflow-hidden py-1 shadow-2xl">
            <div class="border-b border-ink-700 px-4 py-3">
              <div class="font-medium text-ink-100">{{ auth.user?.display_name }}</div>
              <div class="text-xs text-ink-400">{{ auth.user?.is_staff ? "Staff: sees every sample" : "Investigator: sees own samples" }}</div>
            </div>
            <button class="flex w-full items-center gap-2 px-4 py-2 text-ink-200 hover:bg-ink-800" @click="toggleTheme">
              <AppIcon :name="theme === 'dark' ? 'sun' : 'moon'" /> {{ theme === "dark" ? "Light" : "Dark" }} theme
            </button>
            <button class="flex w-full items-center gap-2 border-t border-ink-700 px-4 py-2 text-red-300 hover:bg-ink-800" @click="logout"><AppIcon name="logout" /> Sign out</button>
          </div>
        </div>
      </header>

      <div v-if="step && !dismissed.includes(String(step.n))" class="mx-auto w-full max-w-[1500px] px-4 pt-5 sm:px-8">
        <div class="flex items-center gap-3 rounded-xl border border-accent-500/25 bg-accent-50 px-4 py-3">
          <AppIcon name="bulb" class="text-accent-400" />
          <span class="shrink-0 rounded-md bg-accent-500/10 px-2 py-0.5 text-xs font-semibold text-accent-400">Step {{ step.n }} of {{ STEPS.length }}</span>
          <span class="min-w-0 flex-1 text-ink-200">{{ step.text }}</span>
          <span class="hidden shrink-0 text-sm font-medium text-accent-400 md:inline">Next: {{ step.next }}</span>
          <button class="text-ink-400 hover:text-ink-100" aria-label="Hide this tip" @click="dismiss"><AppIcon name="x" :size="14" /></button>
        </div>
      </div>
      <main class="min-w-0 flex-1"><RouterView /></main>
    </div>
    <UploadModal v-if="uploading" @close="uploading = false" @uploaded="uploaded" />
  </div>
</template>
