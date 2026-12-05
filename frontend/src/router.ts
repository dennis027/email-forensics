import { createRouter, createWebHistory } from "vue-router";
import { useAuth } from "@/stores/auth";

declare module "vue-router" {
  interface RouteMeta { title?: string; public?: boolean }
}

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes: [
    { path: "/login", name: "login", component: () => import("@/views/LoginView.vue"), meta: { public: true, title: "Sign in" } },
    {
      path: "/",
      component: () => import("@/layouts/AppShell.vue"),
      children: [
        { path: "", name: "dashboard", component: () => import("@/views/DashboardView.vue"), meta: { title: "Dashboard" } },
        { path: "emails", name: "emails", component: () => import("@/views/EmailsView.vue"), meta: { title: "Emails" } },
        { path: "emails/:id", name: "email", component: () => import("@/views/EmailDetailView.vue"), props: true, meta: { title: "Email analysis" } },
        { path: "cases", name: "cases", component: () => import("@/views/CasesView.vue"), meta: { title: "Cases" } },
        { path: "indicators", name: "indicators", component: () => import("@/views/IndicatorsView.vue"), meta: { title: "Indicators" } },
        { path: "attachments", name: "attachments", component: () => import("@/views/AttachmentsView.vue"), meta: { title: "Attachments" } },
        { path: "reports", name: "reports", component: () => import("@/views/ReportsView.vue"), meta: { title: "Reports" } },
        { path: "yara", name: "yara", component: () => import("@/views/YaraView.vue"), meta: { title: "YARA rules" } },
        { path: ":pathMatch(.*)*", name: "not-found", component: () => import("@/views/NotFoundView.vue"), meta: { title: "Not found" } },
      ],
    },
  ],
});

router.beforeEach(async (to) => {
  const auth = useAuth();
  if (!auth.loaded) await auth.load();
  if (!to.meta.public && !auth.signedIn) return { name: "login", query: { next: to.fullPath } };
  if (to.name === "login" && auth.signedIn) return { name: "dashboard" };
});
router.afterEach((to) => {
  document.title = to.meta.title ? `${to.meta.title} · Email Forensics` : "Email Forensics";
});

export default router;
