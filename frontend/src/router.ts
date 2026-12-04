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
