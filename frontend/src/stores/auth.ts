import { defineStore } from "pinia";
import { api, token } from "@/api/client";
import type { User } from "@/api/types";

export const useAuth = defineStore("auth", {
  state: () => ({ user: null as User | null, loaded: false }),
  getters: { signedIn: (s) => s.user !== null },
  actions: {
    async load() {
      if (token.get()) this.user = await api.get<User>("/api/auth/me/").catch(() => null);
      this.loaded = true;
    },
    async login(username: string, password: string) {
      const res = await api.post<{ token: string; user: User }>("/api/auth/login/", { username, password });
      token.set(res.token);
      this.user = res.user;
    },
    async logout() {
      await api.post("/api/auth/logout/").catch(() => undefined);
      token.set(null);
      this.user = null;
    },
  },
});
