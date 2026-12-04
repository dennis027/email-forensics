import { createApp } from "vue";
import { createPinia } from "pinia";
import App from "./App.vue";
import router from "./router";
import { setUnauthorizedHandler } from "./api/client";
import { useAuth } from "./stores/auth";
import "./style.css";
import "./utils/theme";

const app = createApp(App);
app.use(createPinia());
app.use(router);
setUnauthorizedHandler(() => {
  useAuth().user = null;
  router.push({ name: "login", query: { next: router.currentRoute.value.fullPath, expired: "1" } });
});
app.mount("#app");
