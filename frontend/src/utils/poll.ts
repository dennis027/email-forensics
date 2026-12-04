import { onUnmounted } from "vue";

/** Call fn every `ms` while `active()` is true; stops when the component unmounts. */
export function usePoll(fn: () => Promise<unknown> | void, active: () => boolean, ms = 3000) {
  let timer = 0;
  const tick = async () => {
    if (active()) await fn();
    timer = window.setTimeout(tick, ms);
  };
  timer = window.setTimeout(tick, ms);
  onUnmounted(() => clearTimeout(timer));
}
