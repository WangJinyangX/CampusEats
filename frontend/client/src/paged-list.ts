import { ref, watch, onUnmounted, type Ref } from 'vue';
import { api, toast } from './api';
import { useSession } from './stores/session';
import { createPagedList } from '../../contracts/paged-list';
import type { CursorPage } from '../../contracts/platform';

/** Each list owns its cursor and ignores requests for an older account or filter. */
export function usePagedList<T>(
  path: () => string,
  key: (row: T) => string,
  active: () => boolean = () => true,
) {
  const session = useSession();
  const scope = () => (session.session?.token || '') + '|' + path();
  const state = { records: ref<T[]>([]) as Ref<T[]>, loading: ref(false), hasMore: ref(false), loaded: ref(false) };
  const { load, clear, cancel, dispose } = createPagedList(
    state,
    { path, scope, key, active, fetchPage: (target) => api<CursorPage<T>>(target), onError: toast },
  );
  watch(scope, clear, { flush: 'sync' });
  onUnmounted(dispose);
  return { ...state, load, clear, cancel };
}
