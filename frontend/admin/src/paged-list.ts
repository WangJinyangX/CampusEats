import { ref, watch, onUnmounted, type Ref } from 'vue';
import { request } from './platform-api';
import { notifyError } from './api';
import { useSession } from './stores/session';
import { createPagedList } from '../../contracts/paged-list';
import type { CursorPage } from '../../contracts/platform';

export function usePagedList<T>(path: () => string, key: (row: T) => string) {
  const session = useSession();
  const scope = () => (session.session?.token || '') + '|' + path();
  const state = { records: ref<T[]>([]) as Ref<T[]>, loading: ref(false), hasMore: ref(false), loaded: ref(false) };
  const { load, clear, cancel, dispose } = createPagedList(
    state,
    { path, scope, key, fetchPage: (target) => request<CursorPage<T>>(target), onError: notifyError },
  );
  watch(scope, clear, { flush: 'sync' });
  onUnmounted(dispose);
  return { ...state, load, clear, cancel };
}
