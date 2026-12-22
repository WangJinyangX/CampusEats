import { cursorUrl, mergePage } from './paging.ts';
import type { CursorPage } from './platform';

type Cell<T> = { value: T };

interface ListState<T> {
  records: Cell<T[]>;
  loading: Cell<boolean>;
  hasMore: Cell<boolean>;
  loaded: Cell<boolean>;
}

interface ListOptions<T> {
  path: () => string;
  scope: () => string;
  key: (row: T) => string;
  fetchPage: (target: string) => Promise<CursorPage<T>>;
  onError: (error: unknown) => void;
  active?: () => boolean;
}

/** Shared cursor lifecycle. Each UI supplies reactive state, identity and request adapters. */
export function createPagedList<T>(state: ListState<T>, options: ListOptions<T>) {
  const { records, loading, hasMore, loaded } = state;
  const { path, scope, key, fetchPage, onError, active = () => true } = options;
  let cursor: string | null = null;
  let sequence = 0;
  let alive = true;

  function clear() {
    ++sequence;
    records.value = [];
    cursor = null;
    hasMore.value = loaded.value = loading.value = false;
  }

  function cancel() {
    ++sequence;
    loading.value = false;
  }

  function dispose() {
    alive = false;
    cancel();
  }

  async function load(reset = true) {
    if (!alive || !active() || (!reset && (loading.value || !hasMore.value))) return false;
    const current = ++sequence;
    const expected = scope();
    const isCurrent = () => alive && current === sequence && expected === scope();
    loading.value = true;
    const target = cursorUrl(path(), reset ? null : cursor);
    try {
      const page = await fetchPage(target);
      if (!isCurrent() || !active()) return false;
      records.value = mergePage(reset ? [] : records.value, page, key);
      cursor = page.nextCursor;
      hasMore.value = page.hasMore;
      loaded.value = true;
      return true;
    } catch (error) {
      if (isCurrent() && active()) onError(error);
      return false;
    } finally {
      if (isCurrent()) loading.value = false;
    }
  }

  return { ...state, load, clear, cancel, dispose };
}
