import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createPagedList } from './paged-list.ts';

const deferred = () => {
  let resolve, reject;
  const promise = new Promise((ok, fail) => { resolve = ok; reject = fail; });
  return { promise, resolve, reject };
};

function setup() {
  const cell = (value) => ({ value });
  let scope = 'account1|/orders', active = true;
  const requests = [], errors = [];
  const list = createPagedList(
    { records: cell([]), loading: cell(false), hasMore: cell(false), loaded: cell(false) },
    {
      path: () => '/orders?status=active',
      scope: () => scope,
      active: () => active,
      key: (row) => row.id,
      fetchPage(target) {
        const pending = deferred();
        requests.push({ target, ...pending });
        return pending.promise;
      },
      onError: (error) => errors.push(error),
    },
  );
  return { list, requests, errors, setScope: (value) => { scope = value; list.clear(); },
    setActive: (value) => { active = value; } };
}

const page = (records, nextCursor = null) => ({ records, nextCursor, hasMore: !!nextCursor });

test('loads first page, deduplicates continued pages, and blocks concurrent or exhausted continuation', async () => {
  const { list, requests } = setup();
  assert.equal(await list.load(false), false);
  const first = list.load();
  assert.equal(requests[0].target, '/orders?status=active&limit=50');
  requests[0].resolve(page([{ id: '1', amount: 1 }], 'next&key'));
  assert.equal(await first, true);
  assert.equal(list.loaded.value, true);
  const second = list.load(false);
  assert.equal(requests[1].target, '/orders?status=active&limit=50&cursor=next%26key');
  assert.equal(await list.load(false), false);
  requests[1].resolve(page([{ id: '1', amount: 2 }, { id: '2' }]));
  assert.equal(await second, true);
  assert.deepEqual(list.records.value, [{ id: '1', amount: 2 }, { id: '2' }]);
  assert.equal(await list.load(false), false);
});

test('changing account/filter prevents stale response and its loading flag from replacing the new request', async () => {
  const { list, requests, setScope } = setup();
  const old = list.load();
  setScope('account2|/orders');
  const current = list.load();
  requests[0].resolve(page([{ id: 'old' }]));
  assert.equal(await old, false);
  assert.deepEqual(list.records.value, []);
  assert.equal(list.loading.value, true);
  requests[1].resolve(page([{ id: 'new' }]));
  assert.equal(await current, true);
  assert.deepEqual(list.records.value, [{ id: 'new' }]);
});

test('cancel, inactive client and dispose suppress stale events without affecting new requests', async () => {
  const { list, requests, errors, setActive } = setup();
  const cancelled = list.load();
  list.cancel();
  requests[0].reject(new Error('cancelled'));
  assert.equal(await cancelled, false);
  const hidden = list.load();
  setActive(false);
  requests[1].resolve(page([{ id: 'hidden' }]));
  assert.equal(await hidden, false);
  assert.equal(list.loading.value, false);
  assert.equal(await list.load(), false);
  setActive(true);
  const disposed = list.load();
  list.dispose();
  requests[2].reject(new Error('disposed'));
  assert.equal(await disposed, false);
  assert.equal(await list.load(), false);
  assert.deepEqual(errors, []);
  assert.deepEqual(list.records.value, []);
});

test('current error is surfaced and can be retried without resetting prior results', async () => {
  const { list, requests, errors } = setup();
  const first = list.load();
  requests[0].resolve(page([{ id: '1' }], 'cursor'));
  await first;
  const pending = list.load(false);
  requests[1].resolve({ records: [], hasMore: true, nextCursor: null });
  assert.equal(await pending, false);
  assert.equal(errors.length, 1);
  assert.equal(list.loading.value, false);
  assert.deepEqual(list.records.value, [{ id: '1' }]);
  const retry = list.load(false);
  assert.equal(requests[2].target, '/orders?status=active&limit=50&cursor=cursor');
  requests[2].resolve(page([{ id: '2' }]));
  assert.equal(await retry, true);
});

test('merging history pages preserves first position and replaces duplicate values', async () => {
  const { mergeRecords } = await import('./platform.ts');
  const rows = mergeRecords([{ id: 'a', amount: 1 }, { id: 'b', amount: 2 }], [{ id: 'a', amount: 3 }, { id: 'c', amount: 4 }], row => row.id);
  assert.deepEqual(rows, [{ id: 'a', amount: 3 }, { id: 'b', amount: 2 }, { id: 'c', amount: 4 }]);
});
