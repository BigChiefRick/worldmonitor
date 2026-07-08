import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, it } from 'node:test';

import handler from '../api/oref-alerts.js';

const originalFetch = globalThis.fetch;
const originalRelayUrl = process.env.WS_RELAY_URL;

function request(path = '/api/oref-alerts') {
  return new Request(`https://worldmonitor.app${path}`, {
    headers: { Origin: 'https://worldmonitor.app' },
  });
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

beforeEach(() => {
  delete process.env.WS_RELAY_URL;
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  if (originalRelayUrl === undefined) delete process.env.WS_RELAY_URL;
  else process.env.WS_RELAY_URL = originalRelayUrl;
});

describe('oref-alerts API', () => {
  it('falls back to Tzofar notifications when relay is not configured', async () => {
    globalThis.fetch = async (url) => {
      const raw = String(url);
      if (raw.endsWith('/notifications')) {
        return json([
          { id: 7658, cities: ['Tel Aviv'], threat: 0, isDrill: false, time: 1783010802 },
        ]);
      }
      if (raw.endsWith('/alerts-history')) {
        return json([
          { id: 7657, alerts: [{ cities: ['Haifa'], threat: 5, isDrill: false, time: 1783010802 }] },
        ]);
      }
      throw new Error(`unexpected URL ${raw}`);
    };

    const res = await handler(request());
    assert.equal(res.status, 200);

    const body = await res.json();
    assert.equal(body.configured, true);
    assert.equal(body.source, 'tzevaadom');
    assert.equal(body.alerts.length, 1);
    assert.equal(body.alerts[0].title, 'Rocket and missile fire');
    assert.deepEqual(body.alerts[0].data, ['Tel Aviv']);
    assert.equal(body.totalHistoryCount, 1);
  });

  it('normalizes Tzofar history into OREF history waves', async () => {
    globalThis.fetch = async (url) => {
      const raw = String(url);
      if (raw.endsWith('/alerts-history')) {
        return json([
          {
            id: 7657,
            alerts: [
              { cities: ['Avivim', 'Yiron'], threat: 0, isDrill: false, time: 1783010802 },
              { cities: ['Metula'], threat: 5, isDrill: false, time: 1783010902 },
            ],
          },
        ]);
      }
      throw new Error(`unexpected URL ${raw}`);
    };

    const res = await handler(request('/api/oref-alerts?endpoint=history'));
    assert.equal(res.status, 200);

    const body = await res.json();
    assert.equal(body.configured, true);
    assert.equal(body.source, 'tzevaadom');
    assert.equal(body.history.length, 1);
    assert.equal(body.history[0].alerts.length, 2);
    assert.equal(body.history[0].alerts[0].cat, 'Rocket and missile fire');
    assert.deepEqual(body.history[0].alerts[1].data, ['Metula']);
    assert.equal(body.totalHistoryCount, 2);
  });
});
