import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, it } from 'node:test';

import handler from '../api/ukraine-air-alerts.js';

const originalFetch = globalThis.fetch;
const originalToken = process.env.ALERTS_IN_UA_API_TOKEN;

function request() {
  return new Request('https://worldmonitor.app/api/ukraine-air-alerts', {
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
  delete process.env.ALERTS_IN_UA_API_TOKEN;
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  if (originalToken === undefined) delete process.env.ALERTS_IN_UA_API_TOKEN;
  else process.env.ALERTS_IN_UA_API_TOKEN = originalToken;
});

describe('ukraine-air-alerts API', () => {
  it('returns an unconfigured response when the API token is absent', async () => {
    const res = await handler(request());
    assert.equal(res.status, 200);

    const body = await res.json();
    assert.equal(body.configured, false);
    assert.equal(body.source, 'alerts.in.ua');
    assert.deepEqual(body.alerts, []);
    assert.match(body.error, /ALERTS_IN_UA_API_TOKEN/);
  });

  it('normalizes active Alerts.in.ua alerts without exposing the token', async () => {
    process.env.ALERTS_IN_UA_API_TOKEN = 'test-token';
    globalThis.fetch = async (_url, init = {}) => {
      assert.equal(init.headers.Authorization, 'Bearer test-token');
      return json({
        alerts: [
          {
            id: 123,
            location_title: 'Kyiv',
            location_type: 'city',
            location_uid: '31',
            location_oblast: 'Kyiv oblast',
            location_oblast_uid: '14',
            location_raion: 'Kyiv raion',
            alert_type: 'air_raid',
            started_at: '2026-07-07T19:00:00.000Z',
            updated_at: '2026-07-07T19:02:00.000Z',
            notes: 'Test note',
            calculated: false,
          },
        ],
      });
    };

    const res = await handler(request());
    assert.equal(res.status, 200);

    const body = await res.json();
    assert.equal(body.configured, true);
    assert.equal(body.activeCount, 1);
    assert.equal(body.oblastCount, 1);
    assert.equal(body.alerts[0].typeLabel, 'Air raid alert');
    assert.equal(body.alerts[0].locationTitle, 'Kyiv');
    assert.equal(body.alerts[0].oblast, 'Kyiv oblast');
  });

  it('reports provider token rejection as a configured error state', async () => {
    process.env.ALERTS_IN_UA_API_TOKEN = 'bad-token';
    globalThis.fetch = async () => json({ message: 'Unauthorized' }, 401);

    const res = await handler(request());
    assert.equal(res.status, 200);

    const body = await res.json();
    assert.equal(body.configured, true);
    assert.equal(body.activeCount, 0);
    assert.equal(body.error, 'Alerts.in.ua rejected the configured token');
  });
});
