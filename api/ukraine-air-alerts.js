import { getCorsHeaders, isDisallowedOrigin } from './_cors.js';
import { jsonResponse } from './_json-response.js';
import { fetchWithTimeout } from './_relay.js';

export const config = { runtime: 'edge' };

const ALERTS_API_URL = 'https://api.alerts.in.ua/v1/alerts/active.json';
const ALERTS_TOKEN_ENV = 'ALERTS_IN_UA_API_TOKEN';
const DEFAULT_HEADERS = {
  Accept: 'application/json',
  'User-Agent': 'WorldMonitor/2.10 (+https://worldmonitor.app)',
};

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function toStringOrEmpty(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function alertTypeLabel(type) {
  switch (String(type || '').toLowerCase()) {
    case 'air_raid':
      return 'Air raid alert';
    case 'artillery_shelling':
      return 'Artillery shelling threat';
    case 'urban_fights':
      return 'Urban fighting threat';
    case 'chemical':
      return 'Chemical threat';
    case 'nuclear':
      return 'Nuclear threat';
    default:
      return 'Security alert';
  }
}

function normalizeAlert(alert) {
  const locationTitle = toStringOrEmpty(alert?.location_title);
  const oblast = toStringOrEmpty(alert?.location_oblast);
  const raion = toStringOrEmpty(alert?.location_raion);
  const type = toStringOrEmpty(alert?.alert_type) || 'unknown';
  const startedAt = toStringOrEmpty(alert?.started_at);
  const updatedAt = toStringOrEmpty(alert?.updated_at);

  const fallbackId = [type, locationTitle, startedAt].filter(Boolean).join(':') || String(Date.now());

  return {
    id: String(alert?.id ?? fallbackId),
    type,
    typeLabel: alertTypeLabel(type),
    locationTitle,
    locationType: toStringOrEmpty(alert?.location_type),
    locationUid: toStringOrEmpty(alert?.location_uid),
    oblast,
    oblastUid: toStringOrEmpty(alert?.location_oblast_uid),
    raion,
    startedAt,
    updatedAt,
    notes: toStringOrEmpty(alert?.notes),
    calculated: Boolean(alert?.calculated),
  };
}

function buildPayload({ configured = true, alerts = [], error } = {}) {
  const oblasts = new Set();
  for (const alert of alerts) {
    const oblast = alert.oblast || alert.locationTitle;
    if (oblast) oblasts.add(oblast);
  }

  return {
    configured,
    source: 'alerts.in.ua',
    alerts,
    activeCount: alerts.length,
    oblastCount: oblasts.size,
    timestamp: new Date().toISOString(),
    ...(error ? { error } : {}),
  };
}

export default async function handler(req) {
  const corsHeaders = getCorsHeaders(req, 'GET, OPTIONS');

  if (isDisallowedOrigin(req)) {
    return jsonResponse({ error: 'Origin not allowed' }, 403, corsHeaders);
  }

  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (req.method !== 'GET') {
    return jsonResponse({ error: 'Method not allowed' }, 405, corsHeaders);
  }

  const token = String(process.env[ALERTS_TOKEN_ENV] || '').trim();
  if (!token) {
    return jsonResponse(buildPayload({
      configured: false,
      error: `${ALERTS_TOKEN_ENV} is not configured`,
    }), 200, {
      ...corsHeaders,
      'Cache-Control': 'no-store',
    });
  }

  try {
    const response = await fetchWithTimeout(ALERTS_API_URL, {
      headers: {
        ...DEFAULT_HEADERS,
        Authorization: `Bearer ${token}`,
      },
    }, 12000);

    const text = await response.text();
    let payload = null;
    try {
      payload = JSON.parse(text);
    } catch {
      // handled below as an upstream shape error
    }

    if (response.status === 401 || response.status === 403) {
      return jsonResponse(buildPayload({
        configured: true,
        error: 'Alerts.in.ua rejected the configured token',
      }), 200, {
        ...corsHeaders,
        'Cache-Control': 'no-store',
      });
    }

    if (response.status === 429) {
      return jsonResponse(buildPayload({
        configured: true,
        error: 'Alerts.in.ua rate limit reached',
      }), 200, {
        ...corsHeaders,
        'Cache-Control': 'public, max-age=60, s-maxage=60, stale-while-revalidate=30',
      });
    }

    if (!response.ok) {
      throw new Error(`Alerts.in.ua returned ${response.status}`);
    }

    const alerts = asArray(payload?.alerts)
      .map(normalizeAlert)
      .filter(alert => alert.locationTitle || alert.oblast);

    return jsonResponse(buildPayload({ alerts }), 200, {
      ...corsHeaders,
      'Cache-Control': 'public, max-age=30, s-maxage=30, stale-while-revalidate=15',
    });
  } catch (error) {
    return jsonResponse(buildPayload({
      configured: true,
      error: error?.message || 'Alerts.in.ua fetch failed',
    }), 502, corsHeaders);
  }
}
