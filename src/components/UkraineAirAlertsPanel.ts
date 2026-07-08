import { Panel } from './Panel';
import { joinSafeHtml, safeHtml } from '@/utils/sanitize';
import { t } from '@/services/i18n';
import type { UkraineAirAlert, UkraineAirAlertsResponse } from '@/services/ukraine-air-alerts';

export class UkraineAirAlertsPanel extends Panel {
  private alerts: UkraineAirAlert[] = [];
  private activeCount = 0;
  private oblastCount = 0;

  constructor() {
    super({
      id: 'ukraine-air-alerts',
      title: t('panels.ukraineAirAlerts'),
      showCount: true,
      trackActivity: true,
      infoTooltip: t('components.ukraineAirAlerts.infoTooltip'),
    });
    this.showLoading(t('components.ukraineAirAlerts.checking'));
  }

  public setData(data: UkraineAirAlertsResponse): void {
    if (!data.configured) {
      this.setSafeContent(safeHtml`<div class="panel-empty">${t('components.ukraineAirAlerts.notConfigured')}</div>`);
      this.setCount(0);
      return;
    }

    const prevCount = this.alerts.length;
    this.alerts = data.alerts || [];
    this.activeCount = data.activeCount || this.alerts.length;
    this.oblastCount = data.oblastCount || 0;
    this.setCount(this.activeCount);

    if (prevCount === 0 && this.activeCount > 0) {
      this.setNewBadge(this.activeCount);
    }

    this.render(data.error);
  }

  private formatAlertTime(dateStr: string): string {
    try {
      const ts = new Date(dateStr).getTime();
      if (!Number.isFinite(ts)) return '';
      const diff = Date.now() - ts;
      if (diff < 60_000) return t('components.ukraineAirAlerts.justNow');
      const mins = Math.floor(diff / 60_000);
      if (mins < 60) return `${mins}m`;
      const hours = Math.floor(mins / 60);
      if (hours < 24) return `${hours}h`;
      return `${Math.floor(hours / 24)}d`;
    } catch {
      return '';
    }
  }

  private formatLocation(alert: UkraineAirAlert): string {
    const parts = [
      alert.locationTitle,
      alert.raion,
      alert.oblast,
    ].map(part => part?.trim()).filter(Boolean);
    return [...new Set(parts)].join(', ');
  }

  private render(error?: string): void {
    if (error) {
      this.setSafeContent(safeHtml`
        <div class="oref-panel-content">
          <div class="oref-status oref-danger">
            <span class="oref-status-icon">!</span>
            <span>${error}</span>
          </div>
        </div>
      `);
      return;
    }

    if (this.activeCount === 0) {
      this.setSafeContent(safeHtml`
        <div class="oref-panel-content">
          <div class="oref-status oref-ok">
            <span class="oref-status-icon">&#x2705;</span>
            <span>${t('components.ukraineAirAlerts.noAlerts')}</span>
          </div>
        </div>
      `);
      return;
    }

    const alertRows = joinSafeHtml(this.alerts.slice(0, 20).map(alert => {
      const location = this.formatLocation(alert);
      const time = this.formatAlertTime(alert.startedAt || alert.updatedAt);
      const notes = alert.notes ? safeHtml`<div class="oref-alert-areas">${alert.notes}</div>` : safeHtml``;
      return safeHtml`<div class="oref-alert-row">
        <div class="oref-alert-header">
          <span class="oref-alert-title">${alert.typeLabel}</span>
          <span class="oref-alert-time">${time}</span>
        </div>
        <div class="oref-alert-areas">${location}</div>
        ${notes}
      </div>`;
    }));

    const oblastLabel = this.oblastCount > 0
      ? safeHtml`<div class="oref-wave-summary">${t('components.ukraineAirAlerts.oblastSummary', { count: String(this.oblastCount) })}</div>`
      : safeHtml``;

    this.setSafeContent(safeHtml`
      <div class="oref-panel-content">
        <div class="oref-status oref-danger">
          <span class="oref-pulse"></span>
          <span>${t('components.ukraineAirAlerts.activeAlerts', { count: String(this.activeCount) })}</span>
        </div>
        ${oblastLabel}
        <div class="oref-list">${alertRows}</div>
      </div>
    `);
  }
}
