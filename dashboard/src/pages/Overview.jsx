import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  BellRing,
  CalendarDays,
  ChevronDown,
  CircleGauge,
  MonitorCheck,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { getAlerts, getAlertStats, getDeviceStats, getEventStats } from '../api/client';
import KpiCard from '../components/KpiCard';
import SeverityBadge from '../components/SeverityBadge';

function SparkBars({ data }) {
  if (!data.length) {
    return <div className="chart-empty-state">No telemetry data available for this window.</div>;
  }
  const values = data;
  const max = Math.max(...values.map((item) => (item.total || item.system || 0) + (item.process || 0)), 1);

  return (
    <div className="telemetry-chart" aria-label="24 hour telemetry volume chart">
      <div className="chart-grid-lines"><i /><i /><i /><i /></div>
      <div className="telemetry-bars">
        {values.map((item, index) => (
          <div className="telemetry-bar-group" key={`${item.hour}-${index}`}>
            <span
              className="bar-system"
              style={{ height: `${Math.max(8, ((item.system || item.total || 0) / max) * 100)}%` }}
            />
            <span
              className="bar-process"
              style={{ height: `${Math.max(10, ((item.process || 0) / max) * 100)}%` }}
            />
          </div>
        ))}
      </div>
      <div className="chart-axis">
        <span>12:00</span><span>18:00</span><span>00:00</span><span>06:00</span><span>12:00</span>
      </div>
    </div>
  );
}

export default function Overview() {
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [alertStats, setAlertStats] = useState(null);
  const [deviceStats, setDeviceStats] = useState(null);
  const [eventStats, setEventStats] = useState(null);
  const [recentAlerts, setRecentAlerts] = useState([]);
  const [lastRefreshed, setLastRefreshed] = useState(new Date());

  const fetchData = useCallback(async (manual = false) => {
    if (manual) setRefreshing(true);
    const [alerts, devices, events, recent] = await Promise.allSettled([
      getAlertStats(),
      getDeviceStats(),
      getEventStats(),
      getAlerts({ limit: 5 }),
    ]);
    if (alerts.status === 'fulfilled') setAlertStats(alerts.value);
    if (devices.status === 'fulfilled') setDeviceStats(devices.value);
    if (events.status === 'fulfilled') setEventStats(events.value);
    if (recent.status === 'fulfilled') {
      const value = recent.value;
      setRecentAlerts(Array.isArray(value) ? value : value.alerts || value.items || []);
    }
    setLastRefreshed(new Date());
    setLoading(false);
    setRefreshing(false);
  }, []);

  useEffect(() => {
    fetchData();
    const timer = window.setInterval(fetchData, 15000);
    return () => window.clearInterval(timer);
  }, [fetchData]);

  const criticalCount = useMemo(
    () => alertStats?.severity_breakdown?.find((item) => item.severity === 'CRITICAL')?.count || 0,
    [alertStats]
  );
  const endpointHealth = deviceStats?.total_devices
    ? Math.round((deviceStats.online_devices / deviceStats.total_devices) * 100)
    : null;
  const eventCount = eventStats?.total_events;
  const processEvents = eventStats?.process_events;
  const systemEvents = eventCount !== undefined && processEvents !== undefined
    ? eventCount - processEvents
    : undefined;

  return (
    <div className="page-container overview-page">
      <div className="page-header">
        <div>
          <div className="eyebrow">Security monitoring</div>
          <h1 className="page-title">Security Overview</h1>
          <p className="page-subtitle">A working view of fleet health and activity.</p>
        </div>
        <div className="page-header-actions">
          <button type="button" className="date-control">
            <CalendarDays size={15} />
            Last 24 hours
            <ChevronDown size={14} />
          </button>
          <button
            type="button"
            className="btn-secondary compact"
            onClick={() => fetchData(true)}
            disabled={refreshing}
          >
            <RefreshCw size={14} className={refreshing ? 'animate-spin' : ''} />
            Refresh
          </button>
        </div>
      </div>

      <div className="kpi-grid overview-kpis">
        <KpiCard label="Total endpoints" value={deviceStats?.total_devices} sub={`${deviceStats?.online_devices ?? 0} online`} icon={MonitorCheck} color="blue" />
        <KpiCard label="Online" value={deviceStats?.online_devices} sub={`${endpointHealth ?? '—'}% of fleet`} icon={ShieldCheck} color="green" delay={1} />
        <KpiCard label="Offline" value={deviceStats?.offline_devices} sub={`${deviceStats?.offline_devices ?? 0} devices need attention`} icon={Activity} color="amber" delay={2} />
        <KpiCard label="Events / 24h" value={eventCount} sub="Processed by collectors" icon={CircleGauge} color="blue" delay={3} />
        <KpiCard label="Critical alerts" value={criticalCount} sub="Require immediate triage" icon={BellRing} color="red" delay={4} />
      </div>

      <div className="overview-grid">
        <section className="card telemetry-card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Telemetry volume</h2>
              <p className="card-meta">Events processed over the last 24 hours</p>
            </div>
            <span className="card-badge">24h <ChevronDown size={12} /></span>
          </div>
          <div className="card-content">
            <div className="chart-legend">
              <span><i className="legend-system" /> System events</span>
              <span><i className="legend-process" /> Process events</span>
            </div>
            <SparkBars data={eventStats?.timeline_24h || alertStats?.timeline_24h || []} />
          </div>
        </section>

        <section className="card health-card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Endpoint health</h2>
              <p className="card-meta">Fleet availability</p>
            </div>
            <span className="card-badge">Live</span>
          </div>
          <div className="card-content">
            <div className="health-score">{endpointHealth ?? '—'}<small>%</small></div>
            <span className="health-change">{endpointHealth === null ? 'Waiting for fleet data' : 'Endpoint availability'}</span>
            <div className="health-meter"><span style={{ width: `${endpointHealth ?? 0}%` }} /></div>
            <div className="health-list">
              <div><span><i className="online" /> Online</span><strong>{deviceStats?.online_devices ?? '—'}</strong></div>
              <div><span><i className="idle" /> Monitored</span><strong>{deviceStats?.total_devices ?? '—'}</strong></div>
              <div><span><i className="offline" /> Offline</span><strong>{deviceStats?.offline_devices ?? '—'}</strong></div>
            </div>
            <p className="card-footnote">Active endpoint agents report to the collector every 30 seconds.</p>
          </div>
        </section>

        <section className="card events-card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Recent security events</h2>
              <p className="card-meta">Latest activity across the fleet</p>
            </div>
            <Link className="text-link" to="/events">View all <ArrowRight size={13} /></Link>
          </div>
          <div className="overview-event-table">
            <div className="overview-table-head">
              <span>Time (UTC)</span><span>Host ID</span><span>Event</span><span>Severity</span>
            </div>
            {recentAlerts.slice(0, 4).map((item) => (
              <div className="overview-table-row" key={item.id || `${item.agent_id}-${item.timestamp}`}>
                <span>{new Date(item.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</span>
                <code>{item.agent_id || 'HOST-001'}</code>
                <span className="event-process">{item.rule_name || 'Process event'}</span>
                <SeverityBadge severity={item.severity || 'LOW'} />
              </div>
            ))}
            {!recentAlerts.length && <div className="table-empty-inline">No recent security events.</div>}
          </div>
        </section>

        <section className="card activity-card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Activity timeline</h2>
              <p className="card-meta">Recent operational changes</p>
            </div>
            <span className="live-label"><i /> Live</span>
          </div>
          <div className="card-content activity-list">
            {recentAlerts.slice(0, 4).map((item) => (
              <div key={`activity-${item.id}`}>
                <i />
                <span>
                  <strong>{item.rule_name}</strong>
                  <small>{item.agent_id} · {new Date(item.timestamp).toLocaleTimeString()}</small>
                </span>
              </div>
            ))}
            {!recentAlerts.length && <p className="text-muted text-sm">No activity recorded.</p>}
          </div>
        </section>
      </div>

      <section className="card summary-card">
        <div className="card-header">
          <h2 className="card-title">Telemetry composition</h2>
          <span className="summary-period">Rolling 24-hour window</span>
        </div>
        <div className="summary-grid">
          <div><strong>{eventCount ?? '—'}</strong><span>Total events</span></div>
          <div><strong>{systemEvents ?? '—'}</strong><span>System activity</span></div>
          <div><strong>{processEvents ?? '—'}</strong><span>Process events</span></div>
          <div><strong>{alertStats?.total_alerts ?? '—'}</strong><span>Alerts</span></div>
        </div>
      </section>
      <footer className="workspace-footer">
        <span><i /> All collectors responding</span>
        <span>Refresh interval: 15s · Last updated {lastRefreshed.toLocaleTimeString()}</span>
      </footer>
      {loading && <span className="sr-only">Loading dashboard telemetry</span>}
    </div>
  );
}
