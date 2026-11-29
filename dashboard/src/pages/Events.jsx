import React, { useState, useEffect, useCallback } from 'react';
import {
  Download,
  RefreshCw,
  CheckCircle2,
  XCircle,
} from 'lucide-react';
import { getEvents } from '../api/client';
import DataTable from '../components/DataTable';
import FilterBar from '../components/FilterBar';
import DetailDrawer from '../components/DetailDrawer';

export default function Events() {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [totalEvents, setTotalEvents] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 25;

  // Filters
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [logonTypeFilter, setLogonTypeFilter] = useState('');
  const [selectedEvent, setSelectedEvent] = useState(null);

  const fetchEventsData = useCallback(async () => {
    setLoading(true);
    try {
      const params = {
        limit: pageSize,
        offset: (page - 1) * pageSize,
      };
      if (statusFilter) params.status = statusFilter;
      if (logonTypeFilter) params.logon_type = logonTypeFilter;
      if (search) params.username = search;

      const res = await getEvents(params);

      const items = Array.isArray(res) ? res : res.events || res.items || [];
      setEvents(items);
      setTotalEvents(res.total ?? items.length);
    } catch (err) {
      console.error('Failed to load events:', err);
      setEvents([]);
    } finally {
      setLoading(false);
    }
  }, [page, statusFilter, logonTypeFilter, search]);

  useEffect(() => {
    fetchEventsData();
  }, [fetchEventsData]);

  const handleExportCsv = () => {
    if (events.length === 0) return;

    const headers = [
      'Timestamp',
      'Agent ID',
      'Event ID',
      'Status',
      'Username',
      'Domain',
      'Logon Type',
      'Source IP',
    ];
    const rows = events.map((e) => [
      e.timestamp,
      e.agent_id,
      e.event_id,
      e.status,
      e.username,
      e.domain || '',
      e.logon_type || '',
      e.source_ip || '',
    ]);

    const csvContent =
      'data:text/csv;charset=utf-8,' +
      [headers.join(','), ...rows.map((r) => r.map((c) => `"${c}"`).join(','))].join('\n');

    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `sysmon_events_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const handleOpenDetail = (event) => setSelectedEvent(event);

  const columns = [
    {
      key: 'timestamp',
      label: 'Timestamp',
      sortable: true,
      width: '180px',
      render: (val) => (val ? new Date(val).toLocaleString() : '—'),
    },
    {
      key: 'status',
      label: 'Status',
      width: '110px',
      render: (val) => {
        const isSuccess = val === 'SUCCESS' || val === 0;
        return (
          <span className={`status-badge-pill ${isSuccess ? 'success' : 'failure'}`}>
            {isSuccess ? <CheckCircle2 size={12} /> : <XCircle size={12} />}
            {isSuccess ? 'SUCCESS' : 'FAILURE'}
          </span>
        );
      },
    },
    {
      key: 'event_id',
      label: 'Event ID',
      width: '100px',
      render: (val) => <span className="mono-badge">{val || '4624'}</span>,
    },
    {
      key: 'username',
      label: 'User Account',
      render: (val, row) => (
        <div>
          <span className="font-medium text-heading">{val || 'SYSTEM'}</span>
          {row.domain && <span className="text-xs text-muted block">@{row.domain}</span>}
        </div>
      ),
    },
    {
      key: 'logon_type',
      label: 'Logon Type',
      width: '120px',
      render: (val) => {
        const types = {
          2: 'Interactive',
          3: 'Network',
          7: 'Unlock',
          10: 'Remote (RDP)',
        };
        return (
          <span className="text-xs text-secondary">
            {val} {types[val] ? `(${types[val]})` : ''}
          </span>
        );
      },
    },
    {
      key: 'source_ip',
      label: 'Source IP',
      render: (val) => <code className="mono-badge">{val || '127.0.0.1'}</code>,
    },
    {
      key: 'agent_id',
      label: 'Agent ID',
      render: (val) => <span className="text-xs text-muted font-mono">{val}</span>,
    },
  ];

  return (
    <div className="page-container">
      {/* Header */}
      <div className="page-header">
        <div>
          <h1 className="page-title">Event Explorer</h1>
          <p className="page-subtitle">Search and investigate raw telemetry across the endpoint fleet.</p>
        </div>
        <div className="page-header-actions">
          <button
            type="button"
            className="btn-secondary"
            onClick={handleExportCsv}
            disabled={events.length === 0}
          >
            <Download size={14} /> Export CSV
          </button>
          <button type="button" className="btn-secondary" onClick={fetchEventsData}>
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            Refresh
          </button>
        </div>
      </div>

      {/* Filter Bar */}
      <FilterBar
        searchValue={search}
        onSearchChange={setSearch}
        searchPlaceholder="Search event, user, process, or source..."
        filters={[
          {
            id: 'status',
            label: 'All Outcomes',
            value: statusFilter,
            onChange: setStatusFilter,
            options: [
              { value: 'SUCCESS', label: 'SUCCESS (Logon OK)' },
              { value: 'FAILURE', label: 'FAILURE (Failed Auth)' },
            ],
          },
          {
            id: 'logon_type',
            label: 'All Logon Types',
            value: logonTypeFilter,
            onChange: setLogonTypeFilter,
            options: [
              { value: '2', label: 'Type 2: Interactive (Console)' },
              { value: '3', label: 'Type 3: Network (SMB/RPC)' },
              { value: '10', label: 'Type 10: RemoteDesktop (RDP)' },
            ],
          },
        ]}
        onReset={() => {
          setSearch('');
          setStatusFilter('');
          setLogonTypeFilter('');
          setPage(1);
        }}
      />

      {/* Event Logs Table */}
      <DataTable
        columns={columns}
        data={events}
        loading={loading}
        emptyMessage="No security events recorded matching criteria."
        onRowClick={handleOpenDetail}
        pagination={{
          page,
          pageSize,
          total: totalEvents,
          onPageChange: setPage,
        }}
      />

      <DetailDrawer
        isOpen={!!selectedEvent}
        onClose={() => setSelectedEvent(null)}
        title={selectedEvent?.process_name || `Event ${selectedEvent?.event_id || ''}`}
        subtitle={`Event ID: ${selectedEvent?.event_id || 'Unknown'} · Endpoint: ${selectedEvent?.agent_id || 'Unknown'}`}
        width="720px"
      >
        {selectedEvent && (
          <div className="drawer-content-stack">
            <div className="info-grid">
              <div className="info-box">
                <span className="info-label">Timestamp</span>
                <span className="info-value font-mono">
                  {selectedEvent.timestamp ? new Date(selectedEvent.timestamp).toLocaleString() : '—'}
                </span>
              </div>
              <div className="info-box">
                <span className="info-label">Outcome</span>
                <span className={`status-badge-pill ${selectedEvent.status === 'SUCCESS' || selectedEvent.status === 0 ? 'success' : 'failure'}`}>
                  {selectedEvent.status || 'RECORDED'}
                </span>
              </div>
              <div className="info-box">
                <span className="info-label">User account</span>
                <span className="info-value">{selectedEvent.username || 'SYSTEM'}</span>
              </div>
              <div className="info-box">
                <span className="info-label">Logon type</span>
                <span className="info-value">{selectedEvent.logon_type || '—'}</span>
              </div>
              <div className="info-box">
                <span className="info-label">Source IP</span>
                <code className="info-value">{selectedEvent.source_ip || '127.0.0.1'}</code>
              </div>
              <div className="info-box">
                <span className="info-label">Endpoint</span>
                <code className="info-value">{selectedEvent.agent_id || '—'}</code>
              </div>
            </div>
            <div className="drawer-section">
              <h4 className="section-title">Raw event record</h4>
              <pre className="code-block">{JSON.stringify(selectedEvent, null, 2)}</pre>
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
