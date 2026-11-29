export default function KpiCard({ label, value, sub, icon: Icon, color = 'blue', delay = 0 }) {
  return (
    <div className={`kpi-card ${color} animate-in animate-in-delay-${delay}`}>
      <div className="kpi-card-header">
        <span className="kpi-card-label">{label}</span>
        {Icon && (
          <div className={`kpi-card-icon ${color}`}>
            <Icon size={17} />
          </div>
        )}
      </div>
      <div className="kpi-card-value">{value ?? '—'}</div>
      {sub && <div className="kpi-card-sub"><span />{sub}</div>}
    </div>
  );
}
