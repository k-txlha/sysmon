import { NavLink } from 'react-router-dom';
import {
  Aperture,
  LayoutDashboard,
  Monitor,
  ShieldAlert,
  ScrollText,
  SlidersHorizontal,
  Settings,
  ChevronDown,
  PanelLeftClose,
  CircleHelp,
} from 'lucide-react';

const navItems = [
  { label: 'Workspace', section: true },
  { to: '/', icon: LayoutDashboard, label: 'Security Overview' },
  { to: '/devices', icon: Monitor, label: 'Endpoints' },
  { to: '/events', icon: ScrollText, label: 'Events' },
  { to: '/threats', icon: ShieldAlert, label: 'Alerts', badge: '22' },
  { label: 'Settings', section: true },
  { to: '/rules', icon: SlidersHorizontal, label: 'Detection rules' },
  { to: '/settings', icon: Settings, label: 'Development' },
];

export default function Sidebar({ onLogout }) {
  return (
    <aside className="sidebar">
      <div className="sidebar-header">
        <div className="sidebar-logo">
          <Aperture />
        </div>
        <div className="sidebar-brand">
          <span className="sidebar-brand-name">Sysmon</span>
        </div>
        <PanelLeftClose className="sidebar-collapse" size={17} />
      </div>

      <div className="environment-card">
        <span className="environment-card-label">Current workspace</span>
        <button type="button" className="environment-select">
          <span><i /> Development</span>
          <ChevronDown size={14} />
        </button>
      </div>

      <nav className="sidebar-nav">
        {navItems.map((item, i) =>
          item.section ? (
            <div key={i} className="sidebar-section-label">
              {item.label}
            </div>
          ) : (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) =>
                `nav-link${isActive ? ' active' : ''}`
              }
              end={item.to === '/'}
            >
              <item.icon />
              <span>{item.label}</span>
              {item.badge && <span className="nav-badge">{item.badge}</span>}
            </NavLink>
          )
        )}
      </nav>

      <div className="sidebar-footer">
        <div className="sidebar-footer-info">
          <span className="system-dot" />
          <span>System operational</span>
        </div>
        <div className="sidebar-footer-links">
          <button type="button" onClick={onLogout}>Sign out</button>
          <CircleHelp size={15} />
        </div>
      </div>
    </aside>
  );
}
