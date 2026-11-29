import { Outlet, useLocation } from 'react-router-dom';
import { Bell, CircleUserRound, Clock3 } from 'lucide-react';
import Sidebar from './Sidebar';

export default function Layout({ onLogout }) {
  const { pathname } = useLocation();
  const pageNames = {
    '/': 'Security Overview',
    '/devices': 'Endpoint Explorer',
    '/threats': 'Alerts',
    '/events': 'Event Explorer',
    '/rules': 'Detection Rules',
    '/settings': 'Platform Settings',
  };
  const pageName = pageNames[pathname] || 'Workspace';

  return (
    <div className="app-layout">
      <Sidebar onLogout={onLogout} />
      <div className="workspace">
        <header className="topbar">
          <div className="breadcrumb">
            <span>Workspace</span>
            <i>/</i>
            <span>{pageName}</span>
          </div>
          <div className="topbar-actions">
            <span className="topbar-status"><i /> Data environment</span>
            <span className="topbar-time"><Clock3 size={14} /> Last sync 2m ago</span>
            <button type="button" className="topbar-icon" aria-label="Notifications">
              <Bell size={17} />
            </button>
            <button type="button" className="profile-chip" aria-label="User account">
              <CircleUserRound size={20} />
            </button>
          </div>
        </header>
        <main className="main-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
