import React, { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Activity,
  Bell,
  Brain,
  Building2,
  Clock,
  FlaskConical,
  Menu,
  Radar,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  User,
  X,
} from 'lucide-react';
import type { DashboardSummary } from '../types/api';

export type NavPage =
  | 'overview'
  | 'hospital'
  | 'investigation'
  | 'memory'
  | 'timeline'
  | 'evaluation'
  | 'settings';

const NAV_ITEMS: Array<{ id: NavPage; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Command Center', icon: Radar },
  { id: 'hospital', label: 'Hospital Portal', icon: Building2 },
  { id: 'investigation', label: 'Investigations', icon: Shield },
  { id: 'memory', label: 'Memory Intelligence', icon: Brain },
  { id: 'timeline', label: 'Attack Timeline', icon: Clock },
  { id: 'evaluation', label: 'Evaluation', icon: FlaskConical },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function Layout({
  activePage,
  onNavigate,
  globalSearch,
  onGlobalSearch,
  summary,
  children,
}: {
  activePage: NavPage;
  onNavigate: (page: NavPage) => void;
  globalSearch: string;
  onGlobalSearch: (q: string) => void;
  summary: DashboardSummary | null;
  children: React.ReactNode;
}) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);

  const groqLive = Boolean(summary?.agent.configured);
  const hindsightLive = Boolean(summary?.memory.live_hindsight);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (globalSearch.trim() && activePage !== 'overview') {
      onNavigate('overview');
    }
    setSearchOpen(false);
  };

  return (
    <div className="forest-atmosphere ambient-grid min-h-screen flex flex-col text-[#F5F7EF]">
      {/* Floating Top Navigation */}
      <header className="sticky top-0 z-40 px-4 pt-4 sm:px-8">
        <div className="mx-auto flex max-w-[1480px] items-center justify-between gap-3 rounded-2xl border border-[#B7FF35]/20 bg-[#0B1009]/80 px-4 py-2.5 backdrop-blur-2xl shadow-[0_18px_40px_-18px_rgba(0,0,0,0.85)]">
          {/* Brand */}
          <button
            onClick={() => onNavigate('overview')}
            className="flex items-center gap-3 text-left group"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-[#B7FF35]/40 bg-[#142000] text-[#B7FF35] shadow-[0_0_20px_-6px_rgba(183,255,53,0.6)] transition-transform group-hover:scale-105">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="text-xs font-extrabold tracking-[0.18em] text-[#F5F7EF]">
                THREATMIND <span className="text-[#B7FF35]">HEALTH</span>
              </div>
              <div className="hidden sm:block text-[10px] text-[#929B88]">
                Autonomous Healthcare Security Intelligence
              </div>
            </div>
          </button>

          {/* Center Floating Nav Pills */}
          <nav className="hidden xl:flex items-center gap-1 rounded-xl border border-[#B7FF35]/10 bg-[#050805]/70 p-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activePage === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => onNavigate(item.id)}
                  className={`relative flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-colors ${
                    isActive ? 'text-[#050805]' : 'text-[#929B88] hover:text-[#F5F7EF]'
                  }`}
                >
                  {isActive && (
                    <motion.span
                      layoutId="activeNavPill"
                      transition={{ type: 'spring', stiffness: 380, damping: 32 }}
                      className="absolute inset-0 rounded-lg bg-[#B7FF35] shadow-[0_0_20px_-4px_rgba(183,255,53,0.65)]"
                    />
                  )}
                  <Icon className="relative z-10 h-3.5 w-3.5" />
                  <span className="relative z-10">{item.label}</span>
                </button>
              );
            })}
          </nav>

          {/* Right Controls */}
          <div className="flex items-center gap-2">
            <div className="hidden md:flex items-center gap-2 rounded-xl border border-[#B7FF35]/18 bg-[#142000]/55 px-3 py-1.5 text-[11px] font-medium text-[#E5FFB5]">
              <Activity className="h-3.5 w-3.5 text-[#B7FF35]" />
              <span>{groqLive ? 'Groq Live' : 'Offline Rules'}</span>
              <span className="text-[#929B88]">·</span>
              <span>{hindsightLive ? 'Hindsight Cloud' : 'SQLite'}</span>
            </div>

            <button
              onClick={() => setSearchOpen((s) => !s)}
              aria-label="Global search"
              className="flex h-9 w-9 items-center justify-center rounded-xl border border-[#B7FF35]/15 bg-[#050805]/70 text-[#929B88] hover:border-[#B7FF35]/40 hover:text-[#B7FF35]"
            >
              <Search className="h-4 w-4" />
            </button>

            <div className="relative">
              <button
                onClick={() => {
                  setNotifOpen((o) => !o);
                  setProfileOpen(false);
                }}
                aria-label="Notifications"
                className="relative flex h-9 w-9 items-center justify-center rounded-xl border border-[#B7FF35]/15 bg-[#050805]/70 text-[#929B88] hover:border-[#B7FF35]/40 hover:text-[#B7FF35]"
              >
                <Bell className="h-4 w-4" />
                {(summary?.warnings.length || summary?.memory.last_error) && (
                  <span className="absolute right-2 top-2 h-1.5 w-1.5 rounded-full bg-[#FF8A3D]" />
                )}
              </button>
              {notifOpen && (
                <div className="absolute right-0 mt-3 w-80 rounded-2xl border border-[#B7FF35]/20 bg-[#0B1009]/95 p-4 shadow-2xl backdrop-blur-xl">
                  <div className="text-xs font-semibold text-[#F5F7EF]">System Telemetry Alerts</div>
                  <div className="mt-2.5 space-y-2 text-xs">
                    {summary?.memory.last_error ? (
                      <div className="rounded-xl border border-[#FF8A3D]/30 bg-[#FF8A3D]/10 p-2.5 text-[#FFA35C]">
                        {summary.memory.last_error}
                      </div>
                    ) : (
                      <div className="rounded-xl border border-[#B7FF35]/25 bg-[#142000]/60 p-2.5 text-[#B7FF35]">
                        All advisory subsystems operational.
                      </div>
                    )}
                    {summary?.warnings.map((w, i) => (
                      <div key={i} className="rounded-xl border border-[#929B88]/15 bg-[#050805] p-2.5 text-[#929B88]">
                        {w}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="relative">
              <button
                onClick={() => {
                  setProfileOpen((o) => !o);
                  setNotifOpen(false);
                }}
                aria-label="Analyst profile"
                className="flex h-9 items-center gap-2 rounded-xl border border-[#B7FF35]/20 bg-[#142000]/60 px-2.5 text-xs font-semibold text-[#E5FFB5] hover:border-[#B7FF35]/45"
              >
                <User className="h-3.5 w-3.5 text-[#B7FF35]" />
                <span className="hidden sm:inline">SOC Analyst</span>
              </button>
              {profileOpen && (
                <div className="absolute right-0 mt-3 w-60 rounded-2xl border border-[#B7FF35]/20 bg-[#0B1009]/95 p-3.5 shadow-2xl backdrop-blur-xl">
                  <div className="text-xs font-semibold text-[#F5F7EF]">Healthcare SOC Analyst</div>
                  <div className="mt-0.5 text-[11px] text-[#929B88]">Human-in-the-Loop Advisory Control</div>
                  <button
                    onClick={() => {
                      setProfileOpen(false);
                      onNavigate('settings');
                    }}
                    className="mt-3 w-full rounded-xl bg-[#142000] px-3 py-2 text-left text-xs font-semibold text-[#B7FF35] hover:bg-[#142000]/80"
                  >
                    Open System Control
                  </button>
                </div>
              )}
            </div>

            <button
              onClick={() => setMobileOpen((m) => !m)}
              aria-label="Menu"
              className="xl:hidden flex h-9 w-9 items-center justify-center rounded-xl border border-[#B7FF35]/20 bg-[#142000]/60 text-[#B7FF35]"
            >
              {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {/* Expandable Search Bar */}
        <AnimatePresence>
          {searchOpen && (
            <motion.form
              initial={{ opacity: 0, y: -8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -8 }}
              onSubmit={handleSearchSubmit}
              className="mx-auto mt-2 max-w-[1480px]"
            >
              <div className="flex items-center gap-2 rounded-2xl border border-[#B7FF35]/25 bg-[#0B1009]/95 px-4 py-2.5 backdrop-blur-xl">
                <Search className="h-4 w-4 text-[#B7FF35]" />
                <input
                  autoFocus
                  type="text"
                  value={globalSearch}
                  onChange={(e) => onGlobalSearch(e.target.value)}
                  placeholder="Search alert ID, clinician account, clinical app, or external domain..."
                  className="flex-1 bg-transparent text-xs text-[#F5F7EF] placeholder-[#929B88] focus:outline-none"
                />
                {globalSearch && (
                  <button
                    type="button"
                    onClick={() => onGlobalSearch('')}
                    className="text-xs text-[#929B88] hover:text-[#F5F7EF]"
                  >
                    Clear
                  </button>
                )}
              </div>
            </motion.form>
          )}
        </AnimatePresence>

        {/* Mobile Nav Drawer */}
        <AnimatePresence>
          {mobileOpen && (
            <motion.div
              initial={{ opacity: 0, y: -10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              className="xl:hidden mx-auto mt-2 max-w-[1480px] rounded-2xl border border-[#B7FF35]/20 bg-[#0B1009]/95 p-3 backdrop-blur-xl"
            >
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {NAV_ITEMS.map((item) => {
                  const Icon = item.icon;
                  const isActive = activePage === item.id;
                  return (
                    <button
                      key={item.id}
                      onClick={() => {
                        onNavigate(item.id);
                        setMobileOpen(false);
                      }}
                      className={`flex items-center gap-2 rounded-xl px-3 py-2.5 text-xs font-semibold ${
                        isActive
                          ? 'bg-[#B7FF35] text-[#050805]'
                          : 'bg-[#050805]/60 text-[#929B88] hover:text-[#F5F7EF]'
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5" />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </header>

      <main className="mx-auto w-full max-w-[1480px] flex-1 px-4 py-8 sm:px-8">
        {children}
      </main>
    </div>
  );
}
