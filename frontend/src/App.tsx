import { Component, type ErrorInfo, type ReactNode, useCallback, useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Layout, type NavPage } from './components/Layout';
import { api } from './lib/api';
import { EvaluationPage } from './pages/EvaluationPage';
import { InvestigationPage } from './pages/InvestigationPage';
import { MemoryPage } from './pages/MemoryPage';
import { OverviewPage } from './pages/OverviewPage';
import { SettingsPage } from './pages/SettingsPage';
import { TimelinePage } from './pages/TimelinePage';
import type { AlertSummary, DashboardSummary } from './types/api';

class ErrorBoundary extends Component<{ children: ReactNode }, { error: string | null }> {
  constructor(props: { children: ReactNode }) {
    super(props);
    this.state = { error: null };
  }
  static getDerivedStateFromError(err: Error) {
    return { error: err.message || 'Unexpected rendering error' };
  }
  componentDidCatch(err: Error, info: ErrorInfo) {
    console.error('ThreatMind UI error:', err, info);
  }
  render() {
    if (this.state.error) {
      return (
        <div className="min-h-screen bg-[#07070B] text-[#F5F7FA] flex items-center justify-center p-6">
          <div className="max-w-md rounded-3xl border border-[#FF003C]/40 bg-[#0D0E17] p-6">
            <h2 className="text-base font-bold text-[#FF3366]">Interface Error</h2>
            <p className="mt-2 text-xs text-[#94A3B8]">{this.state.error}</p>
            <button
              onClick={() => window.location.reload()}
              className="mt-4 rounded-xl bg-[#FCEE0A] px-4 py-2 text-xs font-bold text-[#07070B]"
            >
              Reload Platform
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export function App() {
  const initialAlertParam = new URLSearchParams(window.location.search).get('alert')?.trim() || '';
  const [page, setPage] = useState<NavPage>(initialAlertParam ? 'investigation' : 'overview');
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [alerts, setAlerts] = useState<AlertSummary[]>([]);
  const [selectedAlertId, setSelectedAlertId] = useState<string>(initialAlertParam || 'INC-002');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [globalSearch, setGlobalSearch] = useState('');

  const refreshData = useCallback(async (silent = false) => {
    if (!silent) {
      setLoading(true);
      setError(null);
    }
    try {
      const [dash, list] = await Promise.all([api.getDashboard(), api.getAlerts()]);
      setSummary(dash);
      setAlerts(list.alerts);
      setLastUpdated(new Date());
      if (list.alerts.length > 0) {
        setSelectedAlertId((prev) =>
          prev && list.alerts.some((a) => a.alert_id === prev) ? prev : list.alerts[0].alert_id,
        );
      }
    } catch (err) {
      if (!silent) {
        setError(err instanceof Error ? err.message : 'Unable to reach ThreatMind backend API.');
      }
    } finally {
      if (!silent) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void refreshData(false);
  }, [refreshData]);

  // Live cross-tab sync: auto-poll every 5s while visible & immediately on tab focus
  // so alerts generated in the Hospital Portal (port 8001) appear in ThreatMind SOC immediately.
  useEffect(() => {
    const onFocusOrVisible = () => {
      if (document.visibilityState === 'visible') {
        void refreshData(true);
      }
    };
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void refreshData(true);
      }
    }, 5000);
    window.addEventListener('focus', onFocusOrVisible);
    document.addEventListener('visibilitychange', onFocusOrVisible);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener('focus', onFocusOrVisible);
      document.removeEventListener('visibilitychange', onFocusOrVisible);
    };
  }, [refreshData]);

  const handleOpenInvestigation = (alertId: string) => {
    setSelectedAlertId(alertId);
    setPage('investigation');
  };

  const handleSeedMemory = async () => {
    await api.seedMemory();
    await refreshData();
  };

  return (
    <ErrorBoundary>
      <Layout
        activePage={page}
        onNavigate={setPage}
        globalSearch={globalSearch}
        onGlobalSearch={setGlobalSearch}
        summary={summary}
      >
        <AnimatePresence mode="wait">
          <motion.div
            key={page}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -6 }}
            transition={{ duration: 0.22 }}
          >
            {page === 'overview' && (
              <OverviewPage
                summary={summary}
                alerts={alerts}
                loading={loading}
                error={error}
                lastUpdated={lastUpdated}
                globalSearch={globalSearch}
                onRefresh={() => {
                  void refreshData(false);
                }}
                onInvestigate={handleOpenInvestigation}
                onSeedMemory={handleSeedMemory}
                onOpenMemory={() => setPage('memory')}
              />
            )}

            {page === 'investigation' && (
              <InvestigationPage
                alerts={alerts}
                selectedAlertId={selectedAlertId}
                onSelectAlert={setSelectedAlertId}
                onAlertCreated={() => refreshData(true)}
                onVerdictSaved={() => refreshData(true)}
              />
            )}

            {page === 'memory' && <MemoryPage onOpenAlert={handleOpenInvestigation} />}

            {page === 'timeline' && (
              <TimelinePage alerts={alerts} onOpenAlert={handleOpenInvestigation} />
            )}

            {page === 'evaluation' && <EvaluationPage />}

            {page === 'settings' && <SettingsPage />}
          </motion.div>
        </AnimatePresence>
      </Layout>
    </ErrorBoundary>
  );
}

export default App;
