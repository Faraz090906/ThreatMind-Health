import {
  Component,
  useCallback,
  useEffect,
  useState,
  type ErrorInfo,
  type ReactNode,
} from 'react';
import {
  Activity,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  MessageSquare,
  Radar,
  ShieldAlert,
  Stethoscope,
  Users,
} from 'lucide-react';
import {
  checkConnections,
  hospitalApi,
  socApi,
  type ChatCapabilities,
  type ConnectionHealth,
  type HospitalSession,
  type SocAlertSummary,
} from './api';
import { AssistantView } from './components/AssistantView';
import { DashboardView } from './components/DashboardView';
import { LabsIntegrationsView } from './components/LabsIntegrationsView';
import { LoginView } from './components/LoginView';
import { PatientEmrView } from './components/PatientEmrView';
import { StaffIamView } from './components/StaffIamView';
import { TelemetryDrawer } from './components/TelemetryDrawer';
import { Badge, formatRoleLabel } from './components/Ui';

type PortalTab = 'dashboard' | 'emr' | 'assistant' | 'iam' | 'labs';

const NAV_TABS: Array<{ id: PortalTab; label: string; icon: ReactNode }> = [
  { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard className="h-4 w-4" /> },
  { id: 'emr', label: 'Patient EMR / FHIR', icon: <Users className="h-4 w-4" /> },
  { id: 'assistant', label: 'Clinical AI', icon: <MessageSquare className="h-4 w-4" /> },
  { id: 'iam', label: 'Staff & IAM', icon: <ShieldAlert className="h-4 w-4" /> },
  { id: 'labs', label: 'Labs & Exports', icon: <FlaskConical className="h-4 w-4" /> },
];

class ErrorBoundary extends Component<{ children: ReactNode }, { error: string | null }> {
  constructor(props: { children: ReactNode }) {
    super(props);
    this.state = { error: null };
  }
  static getDerivedStateFromError(error: Error) {
    return { error: error.message || 'Unexpected rendering error' };
  }
  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('MetroHealth Portal error:', error, info);
  }
  render() {
    if (this.state.error) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-[#F8FAFC] p-6">
          <div className="max-w-md rounded-2xl border border-rose-200 bg-white p-6 shadow-sm">
            <h2 className="text-base font-bold text-rose-800">Interface Error</h2>
            <p className="mt-2 text-xs text-[#475569]">{this.state.error}</p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="mt-4 rounded-xl bg-[#0D9488] px-4 py-2 text-xs font-semibold text-white"
            >
              Reload Portal
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export function App() {
  const [session, setSession] = useState<HospitalSession | null>(null);
  const [caps, setCaps] = useState<ChatCapabilities | null>(null);
  const [activeTab, setActiveTab] = useState<PortalTab>('dashboard');
  const [health, setHealth] = useState<ConnectionHealth | null>(null);

  // Live SOC telemetry drawer
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [hospAlerts, setHospAlerts] = useState<SocAlertSummary[]>([]);
  const [pollError, setPollError] = useState<string | null>(null);
  const [lastPolledAt, setLastPolledAt] = useState<string | null>(null);

  const refreshHealth = useCallback(async (token?: string) => {
    const status = await checkConnections(token);
    setHealth(status);
  }, []);

  const refreshAlerts = useCallback(async () => {
    try {
      const res = await socApi.listAlerts();
      const filtered = res.alerts.filter((a) => a.alert_id.startsWith('HOSP-'));
      filtered.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
      setHospAlerts(filtered);
      setPollError(null);
      setLastPolledAt(new Date().toLocaleTimeString());
    } catch (err) {
      setPollError(
        err instanceof Error
          ? err.message
          : 'Unable to poll ThreatMind SOC alerts (/api/alerts).',
      );
    }
  }, []);

  useEffect(() => {
    void refreshHealth(session?.token);
    const id = window.setInterval(() => {
      void refreshHealth(session?.token);
    }, 15000);
    return () => window.clearInterval(id);
  }, [session?.token, refreshHealth]);

  useEffect(() => {
    if (!session) return;
    void refreshAlerts();
    const id = window.setInterval(() => {
      void refreshAlerts();
    }, 3000);
    return () => window.clearInterval(id);
  }, [session, refreshAlerts]);

  useEffect(() => {
    if (!session) {
      setCaps(null);
      return;
    }
    void hospitalApi
      .capabilities(session.token)
      .then((c) => setCaps(c))
      .catch(() => setCaps(null));
  }, [session]);

  const handleAuthenticated = (next: HospitalSession) => {
    setSession(next);
    setActiveTab('dashboard');
    void refreshHealth(next.token);
    void refreshAlerts();
  };

  const handleSignOut = async () => {
    if (session) {
      try {
        await hospitalApi.logout(session.token);
      } catch {
        // Ignore if session already expired or revoked
      }
    }
    setSession(null);
    setCaps(null);
    setDrawerOpen(false);
    setHospAlerts([]);
  };

  if (!session) {
    return (
      <ErrorBoundary>
        <LoginView
          health={health}
          onAuthenticated={handleAuthenticated}
          onCheckHealth={() => void refreshHealth()}
        />
      </ErrorBoundary>
    );
  }

  return (
    <ErrorBoundary>
      <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A]">
        {/* Header */}
        <header className="sticky top-0 z-30 border-b border-[#E2E8F0] bg-[#FFFFFF]/95 backdrop-blur">
          <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
            {/* Brand */}
            <div className="flex items-center gap-3">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#0D9488] text-white shadow-sm">
                <Stethoscope className="h-5 w-5" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-bold text-[#0F172A]">
                    MetroHealth Clinical Portal
                  </span>
                  <Badge tone="sky">Synthetic demo data</Badge>
                </div>
                <div className="text-[11px] text-[#475569]">
                  {session.department} · Session active
                </div>
              </div>
            </div>

            {/* Right controls */}
            <div className="flex flex-wrap items-center gap-2">
              {/* Connection health badge */}
              <button
                type="button"
                onClick={() => void refreshHealth(session.token)}
                title={`Last checked: ${health?.checkedAt || 'never'}`}
                className="flex items-center gap-2 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1.5 text-[11px] font-medium text-[#475569] hover:border-[#0D9488]/60"
              >
                <Activity className="h-3.5 w-3.5 text-[#0D9488]" />
                <span className="inline-flex items-center gap-1">
                  <span
                    className={`h-2 w-2 rounded-full ${health?.hospitalOk ? 'bg-emerald-500' : 'bg-rose-500'}`}
                  />
                  Hospital
                </span>
                <span className="text-slate-300">|</span>
                <span className="inline-flex items-center gap-1">
                  <span
                    className={`h-2 w-2 rounded-full ${health?.socOk ? 'bg-emerald-500' : 'bg-rose-500'}`}
                  />
                  SOC
                </span>
              </button>

              {/* Live telemetry drawer button */}
              <button
                type="button"
                onClick={() => setDrawerOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#0284C7]/30 bg-sky-50 px-3 py-1.5 text-xs font-semibold text-[#0284C7] hover:bg-sky-100"
              >
                <Radar className="h-3.5 w-3.5" />
                Telemetry
                <span className="rounded-full bg-[#0284C7] px-1.5 py-0.5 text-[10px] font-bold text-white">
                  {hospAlerts.length}
                </span>
              </button>

              {/* Logged-in user & role */}
              <div className="flex items-center gap-2 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1.5 text-xs">
                <span className="font-semibold text-[#0F172A]">{session.username}</span>
                <Badge tone="teal">{formatRoleLabel(session.role)}</Badge>
              </div>

              {/* Sign out */}
              <button
                type="button"
                onClick={() => void handleSignOut()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#E2E8F0] bg-[#FFFFFF] px-3 py-1.5 text-xs font-semibold text-[#475569] hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign out
              </button>
            </div>
          </div>

          {/* Navigation bar */}
          <div className="border-t border-[#E2E8F0] bg-[#F8FAFC]/80">
            <nav className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-4 py-2 sm:px-6">
              {NAV_TABS.map((tab) => {
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    className={`inline-flex shrink-0 items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold transition-colors ${
                      active
                        ? 'bg-[#0D9488] text-white shadow-sm'
                        : 'text-[#475569] hover:bg-white hover:text-[#0F172A]'
                    }`}
                  >
                    {tab.icon}
                    {tab.label}
                  </button>
                );
              })}
            </nav>
          </div>
        </header>

        {/* Main Content */}
        <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
          {activeTab === 'dashboard' && (
            <DashboardView
              session={session}
              caps={caps}
              hospAlertCount={hospAlerts.length}
              onNavigate={setActiveTab}
              onOpenTelemetry={() => setDrawerOpen(true)}
            />
          )}

          {activeTab === 'emr' && (
            <PatientEmrView
              session={session}
              onAlertTriggered={() => void refreshAlerts()}
            />
          )}

          {activeTab === 'assistant' && (
            <AssistantView
              session={session}
              caps={caps}
              onAlertTriggered={() => void refreshAlerts()}
            />
          )}

          {activeTab === 'iam' && (
            <StaffIamView
              session={session}
              onAlertTriggered={() => void refreshAlerts()}
            />
          )}

          {activeTab === 'labs' && (
            <LabsIntegrationsView
              session={session}
              onAlertTriggered={() => void refreshAlerts()}
            />
          )}
        </main>

        {/* Live Telemetry Drawer */}
        <TelemetryDrawer
          open={drawerOpen}
          onClose={() => setDrawerOpen(false)}
          alerts={hospAlerts}
          pollError={pollError}
          lastPolledAt={lastPolledAt}
          onRefresh={() => void refreshAlerts()}
        />
      </div>
    </ErrorBoundary>
  );
}

export default App;
