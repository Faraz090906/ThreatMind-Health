import { useEffect, useState } from 'react';
import {
  Activity,
  ArrowRight,
  Building2,
  ClipboardList,
  FileText,
  FlaskConical,
  MessageSquare,
  Package,
  RefreshCw,
  ShieldAlert,
  Users,
} from 'lucide-react';
import {
  ApiError,
  hospitalApi,
  type AdminOperationsSummary,
  type ChatCapabilities,
  type HospitalSession,
  type NotificationItem,
  type PatientSummary,
} from '../api';
import { Badge, Card, ErrorBanner, formatTime } from './Ui';

interface DashboardViewProps {
  session: HospitalSession;
  caps: ChatCapabilities | null;
  hospAlertCount: number;
  onNavigate: (tab: 'emr' | 'assistant' | 'iam' | 'labs') => void;
  onOpenTelemetry: () => void;
}

interface Counts {
  patients: number;
  departments: number;
  documents: number | null;
  inventoryLow: number | null;
  inventoryTotal: number | null;
  careTasks: number | null;
  labs: number | null;
  imaging: number | null;
}

export function DashboardView({
  session,
  caps,
  hospAlertCount,
  onNavigate,
  onOpenTelemetry,
}: DashboardViewProps) {
  const [counts, setCounts] = useState<Counts>({
    patients: 0,
    departments: 0,
    documents: null,
    inventoryLow: null,
    inventoryTotal: null,
    careTasks: null,
    labs: null,
    imaging: null,
  });
  const [ops, setOps] = useState<AdminOperationsSummary | null>(null);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [patients, setPatients] = useState<PatientSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [patRes, deptRes, notifRes] = await Promise.all([
        hospitalApi.patients(session.token),
        hospitalApi.departments(session.token),
        hospitalApi.notifications(session.token).catch(() => ({ notifications: [], total: 0 })),
      ]);

      setPatients(patRes.patients);
      setNotifications(notifRes.notifications);

      const next: Counts = {
        patients: patRes.total,
        departments: deptRes.total,
        documents: null,
        inventoryLow: null,
        inventoryTotal: null,
        careTasks: null,
        labs: null,
        imaging: null,
      };

      const tasks: Array<Promise<void>> = [];

      if (caps?.can_query_documents) {
        tasks.push(
          hospitalApi
            .documents(session.token)
            .then((r) => {
              next.documents = r.total;
            })
            .catch(() => undefined),
        );
      }
      if (caps?.can_query_inventory) {
        tasks.push(
          hospitalApi
            .inventory(session.token)
            .then((r) => {
              next.inventoryTotal = r.total;
              next.inventoryLow = r.items.filter((i) => i.below_threshold).length;
            })
            .catch(() => undefined),
        );
      }
      if (caps?.can_query_care_tasks) {
        tasks.push(
          hospitalApi
            .careTasks(session.token)
            .then((r) => {
              next.careTasks = r.total;
            })
            .catch(() => undefined),
        );
      }
      if (caps?.can_query_labs) {
        tasks.push(
          hospitalApi
            .diagnostics(session.token)
            .then((r) => {
              next.labs = r.lab_orders.length;
              next.imaging = r.imaging_reports.length;
            })
            .catch(() => undefined),
        );
      }
      if (caps?.can_query_admin_ops) {
        tasks.push(
          hospitalApi
            .adminOperations(session.token)
            .then((r) => {
              setOps(r);
            })
            .catch(() => undefined),
        );
      }

      await Promise.all(tasks);
      setCounts(next);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : 'Unable to load dashboard counts from the hospital backend.',
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.token, caps?.role]);

  const handleAck = async (id: string, choice: 'confirmed_me' | 'not_me') => {
    try {
      await hospitalApi.acknowledgeNotification(session.token, id, choice);
      setNotifications((prev) =>
        prev.map((n) => (n.id === id ? { ...n, user_response: choice } : n)),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to acknowledge notification.');
    }
  };

  return (
    <div className="space-y-6">
      {/* Header row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[#0F172A]">Clinical Operations Dashboard</h2>
          <p className="text-sm text-[#475569]">
            Live counts scoped to your server-verified role:{' '}
            <strong className="text-[#0F172A]">{session.role}</strong> ({session.department})
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-xl border border-[#E2E8F0] bg-[#FFFFFF] px-3.5 py-2 text-xs font-semibold text-[#0F172A] hover:border-[#0D9488] disabled:opacity-60"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {/* KPI cards from real data */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Accessible Patients"
          value={loading ? '…' : String(counts.patients)}
          hint="Permitted by RBAC / assignment"
          icon={<Users className="h-4 w-4 text-[#0D9488]" />}
        />
        <StatCard
          label="Departments"
          value={loading ? '…' : String(counts.departments)}
          hint="From GET /departments"
          icon={<Building2 className="h-4 w-4 text-[#0284C7]" />}
        />
        {counts.documents !== null ? (
          <StatCard
            label="Approved Documents"
            value={String(counts.documents)}
            hint="Role-classified manuals & SOPs"
            icon={<FileText className="h-4 w-4 text-[#0D9488]" />}
          />
        ) : (
          <StatCard
            label="My Notifications"
            value={loading ? '…' : String(notifications.length)}
            hint="Security notices for your account"
            icon={<ShieldAlert className="h-4 w-4 text-[#0284C7]" />}
          />
        )}
        <StatCard
          label="Live HOSP-* Alerts"
          value={String(hospAlertCount)}
          hint="From ThreatMind SOC /api/alerts"
          icon={<Activity className="h-4 w-4 text-rose-600" />}
          actionLabel="Open drawer"
          onAction={onOpenTelemetry}
        />
      </div>

      {/* Role-specific secondary counts */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {counts.labs !== null && (
          <StatCard
            label="Lab Orders"
            value={String(counts.labs)}
            hint={`${counts.imaging ?? 0} imaging report(s)`}
            icon={<FlaskConical className="h-4 w-4 text-[#0284C7]" />}
          />
        )}
        {counts.careTasks !== null && (
          <StatCard
            label="Assigned Care Tasks"
            value={String(counts.careTasks)}
            hint="Shift handovers & checks"
            icon={<ClipboardList className="h-4 w-4 text-[#0D9488]" />}
          />
        )}
        {counts.inventoryTotal !== null && (
          <StatCard
            label="Inventory Items"
            value={String(counts.inventoryTotal)}
            hint={`${counts.inventoryLow ?? 0} below reorder threshold`}
            icon={<Package className="h-4 w-4 text-amber-600" />}
          />
        )}
        {ops && (
          <>
            <StatCard
              label="Pending Staff Approvals"
              value={String(ops.pending_staff_approvals.length)}
              hint={`${ops.appointments_scheduled} scheduled appts`}
              icon={<Users className="h-4 w-4 text-amber-600" />}
            />
            <StatCard
              label="Recorded Access Denials"
              value={String(ops.recent_access_denials)}
              hint={`${ops.pending_security_reviews} pending security reviews`}
              icon={<ShieldAlert className="h-4 w-4 text-rose-600" />}
            />
          </>
        )}
      </div>

      {/* Quick actions & accessible patients */}
      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="p-5 lg:col-span-2">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-[#0F172A]">Your Accessible Patient Cohort</h3>
            <button
              type="button"
              onClick={() => onNavigate('emr')}
              className="inline-flex items-center gap-1 text-xs font-semibold text-[#0D9488] hover:text-[#0F766E]"
            >
              Open EMR Explorer
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
          {patients.length === 0 ? (
            <p className="mt-4 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4 text-sm text-[#475569]">
              No patient records are assigned to your role ({session.role}). You can still test
              role-scoped denials inside the EMR Explorer or use permitted operational views.
            </p>
          ) : (
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#E2E8F0] text-[#475569]">
                    <th className="py-2 pr-3 font-semibold">Patient</th>
                    <th className="py-2 pr-3 font-semibold">MRN</th>
                    <th className="py-2 pr-3 font-semibold">Department</th>
                    <th className="py-2 font-semibold">DOB</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {patients.slice(0, 8).map((p) => (
                    <tr key={p.patient_id} className="text-[#0F172A]">
                      <td className="py-2.5 pr-3 font-medium">{p.full_name}</td>
                      <td className="py-2.5 pr-3">
                        <code className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px]">{p.mrn}</code>
                      </td>
                      <td className="py-2.5 pr-3">
                        <Badge tone={p.department === session.department ? 'teal' : 'amber'}>
                          {p.department}
                        </Badge>
                      </td>
                      <td className="py-2.5 text-[#475569]">{p.dob || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {patients.length > 8 && (
                <p className="mt-2 text-xs text-[#475569]">
                  Showing 8 of {patients.length} permitted patients.
                </p>
              )}
            </div>
          )}
        </Card>

        <Card className="p-5 space-y-3">
          <h3 className="text-sm font-bold text-[#0F172A]">Quick Launch</h3>
          <QuickButton
            icon={<Users className="h-4 w-4 text-[#0D9488]" />}
            title="Patient EMR / FHIR"
            desc="Charts, FHIR bundles & cross-dept audit banner"
            onClick={() => onNavigate('emr')}
          />
          <QuickButton
            icon={<MessageSquare className="h-4 w-4 text-[#0284C7]" />}
            title="Clinical AI Assistant"
            desc="Role-scoped chat & security probe presets"
            onClick={() => onNavigate('assistant')}
          />
          <QuickButton
            icon={<ShieldAlert className="h-4 w-4 text-[#0D9488]" />}
            title="Staff & IAM"
            desc="Accounts, approvals, sessions & login history"
            onClick={() => onNavigate('iam')}
          />
          <QuickButton
            icon={<FlaskConical className="h-4 w-4 text-[#0284C7]" />}
            title="Labs & Integrations"
            desc="Diagnostics, approved vs blocked exports"
            onClick={() => onNavigate('labs')}
          />
        </Card>
      </div>

      {/* Ops staffing summary if admin */}
      {ops && ops.department_staffing.length > 0 && (
        <Card className="p-5">
          <h3 className="text-sm font-bold text-[#0F172A]">Department Staffing (Admin Operations)</h3>
          <div className="mt-3 grid gap-2.5 sm:grid-cols-2 md:grid-cols-4">
            {ops.department_staffing.map((d) => (
              <div
                key={d.department}
                className="flex items-center justify-between rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-2.5 text-xs"
              >
                <span className="font-medium text-[#0F172A]">{d.department}</span>
                <Badge tone="sky">{d.staff_count} staff</Badge>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* User security notifications */}
      {notifications.length > 0 && (
        <Card className="p-5 space-y-3">
          <h3 className="text-sm font-bold text-[#0F172A]">Your Security Notifications</h3>
          <div className="space-y-2">
            {notifications.map((n) => (
              <div
                key={n.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-xs"
              >
                <div>
                  <div className="font-semibold text-[#0F172A]">{n.message}</div>
                  <div className="mt-0.5 text-[#475569]">
                    Alert: <code>{n.alert_id}</code> · {formatTime(n.created_at)} · Status:{' '}
                    {n.status}
                  </div>
                </div>
                {n.user_response ? (
                  <Badge tone={n.user_response === 'confirmed_me' ? 'emerald' : 'rose'}>
                    {n.user_response}
                  </Badge>
                ) : (
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => void handleAck(n.id, 'confirmed_me')}
                      className="rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1 font-semibold text-emerald-800 hover:bg-emerald-100"
                    >
                      Confirmed me
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleAck(n.id, 'not_me')}
                      className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1 font-semibold text-rose-800 hover:bg-rose-100"
                    >
                      Not me
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}

function StatCard({
  label,
  value,
  hint,
  icon,
  actionLabel,
  onAction,
}: {
  label: string;
  value: string;
  hint: string;
  icon: React.ReactNode;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <Card className="p-4">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-[#475569]">{label}</span>
        <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-[#F8FAFC] border border-[#E2E8F0]">
          {icon}
        </div>
      </div>
      <div className="mt-2 text-2xl font-bold text-[#0F172A]">{value}</div>
      <div className="mt-1 flex items-center justify-between text-[11px] text-[#475569]">
        <span>{hint}</span>
        {actionLabel && onAction && (
          <button
            type="button"
            onClick={onAction}
            className="font-semibold text-[#0D9488] hover:underline"
          >
            {actionLabel}
          </button>
        )}
      </div>
    </Card>
  );
}

function QuickButton({
  icon,
  title,
  desc,
  onClick,
}: {
  icon: React.ReactNode;
  title: string;
  desc: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="flex w-full items-center gap-3 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-left transition-colors hover:border-[#0D9488] hover:bg-teal-50/40"
    >
      <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-[#FFFFFF] border border-[#E2E8F0]">
        {icon}
      </div>
      <div className="min-w-0 flex-1">
        <div className="text-xs font-bold text-[#0F172A]">{title}</div>
        <div className="truncate text-[11px] text-[#475569]">{desc}</div>
      </div>
      <ArrowRight className="h-4 w-4 shrink-0 text-[#475569]" />
    </button>
  );
}
