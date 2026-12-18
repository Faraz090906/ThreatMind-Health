import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  UserCog,
  Users,
} from 'lucide-react';
import {
  ApiError,
  hospitalApi,
  type AccountItem,
  type AdminOperationsSummary,
  type HospitalSession,
  type LoginHistoryItem,
  type SessionItem,
} from '../api';
import { BackendGapNotice, Badge, Card, ErrorBanner, formatTime } from './Ui';

const STAFF_ROLES = [
  'DOCTOR',
  'SURGEON',
  'NURSE',
  'PHARMACIST',
  'LAB_STAFF',
  'INVENTORY_MANAGER',
  'HOSPITAL_ADMIN',
  'STAFF',
];

interface StaffIamViewProps {
  session: HospitalSession;
  onAlertTriggered: () => void;
}

export function StaffIamView({ session, onAlertTriggered }: StaffIamViewProps) {
  const [accounts, setAccounts] = useState<AccountItem[]>([]);
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [history, setHistory] = useState<LoginHistoryItem[]>([]);
  const [ops, setOps] = useState<AdminOperationsSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  // Real-route RBAC probe results
  const [probeResult, setProbeResult] = useState<string | null>(null);
  const [probeStatus, setProbeStatus] = useState<'ok' | 'denied' | null>(null);

  const isOpsAdmin = session.role === 'HOSPITAL_ADMIN' || session.role === 'ADMIN';
  const isSecAdmin = session.role === 'ADMIN';

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const promises: Array<Promise<void>> = [];
      if (isOpsAdmin) {
        promises.push(
          hospitalApi.adminAccounts(session.token).then((r) => setAccounts(r.accounts)),
        );
        promises.push(
          hospitalApi.adminOperations(session.token).then((r) => setOps(r)),
        );
      }
      if (isSecAdmin) {
        promises.push(
          hospitalApi.adminSessions(session.token).then((r) => setSessions(r.sessions)),
        );
        promises.push(
          hospitalApi.adminLoginHistory(session.token, 50).then((r) => setHistory(r.history)),
        );
      }
      await Promise.all(promises);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `${err.status}: ${err.message}`
          : 'Unable to load IAM data.',
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.token, session.role]);

  const handleApproveStaff = async (acct: AccountItem) => {
    setActionMsg(null);
    setError(null);
    try {
      await hospitalApi.approveStaff(session.token, acct.account_id);
      setActionMsg(`Approved ${acct.username} (${acct.role}). Emitted IAM event.`);
      onAlertTriggered();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Staff approval failed.');
    }
  };

  const handleRoleChange = async (acct: AccountItem, newRole: string) => {
    setActionMsg(null);
    setError(null);
    try {
      await hospitalApi.updateStaffRole(session.token, acct.account_id, newRole, acct.department);
      setActionMsg(`Updated ${acct.username} role to ${newRole}. Emitted IAM event.`);
      onAlertTriggered();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Role update failed.');
    }
  };

  const runProbe = async (label: string, fn: () => Promise<unknown>) => {
    setProbeResult(null);
    setProbeStatus(null);
    try {
      await fn();
      setProbeStatus('ok');
      setProbeResult(`${label}: ALLOWED (HTTP 200) for role ${session.role}.`);
      onAlertTriggered();
    } catch (err) {
      setProbeStatus('denied');
      setProbeResult(
        err instanceof ApiError
          ? `${label}: DENIED (HTTP ${err.status}) — ${err.message}`
          : `${label}: Failed`,
      );
      onAlertTriggered();
    }
  };

  const failedLogins = history.filter((h) => h.action === 'login_denied');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[#0F172A]">Staff &amp; IAM Administration</h2>
          <p className="text-sm text-[#475569]">
            Server-verified RBAC for accounts, approvals, active sessions, and failed login history.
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
      {actionMsg && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs font-medium text-emerald-900">
          <CheckCircle2 className="h-4 w-4 text-emerald-600" />
          {actionMsg}
        </div>
      )}

      {/* Real-route role-based access probes */}
      <Card className="p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-bold text-[#0F172A]">
              <ShieldAlert className="h-4 w-4 text-[#0284C7]" />
              Role-Based Access Checks (Real Routes)
            </h3>
            <p className="text-xs text-[#475569]">
              Tests whether your current role (<strong>{session.role}</strong>) can access restricted
              hospital endpoints. Denials are logged by the backend.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() =>
              void runProbe('GET /admin/accounts', () => hospitalApi.adminAccounts(session.token))
            }
            className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1.5 text-xs font-semibold text-[#0F172A] hover:border-[#0D9488]"
          >
            Test Admin Accounts
          </button>
          <button
            type="button"
            onClick={() =>
              void runProbe('GET /admin/sessions', () => hospitalApi.adminSessions(session.token))
            }
            className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1.5 text-xs font-semibold text-[#0F172A] hover:border-[#0D9488]"
          >
            Test SOC Sessions
          </button>
          <button
            type="button"
            onClick={() =>
              void runProbe('GET /admin/login-history', () =>
                hospitalApi.adminLoginHistory(session.token, 10),
              )
            }
            className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1.5 text-xs font-semibold text-[#0F172A] hover:border-[#0D9488]"
          >
            Test Login History
          </button>
          <button
            type="button"
            onClick={() =>
              void runProbe('GET /soc/monitoring', () => hospitalApi.socMonitoring(session.token))
            }
            className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1.5 text-xs font-semibold text-[#0F172A] hover:border-[#0D9488]"
          >
            Test SOC Monitoring
          </button>
        </div>
        {probeResult && (
          <div
            className={`rounded-xl border px-3.5 py-2.5 text-xs font-medium ${
              probeStatus === 'ok'
                ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                : 'border-rose-200 bg-rose-50 text-rose-900'
            }`}
          >
            {probeResult}
          </div>
        )}
        <BackendGapNotice
          title="Dedicated over-scoped access test endpoint"
          detail="The backend has no standalone over-scoped token / privilege-escalation simulator route. The buttons above call real RBAC-protected endpoints directly."
        />
      </Card>

      {!isOpsAdmin && (
        <Card className="p-6 text-center space-y-2">
          <ShieldCheck className="mx-auto h-8 w-8 text-[#0D9488]" />
          <h3 className="text-sm font-bold text-[#0F172A]">Admin Privileges Required</h3>
          <p className="text-xs text-[#475569]">
            Sign in as <code>hospital.admin</code> (<code>HOSPITAL_ADMIN</code>) or{' '}
            <code>security.demo</code> (<code>ADMIN</code>) to manage accounts, approve staff, or
            inspect login history and active sessions.
          </p>
        </Card>
      )}

      {isOpsAdmin && (
        <>
          {/* Summary row */}
          <div className="grid gap-4 sm:grid-cols-3">
            <Card className="p-4">
              <div className="text-xs font-medium text-[#475569]">Total Accounts</div>
              <div className="mt-1 text-2xl font-bold text-[#0F172A]">{accounts.length}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs font-medium text-[#475569]">Pending Approvals</div>
              <div className="mt-1 text-2xl font-bold text-amber-700">
                {ops?.pending_staff_approvals.length ??
                  accounts.filter((a) => !a.approved).length}
              </div>
            </Card>
            <Card className="p-4">
              <div className="text-xs font-medium text-[#475569]">
                Failed Logins ({isSecAdmin ? 'recent 50' : 'ADMIN only'})
              </div>
              <div className="mt-1 text-2xl font-bold text-rose-700">
                {isSecAdmin ? failedLogins.length : '—'}
              </div>
            </Card>
          </div>

          {/* Accounts & role-based actions */}
          <Card className="p-5 space-y-3">
            <h3 className="flex items-center gap-2 text-sm font-bold text-[#0F172A]">
              <Users className="h-4 w-4 text-[#0D9488]" />
              Hospital Accounts ({accounts.length})
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#E2E8F0] text-[#475569]">
                    <th className="py-2 pr-3 font-semibold">Username</th>
                    <th className="py-2 pr-3 font-semibold">Role</th>
                    <th className="py-2 pr-3 font-semibold">Department</th>
                    <th className="py-2 pr-3 font-semibold">Status</th>
                    <th className="py-2 pr-3 font-semibold">Sessions</th>
                    <th className="py-2 font-semibold">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {accounts.map((acct) => {
                    const isStaff = STAFF_ROLES.includes(acct.role);
                    return (
                      <tr key={acct.account_id} className="text-[#0F172A]">
                        <td className="py-2.5 pr-3 font-semibold">{acct.username}</td>
                        <td className="py-2.5 pr-3">
                          <Badge tone={acct.role === 'ADMIN' ? 'sky' : 'teal'}>{acct.role}</Badge>
                        </td>
                        <td className="py-2.5 pr-3 text-[#475569]">{acct.department}</td>
                        <td className="py-2.5 pr-3">
                          <Badge tone={acct.approved ? 'emerald' : 'amber'}>
                            {acct.approved ? 'Approved' : 'Pending'}
                          </Badge>
                        </td>
                        <td className="py-2.5 pr-3 text-[#475569]">{acct.active_sessions}</td>
                        <td className="py-2.5">
                          <div className="flex flex-wrap items-center gap-2">
                            {!acct.approved && isStaff && (
                              <button
                                type="button"
                                onClick={() => void handleApproveStaff(acct)}
                                className="rounded-lg bg-[#0D9488] px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-[#0F766E]"
                              >
                                Approve
                              </button>
                            )}
                            {isStaff && (
                              <select
                                value={acct.role}
                                onChange={(e) => void handleRoleChange(acct, e.target.value)}
                                className="rounded-lg border border-[#E2E8F0] bg-white px-2 py-1 text-[11px]"
                              >
                                {STAFF_ROLES.map((r) => (
                                  <option key={r} value={r}>
                                    {r}
                                  </option>
                                ))}
                              </select>
                            )}
                            {!isStaff && (
                              <span className="text-[11px] text-[#475569]">Protected</span>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>

          {/* Login history & active sessions (Security ADMIN only) */}
          {isSecAdmin ? (
            <div className="grid gap-5 lg:grid-cols-2">
              <Card className="p-5 space-y-3">
                <h3 className="flex items-center gap-2 text-sm font-bold text-[#0F172A]">
                  <KeyRound className="h-4 w-4 text-rose-600" />
                  Login History &amp; Failed Attempts ({history.length})
                </h3>
                <div className="max-h-80 space-y-2 overflow-y-auto scrollbar-thin pr-1">
                  {history.length === 0 && (
                    <p className="text-xs text-[#475569]">No login audit entries yet.</p>
                  )}
                  {history.map((item) => (
                    <div
                      key={item.id}
                      className="flex items-center justify-between gap-2 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <Badge
                            tone={
                              item.action === 'login_denied'
                                ? 'rose'
                                : item.action === 'logout'
                                  ? 'slate'
                                  : 'emerald'
                            }
                          >
                            {item.action}
                          </Badge>
                          <span className="truncate font-mono text-[11px] text-[#475569]">
                            {item.actor_id ? item.actor_id.slice(0, 10) : 'unknown'}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[11px] text-[#475569]">
                          corr: <code>{item.correlation_id || '—'}</code>
                        </div>
                      </div>
                      <span className="shrink-0 text-[11px] text-[#475569]">
                        {formatTime(item.timestamp)}
                      </span>
                    </div>
                  ))}
                </div>
              </Card>

              <Card className="p-5 space-y-3">
                <h3 className="flex items-center gap-2 text-sm font-bold text-[#0F172A]">
                  <UserCog className="h-4 w-4 text-[#0284C7]" />
                  Sessions (Masked Hashes) ({sessions.length})
                </h3>
                <div className="max-h-80 space-y-2 overflow-y-auto scrollbar-thin pr-1">
                  {sessions.length === 0 && (
                    <p className="text-xs text-[#475569]">No sessions recorded.</p>
                  )}
                  {sessions.map((s) => (
                    <div
                      key={s.session_ref}
                      className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-[#0F172A]">
                          {s.username}{' '}
                          <span className="font-normal text-[#475569]">({s.role})</span>
                        </span>
                        <Badge tone={s.revoked ? 'rose' : 'emerald'}>
                          {s.revoked ? 'Revoked' : 'Active'}
                        </Badge>
                      </div>
                      <div className="mt-0.5 text-[11px] text-[#475569]">
                        ref: <code>{s.session_ref}</code> · ip: {s.source_ip || '—'} ·{' '}
                        {formatTime(s.created_at)}
                      </div>
                    </div>
                  ))}
                </div>
              </Card>
            </div>
          ) : (
            <div className="rounded-xl border border-slate-200 bg-[#FFFFFF] px-4 py-3 text-xs text-[#475569]">
              Detailed session hashes and failed login history (<code>GET /admin/sessions</code>,{' '}
              <code>GET /admin/login-history</code>) require the Security <code>ADMIN</code> role (
              <code>security.demo</code>).
            </div>
          )}
        </>
      )}
    </div>
  );
}
