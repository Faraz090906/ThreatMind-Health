import { useState, type FormEvent } from 'react';
import {
  Activity,
  FlaskConical,
  KeyRound,
  Lock,
  ShieldCheck,
  Stethoscope,
  UserPlus,
  Users,
} from 'lucide-react';
import { ApiError, hospitalApi, type ConnectionHealth, type HospitalSession } from '../api';
import { SEEDED_ACCOUNTS, type SeededAccount } from '../demoAccounts';
import { Badge, Card, ErrorBanner } from './Ui';

interface LoginViewProps {
  health: ConnectionHealth | null;
  onAuthenticated: (session: HospitalSession) => void;
  onCheckHealth: () => void;
}

export function LoginView({ health, onAuthenticated, onCheckHealth }: LoginViewProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('doctor.demo');
  const [password, setPassword] = useState('');
  const [fullName, setFullName] = useState('');
  const [department, setDepartment] = useState('General Medicine');
  const [autoSubmitQuick, setAutoSubmitQuick] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const performLogin = async (targetUser: string, targetPass: string) => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const session = await hospitalApi.login(targetUser.trim(), targetPass);
      onAuthenticated(session);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 401) {
          setError(`${err.message} (Note: repeated failed logins are logged and emit IAM alerts after throttling.)`);
        } else {
          setError(err.message);
        }
      } else {
        setError('Sign-in failed. Please verify the backend is running.');
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) {
      setError('Please enter both username and password.');
      return;
    }
    if (mode === 'register') {
      if (password.length < 12) {
        setError('New patient passwords must be at least 12 characters long.');
        return;
      }
      setError(null);
      setNotice(null);
      setBusy(true);
      try {
        await hospitalApi.registerPatient(username.trim(), password, fullName.trim(), department);
        const session = await hospitalApi.login(username.trim(), password);
        onAuthenticated(session);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Patient registration failed.');
      } finally {
        setBusy(false);
      }
      return;
    }
    await performLogin(username, password);
  };

  const handleQuickSelect = async (acct: SeededAccount) => {
    setMode('login');
    setUsername(acct.username);
    setError(null);
    if (!password) {
      setNotice(
        `Selected ${acct.username} (${acct.role}). Enter your local seeded demo password above and click Sign In.`,
      );
      return;
    }
    if (autoSubmitQuick) {
      await performLogin(acct.username, password);
    } else {
      setNotice(`Selected ${acct.username} (${acct.role}). Click Sign In to authenticate.`);
    }
  };

  return (
    <div className="min-h-screen bg-[#F8FAFC] px-4 py-8 sm:px-6 lg:px-8">
      <div className="mx-auto max-w-6xl space-y-6">
        {/* Top brand bar */}
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-[#E2E8F0] bg-[#FFFFFF] px-5 py-3.5 shadow-sm">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#0D9488] text-white shadow-sm">
              <Stethoscope className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold text-[#0F172A]">MetroHealth Clinical Portal</h1>
                <Badge tone="sky">Synthetic demo data</Badge>
              </div>
              <p className="text-xs text-[#475569]">
                Role-based EHR, FHIR, AI assistant &amp; ThreatMind telemetry integration
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onCheckHealth}
            className="flex flex-wrap items-center gap-2 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1.5 text-xs font-medium text-[#475569] hover:border-[#0D9488]/50"
          >
            <Activity className="h-3.5 w-3.5 text-[#0D9488]" />
            <span className="flex items-center gap-1.5">
              <span
                className={`h-2 w-2 rounded-full ${health?.hospitalOk ? 'bg-emerald-500' : 'bg-rose-500'}`}
              />
              Hospital: {health ? (health.hospitalOk ? 'Online' : 'Offline') : 'Checking...'}
            </span>
            <span className="text-slate-300">|</span>
            <span className="flex items-center gap-1.5">
              <span
                className={`h-2 w-2 rounded-full ${health?.socOk ? 'bg-emerald-500' : 'bg-rose-500'}`}
              />
              SOC: {health ? (health.socOk ? 'Online' : 'Offline') : 'Checking...'}
            </span>
          </button>
        </div>

        <div className="grid gap-6 lg:grid-cols-12">
          {/* Login / Register Card */}
          <Card className="p-6 lg:col-span-5">
            <div className="flex items-center gap-2 rounded-xl bg-[#F8FAFC] p-1 border border-[#E2E8F0]">
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setError(null);
                  setNotice(null);
                }}
                className={`flex flex-1 items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition-colors ${
                  mode === 'login'
                    ? 'bg-[#FFFFFF] text-[#0D9488] shadow-sm border border-[#E2E8F0]'
                    : 'text-[#475569] hover:text-[#0F172A]'
                }`}
              >
                <Lock className="h-3.5 w-3.5" />
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setUsername('');
                  setError(null);
                  setNotice(null);
                }}
                className={`flex flex-1 items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition-colors ${
                  mode === 'register'
                    ? 'bg-[#FFFFFF] text-[#0D9488] shadow-sm border border-[#E2E8F0]'
                    : 'text-[#475569] hover:text-[#0F172A]'
                }`}
              >
                <UserPlus className="h-3.5 w-3.5" />
                Register Patient
              </button>
            </div>

            <form onSubmit={handleSubmit} className="mt-5 space-y-4">
              <div>
                <label className="mb-1.5 block text-xs font-semibold text-[#0F172A]">
                  Username
                </label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="e.g. doctor.demo"
                  autoComplete="username"
                  required
                  className="w-full rounded-xl border border-[#E2E8F0] bg-[#FFFFFF] px-3.5 py-2.5 text-sm text-[#0F172A] placeholder:text-slate-400 focus:border-[#0D9488] focus:outline-none focus:ring-2 focus:ring-[#0D9488]/15"
                />
              </div>

              {mode === 'register' && (
                <>
                  <div>
                    <label className="mb-1.5 block text-xs font-semibold text-[#0F172A]">
                      Synthetic Full Name
                    </label>
                    <input
                      type="text"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="e.g. Jordan Rivera (Synthetic)"
                      className="w-full rounded-xl border border-[#E2E8F0] bg-[#FFFFFF] px-3.5 py-2.5 text-sm text-[#0F172A] placeholder:text-slate-400 focus:border-[#0D9488] focus:outline-none focus:ring-2 focus:ring-[#0D9488]/15"
                    />
                  </div>
                  <div>
                    <label className="mb-1.5 block text-xs font-semibold text-[#0F172A]">
                      Department
                    </label>
                    <select
                      value={department}
                      onChange={(e) => setDepartment(e.target.value)}
                      className="w-full rounded-xl border border-[#E2E8F0] bg-[#FFFFFF] px-3.5 py-2.5 text-sm text-[#0F172A] focus:border-[#0D9488] focus:outline-none focus:ring-2 focus:ring-[#0D9488]/15"
                    >
                      <option>General Medicine</option>
                      <option>Radiology</option>
                      <option>Oncology</option>
                      <option>Surgery</option>
                      <option>Emergency</option>
                    </select>
                  </div>
                </>
              )}

              <div>
                <label className="mb-1.5 block text-xs font-semibold text-[#0F172A]">
                  Password
                </label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your local demo password (12+ chars)"
                  autoComplete="current-password"
                  required
                  className="w-full rounded-xl border border-[#E2E8F0] bg-[#FFFFFF] px-3.5 py-2.5 text-sm text-[#0F172A] placeholder:text-slate-400 focus:border-[#0D9488] focus:outline-none focus:ring-2 focus:ring-[#0D9488]/15"
                />
                <p className="mt-1.5 flex items-center gap-1 text-[11px] text-[#475569]">
                  <KeyRound className="h-3 w-3 text-[#0284C7]" />
                  No passwords are stored in code. Use the password entered during{' '}
                  <code className="rounded bg-slate-100 px-1">seed_hospital_demo</code>.
                </p>
              </div>

              {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}
              {notice && (
                <div className="rounded-xl border border-sky-200 bg-sky-50 px-3.5 py-2.5 text-xs text-sky-900">
                  {notice}
                </div>
              )}

              <button
                type="submit"
                disabled={busy}
                className="w-full rounded-xl bg-[#0D9488] px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition-colors hover:bg-[#0F766E] disabled:opacity-60"
              >
                {busy
                  ? 'Authenticating...'
                  : mode === 'login'
                    ? 'Sign In to Portal'
                    : 'Register & Sign In'}
              </button>
            </form>

            <div className="mt-5 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 text-xs text-[#475569] space-y-1">
              <div className="flex items-center gap-1.5 font-semibold text-[#0F172A]">
                <ShieldCheck className="h-4 w-4 text-[#0D9488]" />
                Server-Verified Authentication
              </div>
              <p>
                All roles are verified server-side from the opaque Bearer token returned by{' '}
                <code className="rounded bg-slate-200/70 px-1">POST /api/hospital/auth/login</code>.
                Failed logins emit live <code className="rounded bg-slate-200/70 px-1">IAM</code>{' '}
                security events.
              </p>
            </div>
          </Card>

          {/* Quick-login seeded demo users */}
          <Card className="p-6 lg:col-span-7">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-bold text-[#0F172A]">
                  <Users className="h-4 w-4 text-[#0284C7]" />
                  Seeded Demo Accounts (All 9 Roles)
                </h2>
                <p className="mt-0.5 text-xs text-[#475569]">
                  Accounts from <code className="rounded bg-slate-100 px-1">backend/hospital_runtime.py</code>.
                  Type your local password once, then click any role below.
                </p>
              </div>
              <label className="flex items-center gap-1.5 text-xs text-[#475569]">
                <input
                  type="checkbox"
                  checked={autoSubmitQuick}
                  onChange={(e) => setAutoSubmitQuick(e.target.checked)}
                  className="accent-[#0D9488]"
                />
                Sign in on click
              </label>
            </div>

            <div className="mt-4 grid gap-2.5 sm:grid-cols-2">
              {SEEDED_ACCOUNTS.map((acct) => {
                const selected = username === acct.username && mode === 'login';
                return (
                  <button
                    key={acct.username}
                    type="button"
                    disabled={busy}
                    onClick={() => void handleQuickSelect(acct)}
                    className={`rounded-xl border p-3 text-left transition-all ${
                      selected
                        ? 'border-[#0D9488] bg-teal-50/60 ring-1 ring-[#0D9488]/30'
                        : 'border-[#E2E8F0] bg-[#FFFFFF] hover:border-[#0284C7]/60 hover:bg-[#F8FAFC]'
                    } disabled:opacity-60`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-bold text-[#0F172A]">{acct.label}</span>
                      <Badge tone={acct.approved ? (acct.role === 'ADMIN' ? 'sky' : 'teal') : 'amber'}>
                        {acct.approved ? acct.role : 'UNAPPROVED'}
                      </Badge>
                    </div>
                    <div className="mt-1 flex items-center gap-2 text-[11px] text-[#475569]">
                      <code className="rounded bg-slate-100 px-1.5 py-0.5 text-[#0F172A]">
                        {acct.username}
                      </code>
                      <span className="truncate">{acct.department}</span>
                    </div>
                    <p className="mt-1.5 text-[11px] leading-snug text-[#475569]">{acct.note}</p>
                  </button>
                );
              })}
            </div>

            <div className="mt-4 flex items-center gap-2 rounded-xl border border-slate-200 bg-[#F8FAFC] px-3.5 py-2.5 text-[11px] text-[#475569]">
              <FlaskConical className="h-3.5 w-3.5 shrink-0 text-[#0284C7]" />
              <span>
                All data, patients, records, and partner domains are strictly{' '}
                <strong>100% synthetic</strong>. Do not enter real PHI.
              </span>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
