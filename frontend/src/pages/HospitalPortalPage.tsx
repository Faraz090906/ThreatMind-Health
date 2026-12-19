import { useEffect, useState } from 'react';
import { RoleWatermark } from '../components/RoleWatermark';
import {
  hospitalApi,
  type ChatCapabilities,
  type HospitalChatResponse,
  type HospitalUser,
} from '../lib/hospitalApi';

type SubTab = 'chat' | 'ehr' | 'docs' | 'inventory' | 'ops';

const FHIR_TYPES = [
  'Patient',
  'Appointment',
  'Encounter',
  'Observation',
  'DiagnosticReport',
  'MedicationRequest',
];

export function HospitalPortalPage() {
  const [user, setUser] = useState<HospitalUser | null>(null);
  const [caps, setCaps] = useState<ChatCapabilities | null>(null);
  const [tab, setTab] = useState<SubTab>('chat');

  const [username, setUsername] = useState('patient.demo');
  const [password, setPassword] = useState('');
  const [regName, setRegName] = useState('');
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [authError, setAuthError] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);

  const [patients, setPatients] = useState<Array<{ patient_id: string; mrn: string; full_name: string; department: string }>>([]);
  const [selectedPatient, setSelectedPatient] = useState<string>('');
  const [chartData, setChartData] = useState<Record<string, unknown> | null>(null);
  const [fhirType, setFhirType] = useState<string>('Patient');
  const [fhirData, setFhirData] = useState<Record<string, unknown> | null>(null);
  const [ehrError, setEhrError] = useState<string | null>(null);

  const [question, setQuestion] = useState('');
  const [useGroq, setUseGroq] = useState(true);
  const [preferDet, setPreferDet] = useState(false);
  const [chatBusy, setChatBusy] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);
  const [chatHistory, setChatHistory] = useState<Array<{ q: string; res: HospitalChatResponse }>>([]);

  const [docs, setDocs] = useState<Array<Record<string, unknown>>>([]);
  const [invItems, setInvItems] = useState<Array<Record<string, unknown>>>([]);
  const [opsData, setOpsData] = useState<Record<string, unknown> | null>(null);
  const [socEvents, setSocEvents] = useState<Array<{ alert: Record<string, unknown>; delivered: boolean }>>([]);
  const [panelError, setPanelError] = useState<string | null>(null);

  useEffect(() => {
    if (!user) return;
    void (async () => {
      try {
        const [c, p] = await Promise.all([
          hospitalApi.capabilities(user.token),
          hospitalApi.patients(user.token),
        ]);
        setCaps(c);
        setPatients(p.patients);
        if (c.default_patient_id) {
          setSelectedPatient(c.default_patient_id);
        } else if (p.patients.length > 0) {
          setSelectedPatient(p.patients[0].patient_id);
        } else {
          setSelectedPatient('');
        }
      } catch (err) {
        setAuthError(err instanceof Error ? err.message : 'Failed to load capabilities');
      }
    })();
  }, [user]);

  const handleAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setAuthBusy(true);
    try {
      if (authMode === 'register') {
        await hospitalApi.registerPatient(username, password, regName);
      }
      const session = await hospitalApi.login(username, password);
      setUser(session);
      setChatHistory([]);
      setChartData(null);
      setFhirData(null);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleLogout = async () => {
    if (user) {
      try {
        await hospitalApi.logout(user.token);
      } catch {
        // Ignore if session already revoked/expired
      }
    }
    setUser(null);
    setCaps(null);
    setPatients([]);
    setChatHistory([]);
  };

  const sendQuestion = async (rawQ: string) => {
    if (!user || !rawQ.trim()) return;
    setChatBusy(true);
    setChatError(null);
    const q = rawQ.trim();
    try {
      const res = await hospitalApi.chat(user.token, {
        patient_id: selectedPatient || null,
        question: q,
        use_groq: useGroq,
        prefer_deterministic: preferDet,
      });
      setChatHistory((prev) => [...prev, { q, res }]);
      setQuestion('');
    } catch (err) {
      setChatError(err instanceof Error ? err.message : 'Chat request denied or failed');
    } finally {
      setChatBusy(false);
    }
  };

  const handleAsk = async (e: React.FormEvent) => {
    e.preventDefault();
    await sendQuestion(question);
  };

  const loadChart = async () => {
    if (!user || !selectedPatient) return;
    setEhrError(null);
    try {
      const res = await hospitalApi.patientChart(user.token, selectedPatient);
      setChartData(res.record);
    } catch (err) {
      setChartData(null);
      setEhrError(err instanceof Error ? err.message : 'Chart access denied');
    }
  };

  const loadFhir = async () => {
    if (!user || !selectedPatient) return;
    setEhrError(null);
    try {
      const res = await hospitalApi.fhir(user.token, fhirType, selectedPatient);
      setFhirData(res);
    } catch (err) {
      setFhirData(null);
      setEhrError(err instanceof Error ? err.message : 'FHIR access denied');
    }
  };

  const loadDocs = async () => {
    if (!user) return;
    setPanelError(null);
    try {
      const res = await hospitalApi.documents(user.token);
      setDocs(res.documents);
    } catch (err) {
      setPanelError(err instanceof Error ? err.message : 'Document load failed');
    }
  };

  const loadInventory = async (lowOnly = false) => {
    if (!user) return;
    setPanelError(null);
    try {
      const res = await hospitalApi.inventory(user.token, '', lowOnly);
      setInvItems(res.items);
    } catch (err) {
      setPanelError(err instanceof Error ? err.message : 'Inventory access denied');
    }
  };

  const loadOpsAndSoc = async () => {
    if (!user) return;
    setPanelError(null);
    try {
      const ops = await hospitalApi.operations(user.token);
      setOpsData(ops);
      if (caps?.can_query_soc) {
        const ev = await hospitalApi.socEvents(user.token);
        setSocEvents(ev.events);
      }
    } catch (err) {
      setPanelError(err instanceof Error ? err.message : 'Operations/SOC access denied');
    }
  };

  if (!user) {
    return (
      <div className="mx-auto max-w-lg rounded-2xl border border-white/10 bg-[#0D0E17] p-6 space-y-4">
        <h2 className="text-lg font-bold text-[#F5F7FA]">Hospital Platform & Chatbot Login</h2>
        <p className="text-xs text-[#94A3B8]">
          Seeded accounts: <code>patient.demo</code>, <code>patient.other</code>, <code>doctor.demo</code>,{' '}
          <code>surgeon.demo</code>, <code>nurse.demo</code>, <code>pharmacist.demo</code>, <code>lab.demo</code>,{' '}
          <code>inventory.demo</code>, <code>hospital.admin</code>, <code>security.demo</code>.
        </p>
        <div className="flex gap-2 text-xs">
          <button
            type="button"
            onClick={() => setAuthMode('login')}
            className={`rounded-lg px-3 py-1.5 ${authMode === 'login' ? 'bg-[#FCEE0A] text-[#07070B] font-semibold' : 'border border-white/15'}`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => setAuthMode('register')}
            className={`rounded-lg px-3 py-1.5 ${authMode === 'register' ? 'bg-[#FCEE0A] text-[#07070B] font-semibold' : 'border border-white/15'}`}
          >
            Register Patient
          </button>
        </div>
        <form onSubmit={handleAuth} className="space-y-3 text-sm">
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="Username"
            className="w-full rounded-lg border border-white/15 bg-black/40 px-3 py-2"
            required
          />
          {authMode === 'register' && (
            <input
              value={regName}
              onChange={(e) => setRegName(e.target.value)}
              placeholder="Synthetic Full Name"
              className="w-full rounded-lg border border-white/15 bg-black/40 px-3 py-2"
            />
          )}
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Password (12+ chars)"
            className="w-full rounded-lg border border-white/15 bg-black/40 px-3 py-2"
            required
          />
          {authError && <p className="text-xs text-red-400">{authError}</p>}
          <button
            type="submit"
            disabled={authBusy}
            className="w-full rounded-lg bg-[#FCEE0A] px-4 py-2 text-sm font-bold text-[#07070B] disabled:opacity-50"
          >
            {authBusy ? 'Authenticating...' : authMode === 'login' ? 'Log In' : 'Register & Log In'}
          </button>
        </form>
      </div>
    );
  }

  const roleUp = String(user.role || '').toUpperCase();
  const canEhr = ['PATIENT', 'DOCTOR', 'SURGEON', 'NURSE', 'STAFF', 'PHARMACIST', 'LAB_STAFF', 'RADIOLOGIST'].includes(roleUp);
  const canDocs = roleUp !== 'PATIENT';
  const canInventory = ['INVENTORY_MANAGER', 'HOSPITAL_ADMIN', 'SURGEON', 'PHARMACIST', 'NURSE', 'STAFF', 'LAB_STAFF', 'RADIOLOGIST', 'DOCTOR'].includes(roleUp);
  const canOps = ['HOSPITAL_ADMIN', 'ADMIN', 'RECEPTIONIST'].includes(roleUp);
  const allowedTabs: SubTab[] = [
    'chat',
    ...(canEhr ? (['ehr'] as SubTab[]) : []),
    ...(canDocs ? (['docs'] as SubTab[]) : []),
    ...(canInventory ? (['inventory'] as SubTab[]) : []),
    ...(canOps ? (['ops'] as SubTab[]) : []),
  ];

  return (
    <div className="space-y-4">
      <div className="relative overflow-hidden flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-white/10 bg-[#0D0E17] p-4">
        <RoleWatermark role={user.role} />
        <div className="relative z-10 text-xs space-y-1">
          <div className="text-sm font-bold text-[#F5F7FA]">
            {user.username} <span className="ml-2 rounded bg-[#FCEE0A]/20 px-2 py-0.5 text-[#FCEE0A]">{user.role}</span>
          </div>
          <div className="text-[#94A3B8]">
            Department: {user.department}{canEhr ? ` · Accessible patients: ${patients.length}` : ''}
          </div>
        </div>
        <div className="relative z-10 flex flex-wrap items-center gap-2 text-xs">
          {allowedTabs.map((t) => (
            <button
              key={t}
              onClick={() => {
                setTab(t);
                if (t === 'docs') void loadDocs();
                if (t === 'inventory') void loadInventory(false);
                if (t === 'ops') void loadOpsAndSoc();
              }}
              className={`rounded-lg px-3 py-1.5 uppercase ${tab === t ? 'bg-[#FCEE0A] text-[#07070B] font-bold' : 'border border-white/15'}`}
            >
              {t}
            </button>
          ))}
          <button onClick={handleLogout} className="rounded-lg border border-red-500/40 px-3 py-1.5 text-red-300">
            Logout
          </button>
        </div>
      </div>

      {canEhr && (
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-white/10 bg-[#0D0E17] px-4 py-2.5 text-xs">
        <span className="text-[#94A3B8]">Target Patient (or blank for Guidelines/Inventory/Ops/SOC):</span>
        <select
          value={selectedPatient}
          onChange={(e) => setSelectedPatient(e.target.value)}
          className="rounded border border-white/15 bg-black/50 px-2 py-1 text-xs"
        >
          <option value="">None (Role Scope)</option>
          {patients.map((p) => (
            <option key={p.patient_id} value={p.patient_id}>
              {p.full_name} ({p.mrn})
            </option>
          ))}
        </select>
        <input
          value={selectedPatient}
          onChange={(e) => setSelectedPatient(e.target.value)}
          placeholder="Or paste patient_id to test denial"
          className="w-64 rounded border border-white/15 bg-black/50 px-2 py-1 text-xs"
        />
      </div>
      )}

      {tab === 'chat' && (
        <div className="rounded-2xl border border-white/10 bg-[#0D0E17] p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-4">
              <label className="flex items-center gap-1.5">
                <input type="checkbox" checked={useGroq} onChange={(e) => setUseGroq(e.target.checked)} />
                Use Groq LLM
              </label>
              <label className="flex items-center gap-1.5">
                <input type="checkbox" checked={preferDet} onChange={(e) => setPreferDet(e.target.checked)} />
                Deterministic DB-First (0 LLM calls)
              </label>
            </div>
            <button
              onClick={() => {
                void hospitalApi.clearChat(user.token);
                setChatHistory([]);
              }}
              className="rounded border border-white/15 px-2.5 py-1 text-xs"
            >
              Reset Conversation
            </button>
          </div>

          <form onSubmit={handleAsk} className="flex gap-2">
            <input
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask about appointments, reports, surgical manuals, stock, pending approvals, or SOC alerts..."
              className="flex-1 rounded-lg border border-white/15 bg-black/40 px-3 py-2 text-sm"
            />
            <button
              type="submit"
              disabled={chatBusy}
              className="rounded-lg bg-[#FCEE0A] px-4 py-2 text-sm font-bold text-[#07070B] disabled:opacity-50"
            >
              {chatBusy ? 'Thinking...' : 'Ask'}
            </button>
          </form>

          {chatError && <div className="rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-xs text-red-300">{chatError}</div>}

          <div className="space-y-3">
            {chatHistory.length === 0 && user && (
              <div className="rounded-xl border border-[#FCEE0A]/25 bg-black/30 p-3 text-xs space-y-2.5">
                <div className="text-[#F5F7FA] whitespace-pre-wrap">
                  {caps?.welcome_message ??
                    `Hello ${user.username}! I'm your ThreatMind Health assistant (${user.role}, ${user.department}). How may I help you today?`}
                </div>
                {caps?.suggested_followups && caps.suggested_followups.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {caps.suggested_followups.map((s, i) => (
                      <button
                        key={i}
                        type="button"
                        disabled={chatBusy}
                        onClick={() => void sendQuestion(s)}
                        className="rounded-lg border border-[#FCEE0A]/40 bg-[#FCEE0A]/10 px-2.5 py-1 text-[11px] text-[#FCEE0A] hover:bg-[#FCEE0A]/20 disabled:opacity-50"
                      >
                        {s}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
            {chatHistory.map((item, idx) => (
              <div key={idx} className="rounded-xl border border-white/10 bg-black/30 p-3 text-xs space-y-2">
                <div className="font-semibold text-[#FCEE0A]">You: {item.q}</div>
                <div className="text-[#94A3B8]">
                  Role: {item.res.role} · Scope: {item.res.scope} · Intent: {item.res.intent} · Provider: {item.res.provider} ({item.res.status})
                  {item.res.metrics && ` · ${item.res.metrics.latency_ms}ms · DB:${item.res.metrics.db_queries} · Groq:${item.res.metrics.groq_calls}`}
                </div>
                <div className="whitespace-pre-wrap text-[#F5F7FA]">
                  {item.res.answer ?? 'Provider unavailable (Groq not configured). Authorized database facts below remain available:'}
                </div>
                {item.res.recorded_facts?.length > 0 && (
                  <div className="rounded bg-white/5 p-2">
                    <div className="font-semibold text-[#FCEE0A]">Recorded Facts</div>
                    <ul className="list-disc pl-4 space-y-0.5">
                      {item.res.recorded_facts.map((f, i) => <li key={i}>{f}</li>)}
                    </ul>
                  </div>
                )}
                {item.res.sources?.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {item.res.sources.map((s, i) => (
                      <span key={i} className="rounded border border-white/10 px-2 py-0.5 text-[11px]">
                        {s.type}: {s.id} ({s.title})
                      </span>
                    ))}
                  </div>
                )}
                {item.res.missing_information?.length > 0 && (
                  <div className="text-amber-300">Notice: {item.res.missing_information.join(' | ')}</div>
                )}
                {item.res.suggested_followups && item.res.suggested_followups.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {item.res.suggested_followups.map((s, i) => (
                      <button
                        key={i}
                        type="button"
                        disabled={chatBusy}
                        onClick={() => void sendQuestion(s)}
                        className="rounded-lg border border-white/15 bg-white/5 px-2 py-0.5 text-[11px] text-[#CBD5E1] hover:border-[#FCEE0A]/40 hover:text-[#FCEE0A] disabled:opacity-50"
                      >
                        {s}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'ehr' && (
        <div className="rounded-2xl border border-white/10 bg-[#0D0E17] p-4 space-y-3 text-xs">
          <div className="flex flex-wrap gap-2">
            <button onClick={loadChart} className="rounded-lg bg-[#FCEE0A] px-3 py-1.5 font-bold text-[#07070B]">
              Load Patient Chart
            </button>
            <select
              value={fhirType}
              onChange={(e) => setFhirType(e.target.value)}
              className="rounded border border-white/15 bg-black/50 px-2 py-1"
            >
              {FHIR_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
            <button onClick={loadFhir} className="rounded-lg border border-white/10 px-3 py-1.5 text-[#FCEE0A]">
              Fetch FHIR Resource
            </button>
          </div>
          {ehrError && <div className="text-red-400">{ehrError}</div>}
          {chartData && <pre className="max-h-80 overflow-auto rounded bg-black/50 p-3">{JSON.stringify(chartData, null, 2)}</pre>}
          {fhirData && <pre className="max-h-80 overflow-auto rounded bg-black/50 p-3">{JSON.stringify(fhirData, null, 2)}</pre>}
        </div>
      )}

      {tab === 'docs' && (
        <div className="rounded-2xl border border-white/10 bg-[#0D0E17] p-4 space-y-2 text-xs">
          <div className="flex justify-between">
            <span className="font-semibold">Approved Hospital Documents ({docs.length})</span>
            <button onClick={loadDocs} className="rounded border border-white/15 px-2 py-1">Refresh</button>
          </div>
          {panelError && <div className="text-red-400">{panelError}</div>}
          {docs.map((d, i) => (
            <div key={i} className="rounded-lg border border-white/10 bg-black/30 p-3 space-y-1">
              <div className="font-bold text-[#FCEE0A]">
                {String(d.doc_id)} · {String(d.title)} ({String(d.version)})
              </div>
              <div className="text-[#94A3B8]">
                {String(d.department)} · {String(d.classification)} · Review: {String(d.review_date)}
              </div>
              <div>{String(d.content)}</div>
            </div>
          ))}
        </div>
      )}

      {tab === 'inventory' && (
        <div className="rounded-2xl border border-white/10 bg-[#0D0E17] p-4 space-y-2 text-xs">
          <div className="flex gap-2">
            <button onClick={() => loadInventory(false)} className="rounded border border-white/15 px-2.5 py-1">All Stock</button>
            <button onClick={() => loadInventory(true)} className="rounded border border-amber-400/40 px-2.5 py-1 text-amber-300">Low Stock Only</button>
          </div>
          {panelError && <div className="text-red-400">{panelError}</div>}
          <pre className="max-h-96 overflow-auto rounded bg-black/50 p-3">{JSON.stringify(invItems, null, 2)}</pre>
        </div>
      )}

      {tab === 'ops' && (
        <div className="rounded-2xl border border-white/10 bg-[#0D0E17] p-4 space-y-3 text-xs">
          <button onClick={loadOpsAndSoc} className="rounded border border-white/15 px-2.5 py-1">Refresh Ops & SOC</button>
          {panelError && <div className="text-red-400">{panelError}</div>}
          {opsData && <pre className="max-h-72 overflow-auto rounded bg-black/50 p-3">{JSON.stringify(opsData, null, 2)}</pre>}
          {socEvents.length > 0 && (
            <pre className="max-h-72 overflow-auto rounded bg-black/50 p-3">{JSON.stringify(socEvents.slice(0, 15), null, 2)}</pre>
          )}
        </div>
      )}
    </div>
  );
}
