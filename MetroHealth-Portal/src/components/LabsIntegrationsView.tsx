import { useEffect, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  FlaskConical,
  Globe,
  RefreshCw,
  Send,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import {
  ApiError,
  hospitalApi,
  type ExportItem,
  type HospitalSession,
  type ImagingReport,
  type IntegrationItem,
  type LabOrder,
} from '../api';
import { BackendGapNotice, Badge, Card, ErrorBanner, formatTime } from './Ui';

interface LabsIntegrationsViewProps {
  session: HospitalSession;
  onAlertTriggered: () => void;
}

export function LabsIntegrationsView({ session, onAlertTriggered }: LabsIntegrationsViewProps) {
  const [labs, setLabs] = useState<LabOrder[]>([]);
  const [imaging, setImaging] = useState<ImagingReport[]>([]);
  const [integrations, setIntegrations] = useState<IntegrationItem[]>([]);
  const [exportsList, setExportsList] = useState<ExportItem[]>([]);
  const [pendingOnly, setPendingOnly] = useState(false);

  // Export form state
  const [destination, setDestination] = useState('');
  const [categories, setCategories] = useState('deidentified_summary');
  const [recordCount, setRecordCount] = useState(5);
  const [busyExport, setBusyExport] = useState(false);
  const [exportMsg, setExportMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const isStaff = session.role !== 'PATIENT';
  const isSecAdmin = session.role === 'ADMIN';

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const jobs: Array<Promise<void>> = [
        hospitalApi
          .diagnostics(session.token, '', pendingOnly)
          .then((r) => {
            setLabs(r.lab_orders);
            setImaging(r.imaging_reports);
          })
          .catch(() => {
            setLabs([]);
            setImaging([]);
          }),
      ];

      if (isStaff) {
        jobs.push(
          hospitalApi
            .integrations(session.token)
            .then((r) => {
              setIntegrations(r.integrations);
              if (!destination && r.integrations.length > 0) {
                setDestination(r.integrations[0].domain);
                setCategories(r.integrations[0].allowed_categories[0] || 'deidentified_summary');
              }
            })
            .catch(() => setIntegrations([])),
        );
        jobs.push(
          hospitalApi
            .exports(session.token)
            .then((r) => setExportsList(r.exports))
            .catch(() => setExportsList([])),
        );
      }

      await Promise.all(jobs);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load labs and integrations.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.token, pendingOnly]);

  const handleRequestExport = async (e: FormEvent) => {
    e.preventDefault();
    setExportMsg(null);
    setError(null);
    const cats = categories
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (!destination.trim() || cats.length === 0) {
      setError('Enter a destination domain and at least one data category.');
      return;
    }
    setBusyExport(true);
    try {
      const res = await hospitalApi.requestExport(session.token, {
        destination: destination.trim(),
        data_categories: cats,
        record_count: Number(recordCount) || 1,
      });
      setExportMsg(
        `Export ${res.export_id.slice(0, 8)} created → status: ${res.status} (${res.delivery_mode}). Alert: ${res.alert_id}`,
      );
      onAlertTriggered();
      await load();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? `Export blocked (${err.status}): ${err.message}`
          : 'Export request failed.',
      );
      onAlertTriggered();
      await load();
    } finally {
      setBusyExport(false);
    }
  };

  const handleApproveExport = async (exportId: string) => {
    setExportMsg(null);
    setError(null);
    try {
      const res = await hospitalApi.approveExport(session.token, exportId);
      setExportMsg(`Approved export ${res.export_id.slice(0, 8)} → ${res.status}`);
      onAlertTriggered();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export approval failed.');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[#0F172A]">Labs, Integrations &amp; Data Exports</h2>
          <p className="text-sm text-[#475569]">
            Calls <code className="rounded bg-slate-100 px-1">GET /diagnostics</code>,{' '}
            <code className="rounded bg-slate-100 px-1">GET /integrations</code>, and{' '}
            <code className="rounded bg-slate-100 px-1">POST /exports</code>.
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
      {exportMsg && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs font-medium text-emerald-900">
          <CheckCircle2 className="h-4 w-4 text-emerald-600" />
          {exportMsg}
        </div>
      )}

      {/* Diagnostics */}
      <Card className="p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-bold text-[#0F172A]">
            <FlaskConical className="h-4 w-4 text-[#0284C7]" />
            Lab Orders ({labs.length}) &amp; Imaging Reports ({imaging.length})
          </h3>
          <label className="flex items-center gap-1.5 text-xs text-[#475569]">
            <input
              type="checkbox"
              checked={pendingOnly}
              onChange={(e) => setPendingOnly(e.target.checked)}
              className="accent-[#0D9488]"
            />
            Pending labs only
          </label>
        </div>

        {labs.length === 0 && imaging.length === 0 ? (
          <p className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4 text-xs text-[#475569]">
            No diagnostic orders returned for role <strong>{session.role}</strong>. (Try{' '}
            <code>lab.demo</code>, <code>doctor.demo</code>, <code>surgeon.demo</code>,{' '}
            <code>nurse.demo</code>, or <code>patient.demo</code>.)
          </p>
        ) : (
          <div className="grid gap-3 md:grid-cols-2">
            {labs.map((lab) => (
              <div
                key={lab.id}
                className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-[#0F172A]">{lab.test_name}</span>
                  <Badge tone={lab.specimen_status === 'VERIFIED' ? 'emerald' : 'amber'}>
                    {lab.specimen_status}
                  </Badge>
                </div>
                <p className="mt-1 text-[#475569]">{lab.result_summary}</p>
                <div className="mt-1 text-[11px] text-[#475569]">
                  {lab.id} · {lab.department} · {formatTime(lab.created_at)}
                </div>
              </div>
            ))}
            {imaging.map((img) => (
              <div
                key={img.id}
                className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-[#0F172A]">
                    {img.title} ({img.modality})
                  </span>
                  <Badge tone="sky">Imaging</Badge>
                </div>
                <p className="mt-1 text-[#475569]">{img.findings_summary}</p>
                <div className="mt-1 text-[11px] text-[#475569]">
                  PACS: <code>{img.pacs_ref || '—'}</code> · {formatTime(img.created_at)}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* File uploads are explicitly not available on backend */}
        <div className="pt-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#475569] mb-2">
            <Upload className="h-3.5 w-3.5" />
            Lab / Imaging File Uploads
          </div>
          <BackendGapNotice
            title="File upload endpoint"
            detail="There is no multipart file upload route (e.g., POST /api/hospital/labs/upload) in backend/api.py. Only structured outbound data export requests (POST /api/hospital/exports) are supported."
          />
        </div>
      </Card>

      {/* Outbound Integrations & Exports */}
      {isStaff ? (
        <div className="grid gap-5 lg:grid-cols-12">
          <Card className="p-5 space-y-4 lg:col-span-5">
            <div>
              <h3 className="flex items-center gap-2 text-sm font-bold text-[#0F172A]">
                <Send className="h-4 w-4 text-[#0D9488]" />
                Request Data Export (OUTBOUND_API)
              </h3>
              <p className="mt-0.5 text-xs text-[#475569]">
                Compare approved allowlist domains against an unapproved external domain.
              </p>
            </div>

            <form onSubmit={handleRequestExport} className="space-y-3 text-xs">
              <div>
                <label className="mb-1 block font-semibold text-[#0F172A]">Destination Domain</label>
                <input
                  type="text"
                  value={destination}
                  onChange={(e) => setDestination(e.target.value)}
                  placeholder="partner.example or evil-exfil.example"
                  className="w-full rounded-xl border border-[#E2E8F0] bg-white px-3 py-2 text-xs focus:border-[#0D9488] focus:outline-none"
                />
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {integrations.slice(0, 2).map((intg) => (
                    <button
                      key={intg.id}
                      type="button"
                      onClick={() => {
                        setDestination(intg.domain);
                        setCategories(intg.allowed_categories[0] || 'deidentified_summary');
                      }}
                      className="rounded-lg border border-teal-200 bg-teal-50 px-2 py-0.5 text-[11px] font-medium text-teal-800 hover:bg-teal-100"
                    >
                      Approved: {intg.domain}
                    </button>
                  ))}
                  <button
                    type="button"
                    onClick={() => {
                      setDestination('evil-exfil.example');
                      setCategories('clinical_chart');
                    }}
                    className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-2 py-0.5 text-[11px] font-medium text-rose-800 hover:bg-rose-100"
                  >
                    <ShieldAlert className="h-3 w-3" />
                    Unapproved: evil-exfil.example
                  </button>
                </div>
              </div>

              <div>
                <label className="mb-1 block font-semibold text-[#0F172A]">
                  Data Categories (comma-separated)
                </label>
                <input
                  type="text"
                  value={categories}
                  onChange={(e) => setCategories(e.target.value)}
                  className="w-full rounded-xl border border-[#E2E8F0] bg-white px-3 py-2 text-xs focus:border-[#0D9488] focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block font-semibold text-[#0F172A]">Record Count</label>
                <input
                  type="number"
                  min={1}
                  max={50000}
                  value={recordCount}
                  onChange={(e) => setRecordCount(Number(e.target.value))}
                  className="w-full rounded-xl border border-[#E2E8F0] bg-white px-3 py-2 text-xs focus:border-[#0D9488] focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={busyExport}
                className="w-full rounded-xl bg-[#0D9488] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0F766E] disabled:opacity-60"
              >
                {busyExport ? 'Submitting...' : 'Submit Export Request'}
              </button>
            </form>
          </Card>

          <div className="space-y-5 lg:col-span-7">
            <Card className="p-5 space-y-3">
              <h3 className="flex items-center gap-2 text-sm font-bold text-[#0F172A]">
                <Globe className="h-4 w-4 text-[#0284C7]" />
                Approved Partner Allowlist ({integrations.length})
              </h3>
              <div className="space-y-2">
                {integrations.map((intg) => (
                  <div
                    key={intg.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-xs"
                  >
                    <div>
                      <div className="font-bold text-[#0F172A]">{intg.name}</div>
                      <div className="text-[11px] text-[#475569]">
                        <code>{intg.domain}</code> · categories:{' '}
                        {intg.allowed_categories.join(', ')}
                      </div>
                    </div>
                    <Badge tone={intg.requires_approval ? 'amber' : 'emerald'}>
                      {intg.requires_approval ? 'Approval required' : 'Auto-mock'}
                    </Badge>
                  </div>
                ))}
              </div>
            </Card>

            <Card className="p-5 space-y-3">
              <h3 className="text-sm font-bold text-[#0F172A]">
                Export History ({exportsList.length})
              </h3>
              {exportsList.length === 0 ? (
                <p className="text-xs text-[#475569]">No export requests submitted yet.</p>
              ) : (
                <div className="max-h-64 space-y-2 overflow-y-auto scrollbar-thin pr-1">
                  {exportsList.map((ex) => (
                    <div
                      key={ex.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <code className="font-semibold text-[#0F172A]">{ex.destination}</code>
                          <Badge
                            tone={
                              ex.status === 'DENIED'
                                ? 'rose'
                                : ex.status === 'PENDING_APPROVAL'
                                  ? 'amber'
                                  : 'emerald'
                            }
                          >
                            {ex.status}
                          </Badge>
                        </div>
                        <div className="mt-0.5 text-[11px] text-[#475569]">
                          {ex.record_count} rec · {ex.data_categories.join(', ')} ·{' '}
                          {formatTime(ex.created_at)}
                        </div>
                      </div>
                      {isSecAdmin && ex.status === 'PENDING_APPROVAL' && (
                        <button
                          type="button"
                          onClick={() => void handleApproveExport(ex.id)}
                          className="rounded-lg bg-[#0D9488] px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-[#0F766E]"
                        >
                          Approve
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </Card>
          </div>
        </div>
      ) : (
        <Card className="p-5 text-xs text-[#475569]">
          Partner integrations and outbound exports are restricted to hospital staff and
          administrators.
        </Card>
      )}
    </div>
  );
}
