import { useEffect, useState } from 'react';
import { Cpu, Database, KeyRound, ShieldCheck } from 'lucide-react';
import { ErrorBanner, GlassCard, SectionLabel, SkeletonBlock } from '../components/UIPrimitives';
import { api } from '../lib/api';
import type { SettingsStatusResponse } from '../types/api';

export function SettingsPage() {
  const [settings, setSettings] = useState<SettingsStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      try {
        const res = await api.getSettings();
        setSettings(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load settings.');
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  if (loading) {
    return (
      <div className="space-y-4">
        <SkeletonBlock className="h-24" />
        <SkeletonBlock className="h-64" />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div>
        <SectionLabel className="text-[#B7FF35]">System Control Environment</SectionLabel>
        <h1 className="mt-1 text-3xl font-extrabold tracking-tight text-[#F5F7EF]">Settings & Telemetry</h1>
        <p className="mt-1 text-sm text-[#929B88]">
          Read-only subsystem control overview. API keys and credentials are never exposed.
        </p>
      </div>

      {error && <ErrorBanner message={error} />}

      {settings && (
        <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
          <GlassCard elevated className="p-6 space-y-3">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#B7FF35]" />
              <SectionLabel>Advisory Governance & Engine</SectionLabel>
            </div>
            <div className="space-y-2.5 text-xs">
              <div className="flex justify-between border-b border-[#B7FF35]/10 py-2">
                <span className="text-[#929B88]">Platform</span>
                <span className="font-semibold text-[#F5F7EF]">{settings.app_name}</span>
              </div>
              <div className="flex justify-between border-b border-[#B7FF35]/10 py-2">
                <span className="text-[#929B88]">Advisory Boundary</span>
                <span className="font-semibold text-[#B7FF35]">Enforced (Human Review Required)</span>
              </div>
              <div className="flex justify-between py-2">
                <span className="text-[#929B88]">Detection Rules</span>
                <span className="font-semibold text-[#B7FF35]">Active</span>
              </div>
            </div>
          </GlassCard>

          <GlassCard elevated className="p-6 space-y-3">
            <div className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-[#B7FF35]" />
              <SectionLabel>Groq LLM</SectionLabel>
            </div>
            <div className="space-y-2.5 text-xs">
              <div className="flex justify-between border-b border-[#B7FF35]/10 py-2">
                <span className="text-[#929B88]">API Key Status</span>
                <span className={settings.environment.groq_api_key_set ? 'font-semibold text-[#B7FF35]' : 'text-[#FFA35C]'}>
                  {settings.environment.groq_api_key_set ? 'Configured (Hidden)' : 'Not Configured'}
                </span>
              </div>
              <div className="flex justify-between border-b border-[#B7FF35]/10 py-2">
                <span className="text-[#929B88]">Primary Model</span>
                <span className="font-medium text-[#F5F7EF]">{settings.environment.groq_model}</span>
              </div>
              <div className="flex justify-between py-2">
                <span className="text-[#929B88]">Fallback Model</span>
                <span className="font-medium text-[#F5F7EF]">{settings.environment.groq_fallback_model}</span>
              </div>
            </div>
          </GlassCard>

          <GlassCard className="p-6 space-y-3">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-[#B7FF35]" />
              <SectionLabel>Hindsight Memory Bank</SectionLabel>
            </div>
            <div className="space-y-2.5 text-xs">
              <div className="flex justify-between border-b border-[#B7FF35]/10 py-2">
                <span className="text-[#929B88]">Connection Mode</span>
                <span className={settings.memory.live_hindsight ? 'font-semibold text-[#B7FF35]' : 'text-[#E5FFB5]'}>
                  {settings.memory.live_hindsight ? 'Hindsight Cloud' : 'SQLite Local Fallback'}
                </span>
              </div>
              <div className="flex justify-between border-b border-[#B7FF35]/10 py-2">
                <span className="text-[#929B88]">Active Bank ID</span>
                <span className="font-semibold text-[#B7FF35]">{settings.memory.bank_id}</span>
              </div>
              <div className="flex justify-between py-2">
                <span className="text-[#929B88]">Endpoint</span>
                <span className="font-medium text-[#F5F7EF]">{settings.environment.hindsight_base_url}</span>
              </div>
            </div>
          </GlassCard>

          <GlassCard className="p-6 space-y-3">
            <div className="flex items-center gap-2">
              <Database className="h-4 w-4 text-[#B7FF35]" />
              <SectionLabel>SQLite Persistence</SectionLabel>
            </div>
            <div className="space-y-2.5 text-xs">
              <div className="flex justify-between border-b border-[#B7FF35]/10 py-2">
                <span className="text-[#929B88]">Database Path</span>
                <span className="font-medium text-[#F5F7EF]">{settings.storage.db_path}</span>
              </div>
              <div className="flex justify-between border-b border-[#B7FF35]/10 py-2">
                <span className="text-[#929B88]">Stored Alerts</span>
                <span className="font-semibold text-[#F5F7EF]">{settings.storage.alert_count}</span>
              </div>
              <div className="flex justify-between py-2">
                <span className="text-[#929B88]">Reports / Verdicts</span>
                <span className="font-semibold text-[#F5F7EF]">
                  {settings.storage.report_count} / {settings.storage.verdict_count}
                </span>
              </div>
            </div>
          </GlassCard>
        </div>
      )}
    </div>
  );
}
