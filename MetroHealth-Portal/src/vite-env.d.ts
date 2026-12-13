/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_HOSPITAL_API?: string;
  readonly VITE_SOC_API?: string;
  readonly VITE_SOC_DASHBOARD_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
