/**
 * Lightweight local inline SVG watermarks for all 11 supported ThreatMind Health roles.
 * Positioned behind welcome banner content (`pointer-events-none`) so readability and
 * interactive controls remain unaffected.
 */
export function RoleWatermark({ role }: { role: string }) {
  const key = String(role || 'PATIENT').toUpperCase();

  let paths: React.ReactNode;
  switch (key) {
    case 'DOCTOR':
      paths = (
        <>
          <path d="M46 26v28a30 30 0 0 0 60 0V26" />
          <path d="M36 26h20M96 26h20" />
          <path d="M76 84v14a22 22 0 0 0 44 0V82" />
          <circle cx="120" cy="72" r="10" />
          <rect x="172" y="28" width="52" height="52" rx="12" />
          <path d="M198 40v28M184 54h28" />
          <rect x="242" y="54" width="56" height="26" rx="13" transform="rotate(-28 270 67)" />
          <line x1="258" y1="54" x2="282" y2="80" />
        </>
      );
      break;
    case 'SURGEON':
      paths = (
        <>
          <path d="M126 18h68M160 18v16M116 48a44 20 0 0 1 88 0Z" />
          <path d="M132 58l-8 14M160 60v16M188 58l8 14" />
          <path d="M44 114l54-54 14 4-46 56-22-6ZM98 60l18-18" />
          <path d="M226 112l46-58M244 114l40-54" />
          <circle cx="222" cy="116" r="8" />
          <circle cx="240" cy="118" r="8" />
        </>
      );
      break;
    case 'NURSE':
    case 'STAFF':
      paths = (
        <>
          <path d="M34 52l14-26h56l14 26ZM76 33v12M70 39h12" />
          <path d="M36 96h34l10-22 14 38 12-26 10 10h42" />
          <rect x="184" y="42" width="102" height="72" rx="12" />
          <path d="M214 42V30a8 8 0 0 1 8-8h26a8 8 0 0 1 8 8v12M235 62v32M219 78h32" />
        </>
      );
      break;
    case 'PHARMACIST':
      paths = (
        <>
          <rect x="58" y="22" width="68" height="16" rx="5" />
          <rect x="52" y="38" width="80" height="84" rx="12" />
          <rect x="66" y="58" width="52" height="44" rx="6" />
          <path d="M92 68v24M80 80h24" />
          <rect x="172" y="42" width="70" height="30" rx="15" transform="rotate(-24 207 57)" />
          <line x1="196" y1="42" x2="218" y2="72" />
          <rect x="208" y="84" width="64" height="28" rx="14" transform="rotate(18 240 98)" />
          <line x1="232" y1="84" x2="248" y2="112" />
        </>
      );
      break;
    case 'LAB_STAFF':
      paths = (
        <>
          <path d="M78 24l18 10-22 38-18-10ZM84 56a36 36 0 0 1 22 52M44 114h84M58 92h44" />
          <rect x="182" y="26" width="22" height="80" rx="11" />
          <path d="M178 26h30M182 76h22" />
          <rect x="224" y="34" width="22" height="72" rx="11" />
          <path d="M220 34h30M224 82h22" />
          <rect x="266" y="22" width="22" height="84" rx="11" />
          <path d="M262 22h30M266 72h22M170 116h128" />
        </>
      );
      break;
    case 'RADIOLOGIST':
      paths = (
        <>
          <rect x="42" y="20" width="136" height="92" rx="12" />
          <path d="M86 122h48M110 112v10M110 34v64M84 48c16-4 36-4 52 0M80 64c18-4 42-4 60 0M86 80c14-4 34-4 48 0" />
          <rect x="202" y="28" width="84" height="84" rx="10" />
          <circle cx="244" cy="70" r="24" />
          <circle cx="244" cy="70" r="10" />
        </>
      );
      break;
    case 'RECEPTIONIST':
      paths = (
        <>
          <rect x="42" y="30" width="112" height="88" rx="12" />
          <path d="M42 56h112M74 20v20M122 20v20" />
          <rect x="60" y="70" width="18" height="14" rx="3" />
          <rect x="89" y="70" width="18" height="14" rx="3" />
          <rect x="118" y="70" width="18" height="14" rx="3" />
          <rect x="188" y="24" width="88" height="98" rx="10" />
          <rect x="212" y="16" width="40" height="16" rx="5" />
          <path d="M206 54h52M206 74h52M206 94h36" />
        </>
      );
      break;
    case 'HOSPITAL_ADMIN':
      paths = (
        <>
          <rect x="44" y="34" width="108" height="88" rx="6" />
          <path d="M98 46v20M88 56h20" />
          <rect x="62" y="80" width="16" height="16" />
          <rect x="118" y="80" width="16" height="16" />
          <rect x="88" y="96" width="20" height="26" />
          <rect x="176" y="26" width="114" height="92" rx="10" />
          <path d="M194 94V72M218 94V56M242 94V66M266 94V44M194 46h28" />
        </>
      );
      break;
    case 'ADMIN':
      paths = (
        <>
          <path d="M96 20l52 18v34c0 28-19 46-52 56-33-10-52-28-52-56V38l52-18ZM78 70l12 12 24-26" />
          <circle cx="232" cy="72" r="46" />
          <circle cx="232" cy="72" r="28" />
          <circle cx="232" cy="72" r="10" />
          <path d="M232 72l32-24" />
        </>
      );
      break;
    case 'INVENTORY_MANAGER':
      paths = (
        <>
          <path d="M52 54l44-22 44 22v52l-44 22-44-22V54ZM52 54l44 22 44-22M96 76v52" />
          <rect x="172" y="64" width="54" height="54" rx="6" />
          <path d="M188 64v18h22V64" />
          <circle cx="258" cy="54" r="18" />
          <circle cx="258" cy="54" r="7" />
        </>
      );
      break;
    default: // PATIENT
      paths = (
        <>
          <path d="M108 106S52 74 52 44a24 24 0 0 1 44-13 24 24 0 0 1 44 13c0 30-56 62-56 62Z" />
          <path d="M78 66h16l6-12 8 20 6-10h14" />
          <path d="M228 22l54 18v34c0 28-20 46-54 56-34-10-54-28-54-56V40l54-18ZM228 52v34M211 69h34" />
        </>
      );
      break;
  }

  return (
    <div
      aria-hidden="true"
      data-role-watermark={key}
      className="pointer-events-none absolute inset-0 flex items-center justify-end overflow-hidden pr-6 opacity-[0.09] text-[#FCEE0A]"
    >
      <svg
        viewBox="0 0 320 140"
        fill="none"
        stroke="currentColor"
        strokeWidth="3"
        strokeLinecap="round"
        strokeLinejoin="round"
        className="w-60 sm:w-72 h-auto"
      >
        {paths}
      </svg>
    </div>
  );
}
