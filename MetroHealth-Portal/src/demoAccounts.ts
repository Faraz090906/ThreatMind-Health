export interface SeededAccount {
  username: string;
  role: string;
  department: string;
  label: string;
  note: string;
  approved: boolean;
}

/**
 * Exact seeded synthetic accounts defined in backend/hospital_runtime.py
 * and docs/HOSPITAL_BACKEND_HANDOVER.md. Passwords are supplied locally via
 * scripts/seed_hospital_demo.py and are intentionally NEVER hardcoded here.
 */
export const SEEDED_ACCOUNTS: SeededAccount[] = [
  {
    username: 'doctor.demo',
    role: 'DOCTOR',
    department: 'Radiology',
    label: 'Doctor',
    note: 'Assigned to patient.demo; EHR, FHIR, AI chat, exports',
    approved: true,
  },
  {
    username: 'surgeon.demo',
    role: 'SURGEON',
    department: 'Surgery',
    label: 'Surgeon',
    note: 'Assigned to patient.demo; surgical manuals & cross-dept chart',
    approved: true,
  },
  {
    username: 'nurse.demo',
    role: 'NURSE',
    department: 'Radiology',
    label: 'Nurse',
    note: 'Care tasks, shift handovers, assigned chart',
    approved: true,
  },
  {
    username: 'patient.demo',
    role: 'PATIENT',
    department: 'Radiology',
    label: 'Patient (Demo)',
    note: 'Own released records, symptoms, patient chatbot',
    approved: true,
  },
  {
    username: 'patient.other',
    role: 'PATIENT',
    department: 'Oncology',
    label: 'Patient (Other)',
    note: 'Isolated oncology record (test 403 cross-patient read)',
    approved: true,
  },
  {
    username: 'pharmacist.demo',
    role: 'PHARMACIST',
    department: 'Pharmacy',
    label: 'Pharmacist',
    note: 'Least-privilege prescriptions & pharmacy stock',
    approved: true,
  },
  {
    username: 'lab.demo',
    role: 'LAB_STAFF',
    department: 'Laboratory',
    label: 'Lab Staff',
    note: 'Lab orders, specimen status, imaging availability',
    approved: true,
  },
  {
    username: 'inventory.demo',
    role: 'INVENTORY_MANAGER',
    department: 'Materials Management',
    label: 'Inventory Manager',
    note: 'Hospital equipment stock & replenishment approvals',
    approved: true,
  },
  {
    username: 'hospital.admin',
    role: 'HOSPITAL_ADMIN',
    department: 'Hospital Administration',
    label: 'Hospital Admin',
    note: 'Operations summary, staff approvals, role updates',
    approved: true,
  },
  {
    username: 'security.demo',
    role: 'ADMIN',
    department: 'Security',
    label: 'SOC Admin',
    note: 'IAM sessions, login history, exports approval, SOC audit',
    approved: true,
  },
  {
    username: 'staff.demo',
    role: 'STAFF',
    department: 'General Medicine',
    label: 'Staff (Legacy)',
    note: 'General hospital staff role (unassigned patient chart)',
    approved: true,
  },
  {
    username: 'pending.nurse',
    role: 'NURSE',
    department: 'Emergency',
    label: 'Pending Nurse',
    note: 'Unapproved account (login denied until admin approves)',
    approved: false,
  },
];
