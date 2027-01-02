import type { TenantMembership } from '../api/types';

export type Permission =
  | 'scan:create'
  | 'scan:read'
  | 'finding:read'
  | 'finding:update'
  | 'override:read'
  | 'override:manage'
  | 'policy_report:read'
  | 'policy_report:write'
  | 'receipt:read'
  | 'repository:manage'
  | 'member:manage'
  | 'dashboard:read';

const DEVELOPER_PERMISSIONS: readonly Permission[] = [
  'scan:create',
  'scan:read',
  'finding:read',
  'override:read',
  'policy_report:read',
  'receipt:read',
  'dashboard:read',
];

const REVIEWER_PERMISSIONS: readonly Permission[] = [
  ...DEVELOPER_PERMISSIONS,
  'finding:update',
  'override:manage',
];

const SECURITY_ENGINEER_PERMISSIONS: readonly Permission[] = [
  ...REVIEWER_PERMISSIONS,
  'policy_report:write',
  'repository:manage',
];

const ADMINISTRATOR_PERMISSIONS: readonly Permission[] = [
  ...SECURITY_ENGINEER_PERMISSIONS,
  'member:manage',
];

const ROLE_PERMISSIONS: Record<string, readonly Permission[]> = {
  developer: DEVELOPER_PERMISSIONS,
  reviewer: REVIEWER_PERMISSIONS,
  security_engineer: SECURITY_ENGINEER_PERMISSIONS,
  administrator: ADMINISTRATOR_PERMISSIONS,
};

export const ROLE_OPTIONS = [
  { value: 'developer', label: 'Developer' },
  { value: 'reviewer', label: 'Reviewer' },
  { value: 'security_engineer', label: 'Security engineer' },
  { value: 'administrator', label: 'Administrator' },
] as const;

const ROLE_LABELS: Record<string, string> = Object.fromEntries(
  ROLE_OPTIONS.map((option) => [option.value, option.label]),
);

export function roleLabel(role: string): string {
  return ROLE_LABELS[role] ?? role;
}

export function hasPermission(role: string | null | undefined, permission: Permission): boolean {
  if (!role) return false;
  return ROLE_PERMISSIONS[role]?.includes(permission) ?? false;
}

export function roleForTenant(
  memberships: readonly TenantMembership[],
  tenant: string,
): string | undefined {
  return memberships.find((membership) => membership.slug === tenant)?.role;
}
