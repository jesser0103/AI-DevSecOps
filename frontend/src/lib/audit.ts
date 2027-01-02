import {
  AlertTriangleIcon,
  KeyIcon,
  LogoutIcon,
  ShieldIcon,
  UserIcon,
} from '../components/icons';

export type AuditCategoryId = 'all' | 'auth' | 'members' | 'findings' | 'overrides';

export const auditCategories: {
  id: AuditCategoryId;
  label: string;
  match: (action: string) => boolean;
}[] = [
  { id: 'all', label: 'All', match: () => true },
  { id: 'auth', label: 'Auth', match: (action) => action.startsWith('auth.') },
  {
    id: 'members',
    label: 'Members',
    match: (action) => action.startsWith('member.') || action.startsWith('role.'),
  },
  { id: 'findings', label: 'Findings', match: (action) => action.startsWith('finding.') },
  {
    id: 'overrides',
    label: 'Overrides',
    match: (action) => action.startsWith('override.'),
  },
];

export function auditEventVisual(action: string): { Icon: typeof ShieldIcon; tile: string } {
  if (action === 'auth.sign_in') {
    return { Icon: KeyIcon, tile: 'border-pine/25 bg-pine/[0.08] text-pine' };
  }
  if (action.startsWith('auth.')) {
    return { Icon: LogoutIcon, tile: 'border-rule bg-docket text-muted' };
  }
  if (action.startsWith('member.') || action.startsWith('role.')) {
    return { Icon: UserIcon, tile: 'border-info/25 bg-info/[0.08] text-info' };
  }
  if (action.startsWith('finding.')) {
    return { Icon: AlertTriangleIcon, tile: 'border-brass/35 bg-brass/[0.12] text-brass-ink' };
  }
  if (action.startsWith('override.')) {
    return { Icon: ShieldIcon, tile: 'border-mintink/25 bg-mintink/[0.08] text-mintink' };
  }
  return { Icon: ShieldIcon, tile: 'border-rule bg-docket text-muted' };
}
