import { useState } from 'react';
import { Navigate, Outlet, Route, Routes } from 'react-router-dom';
import { useAuth } from './auth/AuthContext';
import { AlertTriangleIcon, LogoutIcon } from './components/icons';
import { BrandMark, Spinner } from './components/ui';
import { AppShell } from './layout/AppShell';
import { AuditPage } from './pages/AuditPage';
import { FindingsPage } from './pages/FindingsPage';
import { LoginPage } from './pages/LoginPage';
import { MembersPage } from './pages/MembersPage';
import { ModelsPage } from './pages/ModelsPage';
import { OverridesPage } from './pages/OverridesPage';
import { OverviewPage } from './pages/OverviewPage';
import { PolicyReportDetailPage } from './pages/PolicyReportDetailPage';
import { PolicyReportsPage } from './pages/PolicyReportsPage';
import { RepositoriesPage } from './pages/RepositoriesPage';
import { ScanDetailPage } from './pages/ScanDetailPage';
import { ScansPage } from './pages/ScansPage';

function FullScreenStatus({ label }: { label: string }) {
  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <div className="animate-fade-in flex flex-col items-center gap-4 text-sm text-muted" role="status">
        <BrandMark className="h-12 w-12" />
        <span className="flex items-center gap-2.5">
          <Spinner className="h-4 w-4 text-pine" />
          {label}
        </span>
      </div>
    </main>
  );
}

function RequireAuth() {
  const { status } = useAuth();
  if (status === 'loading') {
    return <FullScreenStatus label="Restoring your session…" />;
  }
  if (status === 'unauthenticated') {
    return <Navigate to="/sign-in" replace />;
  }
  return <Outlet />;
}

function HomeRedirect() {
  const { tenants, logout } = useAuth();
  const [signingOut, setSigningOut] = useState(false);
  const first = tenants[0];

  if (first) {
    return <Navigate to={`/t/${encodeURIComponent(first.slug)}`} replace />;
  }

  async function handleSignOut() {
    setSigningOut(true);
    try {
      await logout();
    } finally {
      setSigningOut(false);
    }
  }

  return (
    <main className="relative flex min-h-screen items-center justify-center overflow-hidden px-4 py-10">
      <div className="panel relative w-full max-w-lg p-8 text-center sm:p-10">
        <BrandMark className="mx-auto h-12 w-12" />
        <span className="mx-auto mt-6 flex h-11 w-11 items-center justify-center rounded border border-brass/35 bg-brass/[0.12] text-brass-ink">
          <AlertTriangleIcon className="h-5 w-5" />
        </span>
        <h1 className="mt-4 font-display text-2xl font-medium tracking-tight text-ink">
          No tenant memberships yet
        </h1>
        <p className="mt-2 text-sm leading-6 text-muted">
          Your identity is valid, but it has not been added to a tenant. Ask a tenant administrator
          to grant your subject a role, then sign in again.
        </p>
        <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
          <button
            type="button"
            onClick={() => void handleSignOut()}
            disabled={signingOut}
            className="btn-secondary"
          >
            {signingOut ? <Spinner /> : <LogoutIcon className="h-4 w-4" />}
            Sign out
          </button>
        </div>
      </div>
    </main>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/sign-in" element={<LoginPage />} />
      <Route path="/login" element={<LoginPage />} />
      <Route element={<RequireAuth />}>
        <Route path="/" element={<HomeRedirect />} />
        <Route path="/t/:tenant" element={<AppShell />}>
          <Route index element={<OverviewPage />} />
          <Route path="repositories" element={<RepositoriesPage />} />
          <Route path="scans" element={<ScansPage />} />
          <Route path="scans/:jobId" element={<ScanDetailPage />} />
          <Route path="findings" element={<FindingsPage />} />
          <Route path="policy-reports" element={<PolicyReportsPage />} />
          <Route path="policy-reports/:reportId" element={<PolicyReportDetailPage />} />
          <Route path="overrides" element={<OverridesPage />} />
          <Route path="models" element={<ModelsPage />} />
          <Route path="members" element={<MembersPage />} />
          <Route path="audit" element={<AuditPage />} />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
