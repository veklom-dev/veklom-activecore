import { useState, type FormEvent } from 'react';
import { X } from 'lucide-react';
import type { ActiveWorkspace } from '../../models/activeFabricEngine';

interface WorkspaceModalProps {
  mode: 'claim' | 'new-workspace';
  workspaceName: string;
  onClose: () => void;
  onClaimWorkspace: (email: string) => void;
  onCreateWorkspace: (name: string, region: ActiveWorkspace['region']) => void;
}

export function WorkspaceModal({
  mode,
  workspaceName,
  onClose,
  onClaimWorkspace,
  onCreateWorkspace,
}: WorkspaceModalProps) {
  const [email, setEmail] = useState('');
  const [newName, setNewName] = useState('');
  const [region, setRegion] = useState<ActiveWorkspace['region']>('ca-central-1');
  const [error, setError] = useState<string | null>(null);

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    if (mode === 'claim') {
      const trimmed = email.trim();
      if (!trimmed || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
        setError('Enter a valid email address to claim this workspace.');
        return;
      }
      onClaimWorkspace(trimmed);
      onClose();
      return;
    }

    const slug = newName.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-');
    if (!slug || slug.length < 3) {
      setError('Workspace name must be at least 3 characters.');
      return;
    }
    onCreateWorkspace(slug, region);
    onClose();
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="os-workspace-modal-title"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-300 bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
          <h2 id="os-workspace-modal-title" className="font-display text-sm font-semibold text-slate-900">
            {mode === 'claim' ? `Claim ${workspaceName}` : 'New ActiveCore Workspace'}
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="rounded-md p-1 text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} noValidate className="p-5 space-y-4">
          {mode === 'claim' ? (
            <div>
              <label htmlFor="os-claim-email" className="block text-xs font-medium text-slate-700 mb-1.5">
                Account Email
              </label>
              <input
                id="os-claim-email"
                type="email"
                autoFocus
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@company.com"
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
              />
              <p className="mt-1.5 text-xs text-slate-500">
                Persists all CoW branches past the 72-hour sandbox TTL and activates PAYG MIG bursting.
              </p>
            </div>
          ) : (
            <>
              <div>
                <label htmlFor="os-new-ws-slug" className="block text-xs font-medium text-slate-700 mb-1.5">
                  Workspace Name
                </label>
                <input
                  id="os-new-ws-slug"
                  type="text"
                  autoFocus
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="agent-prod-eu"
                  className="w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
                />
              </div>
              <div>
                <label htmlFor="os-new-ws-region" className="block text-xs font-medium text-slate-700 mb-1.5">
                  Region (0% Geographic Surcharge)
                </label>
                <select
                  id="os-new-ws-region"
                  value={region}
                  onChange={(e) => setRegion(e.target.value as ActiveWorkspace['region'])}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none"
                >
                  <option value="ca-central-1">ca-central-1 (Canada · Montreal / Toronto — PIPEDA & Law 25)</option>
                  <option value="us-east-1">us-east-1 (United States · Virginia — NIST / CISA / CCPA)</option>
                  <option value="eu-central-1">eu-central-1 (Europe · Frankfurt — GDPR / EU AI Act / NIS2)</option>
                  <option value="ap-southeast-1">ap-southeast-1 (Asia-Pacific · Singapore — PDPA / CSA / APPI)</option>
                  <option value="ap-southeast-2">ap-southeast-2 (Australia · Sydney — ASD ISM Dec 2026)</option>
                  <option value="ru-central1">ru-central1 (Russia · Moscow — 152-FZ / 187-FZ / GOST)</option>
                </select>
              </div>
            </>
          )}

          {error && (
            <div role="alert" className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded-md bg-blue-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
            >
              {mode === 'claim' ? 'Claim Workspace' : 'Provision'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
