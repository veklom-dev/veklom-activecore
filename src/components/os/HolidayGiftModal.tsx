import { useState } from 'react';
import { Check, Download, Gift, HeartHandshake, ShieldCheck, Sparkles, X } from 'lucide-react';
import {
  HOLIDAY_ACTIVECORE_GIFTS,
  VEKLOM_COMMUNITY_PLEDGE,
  type HolidayGiftArtifact,
} from '../../models/holidayGiftPack';

const CLAIM_STORAGE_KEY = 'veklom_activecore_holiday_claimed_2026';

interface HolidayGiftModalProps {
  onClose: () => void;
}

export function HolidayGiftModal({ onClose }: HolidayGiftModalProps) {
  const [claimed, setClaimed] = useState<boolean>(() => {
    try {
      return localStorage.getItem(CLAIM_STORAGE_KEY) === 'true';
    } catch {
      return false;
    }
  });
  const [downloadedId, setDownloadedId] = useState<string | null>(null);

  function handleClaim() {
    try {
      localStorage.setItem(CLAIM_STORAGE_KEY, 'true');
    } catch {
      // ignore storage restrictions
    }
    setClaimed(true);
  }

  function handleDownloadGift(gift: HolidayGiftArtifact) {
    const blob = new Blob([gift.content], { type: gift.mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = gift.fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setDownloadedId(gift.id);
    setTimeout(() => setDownloadedId(null), 2000);
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/55 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label="VEKLOM Community Pledge and Holiday Gift"
    >
      <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-xl border border-slate-300 bg-white p-5 shadow-2xl space-y-4">
        <div className="flex items-start justify-between gap-3 border-b border-slate-200 pb-3">
          <div className="flex items-start gap-3">
            <img
              src="/veklom-icon.png"
              alt="VEKLOM ActiveCore"
              className="h-11 w-11 shrink-0 rounded-lg object-cover border border-slate-800 bg-slate-950 shadow-xs"
            />
            <div className="space-y-1">
              <div className="inline-flex items-center gap-1.5 rounded-full bg-red-50 border border-red-200 px-2.5 py-0.5 text-[11px] font-semibold text-red-700">
                <Gift className="h-3.5 w-3.5" aria-hidden="true" />
                Christmas Day Community Gift · Free &amp; Paid Users
              </div>
              <h2 className="text-base font-semibold text-slate-900">
                {VEKLOM_COMMUNITY_PLEDGE.headline}
              </h2>
              <p className="text-xs text-slate-600 leading-relaxed">
                {VEKLOM_COMMUNITY_PLEDGE.greeting}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close holiday gift modal"
            className="rounded-md border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Plain-Spoken VEKLOM Community Pledge */}
        <div className="rounded-lg border border-slate-200 bg-slate-50/80 p-3.5 space-y-2">
          <div className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900">
            <HeartHandshake className="h-4 w-4 text-blue-600" aria-hidden="true" />
            The VEKLOM Community Pledge
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {VEKLOM_COMMUNITY_PLEDGE.commitments.map((c) => (
              <div key={c.title} className="rounded-md border border-slate-200 bg-white p-2.5 space-y-0.5">
                <div className="text-[11px] font-semibold text-slate-900 flex items-center gap-1">
                  <ShieldCheck className="h-3 w-3 text-emerald-600 shrink-0" aria-hidden="true" />
                  {c.title}
                </div>
                <p className="text-[10px] text-slate-600 leading-relaxed">{c.body}</p>
              </div>
            ))}
          </div>
        </div>

        {/* Zero-Strings-Attached Claim Banner */}
        <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-3 flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="text-xs font-semibold text-emerald-950 flex items-center gap-1.5">
              <Sparkles className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
              {claimed ? 'Founding Community Supporter Stamp Active' : 'Holiday Community Pass + Founding Supporter Stamp'}
            </div>
            <p className="text-[11px] text-emerald-800">
              No credit card. No auto-renew trap. Just a permanent thank-you for being part of VEKLOM.
            </p>
          </div>
          <button
            type="button"
            onClick={handleClaim}
            disabled={claimed}
            className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-2 text-xs font-semibold ${
              claimed
                ? 'bg-emerald-700 text-white cursor-default'
                : 'bg-slate-900 text-white hover:bg-slate-800'
            }`}
          >
            {claimed ? <Check className="h-3.5 w-3.5" aria-hidden="true" /> : <Gift className="h-3.5 w-3.5" aria-hidden="true" />}
            {claimed ? 'Claimed On Us' : 'Claim Gift On Us'}
          </button>
        </div>

        {/* 3 Pre-Verified ActiveCore Sovereign Starter Packs */}
        <div className="space-y-2">
          <div className="text-xs font-semibold text-slate-900">
            3 Sovereign Starter Packs — Yours to Download &amp; Keep Forever
          </div>
          <div className="divide-y divide-slate-200 rounded-lg border border-slate-200 bg-white">
            {HOLIDAY_ACTIVECORE_GIFTS.map((gift) => (
              <div key={gift.id} className="flex flex-wrap items-center justify-between gap-2 p-3">
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-slate-900">{gift.title}</span>
                    <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-slate-700">
                      {gift.badge}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-600">{gift.subtitle}</p>
                </div>
                <button
                  type="button"
                  onClick={() => handleDownloadGift(gift)}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-medium text-slate-800 hover:bg-slate-100 shrink-0"
                >
                  {downloadedId === gift.id ? (
                    <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                  ) : (
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  {downloadedId === gift.id ? 'Saved' : gift.fileName}
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
