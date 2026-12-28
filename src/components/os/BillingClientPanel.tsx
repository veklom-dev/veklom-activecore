/**
 * Veklom ActiveCore — Pure Client Billing & Payments Console
 *
 * Strictly consumer/customer facing:
 * - Current Subscription & Plan Management (Free, Pro $29/mo, Enterprise BYOC)
 * - Live Open Balance & Settlement
 * - Prepaid Compute Credits Top-Up ($25 / $100 / $500) + Live Stripe Checkout when STRIPE_SECRET_KEY is configured
 * - Tokenized Payment Methods (Card / Bank ACH metadata only)
 * - Real Persisted SQLite Invoices & Downloadable Receipts
 * - Server-Enforced Monthly Spend Cap & Billing Email
 */

import { useEffect, useState, type FormEvent } from 'react';
import { CreditCard, Check, Download, Plus, Trash2, Wallet, Receipt, ExternalLink } from 'lucide-react';
import {
  v3Api,
  type BillingSummaryResponse,
  type ClientWorkspace,
  type InvoiceRecord,
} from '../../api/v3Client';
import type { ActiveWorkspace } from '../../models/activeFabricEngine';

interface BillingClientPanelProps {
  workspace: ClientWorkspace;
  billing: BillingSummaryResponse | null;
  onBillingUpdated: (summary: BillingSummaryResponse, updatedWorkspace?: ClientWorkspace) => void;
}

const CLIENT_PLANS: {
  id: ActiveWorkspace['planTier'];
  name: string;
  priceLabel: string;
  features: string;
}[] = [
  {
    id: 'free-claimable',
    name: 'Free Sandbox',
    priceLabel: '$0 / mo',
    features: 'Instant workspaces · Auto-hibernate · Pay-as-you-go compute',
  },
  {
    id: 'pro-scale',
    name: 'Pro / Scale',
    priceLabel: '$29 / mo',
    features: 'Unlimited seats · Dedicated compute bursts · $0 internal egress',
  },
  {
    id: 'enterprise-byoc',
    name: 'Enterprise BYOC',
    priceLabel: '$3,333 / mo',
    features: 'Private VPC peering · Customer KMS · Custom spend controls & audit logs',
  },
];

export function BillingClientPanel({
  workspace,
  billing,
  onBillingUpdated,
}: BillingClientPanelProps) {
  const [subTab, setSubTab] = useState<'overview' | 'methods' | 'invoices'>('overview');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [stripeCheckoutUrl, setStripeCheckoutUrl] = useState<string | null>(null);

  const [cardholderName, setCardholderName] = useState('');
  const [brand, setBrand] = useState('Visa');
  const [cardType, setCardType] = useState<'card' | 'ach'>('card');
  const [last4, setLast4] = useState('');
  const [expMonth, setExpMonth] = useState('12');
  const [expYear, setExpYear] = useState('2029');

  const [spendCapInput, setSpendCapInput] = useState(
    String(billing?.account.monthlySpendCapUsd ?? 500)
  );
  const [billingEmailInput, setBillingEmailInput] = useState(
    billing?.account.billingEmail ?? workspace.claimedEmail ?? ''
  );

  useEffect(() => {
    if (billing?.account) {
      setSpendCapInput(String(billing.account.monthlySpendCapUsd));
      setBillingEmailInput(billing.account.billingEmail);
    }
  }, [billing?.account.workspaceId, billing?.account.monthlySpendCapUsd, billing?.account.billingEmail]);

  function showNotice(msg: string) {
    setError(null);
    setNotice(msg);
  }

  function showError(err: unknown) {
    setNotice(null);
    setError(err instanceof Error ? err.message : String(err));
  }

  async function handleSubscribe(planTier: ActiveWorkspace['planTier']) {
    setBusy(true);
    try {
      const res = await v3Api.subscribePlan(workspace.id, planTier);
      onBillingUpdated(res.billing, res.workspace);
      showNotice(
        res.invoice
          ? `Switched to ${CLIENT_PLANS.find((p) => p.id === planTier)?.name}. Invoice ${res.invoice.invoiceNumber} (${res.invoice.status}).`
          : `Plan updated to ${CLIENT_PLANS.find((p) => p.id === planTier)?.name}.`
      );
    } catch (err) {
      showError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleTopUp(amountUsd: number) {
    setBusy(true);
    setStripeCheckoutUrl(null);
    try {
      if (billing?.stripeConfigured) {
        const session = await v3Api.createStripeCheckout(workspace.id, amountUsd);
        setStripeCheckoutUrl(session.checkoutUrl);
        showNotice(`Stripe Checkout session created for $${amountUsd.toFixed(2)}. Use the link below to complete payment.`);
      } else {
        const res = await v3Api.topUpCredits(workspace.id, amountUsd);
        onBillingUpdated(res.billing);
        showNotice(`Added $${amountUsd.toFixed(2)} in compute credits · Receipt ${res.invoice.invoiceNumber}.`);
      }
    } catch (err) {
      showError(err);
      if (billing && !billing.stripeConfigured && billing.paymentMethods.length === 0) {
        setSubTab('methods');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handlePayNow(invoiceId?: string, useCredits = false) {
    setBusy(true);
    try {
      const res = await v3Api.payBalanceOrInvoice(workspace.id, { invoiceId, useCredits });
      onBillingUpdated(res.billing);
      showNotice(`Payment confirmed: $${res.paidAmountUsd.toFixed(2)} settled.`);
    } catch (err) {
      showError(err);
      if (billing && billing.paymentMethods.length === 0 && !useCredits) {
        setSubTab('methods');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleAddPaymentMethod(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const digits = last4.replace(/\D/g, '').slice(-4);
    if (!cardholderName.trim() || cardholderName.trim().length < 2) {
      setError('Enter the cardholder or account holder name.');
      return;
    }
    if (digits.length !== 4) {
      setError('Enter the last 4 digits of your card or bank account.');
      return;
    }
    setBusy(true);
    try {
      const updated = await v3Api.addPaymentMethod(workspace.id, {
        type: cardType,
        brand: cardType === 'ach' ? 'ACH Bank' : brand,
        last4: digits,
        expMonth: Number(expMonth) || 12,
        expYear: Number(expYear) || 2029,
        cardholderName: cardholderName.trim(),
        setDefault: true,
      });
      onBillingUpdated(updated);
      setCardholderName('');
      setLast4('');
      showNotice(`Saved ${cardType === 'ach' ? 'ACH Bank' : brand} •••• ${digits} as your default payment method.`);
    } catch (err) {
      showError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleSetDefault(pmId: string) {
    setBusy(true);
    try {
      const updated = await v3Api.setDefaultPaymentMethod(workspace.id, pmId);
      onBillingUpdated(updated);
      showNotice('Default payment method updated.');
    } catch (err) {
      showError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleRemovePm(pmId: string) {
    setBusy(true);
    try {
      const updated = await v3Api.removePaymentMethod(workspace.id, pmId);
      onBillingUpdated(updated);
      showNotice('Payment method removed.');
    } catch (err) {
      showError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveSettings(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const updated = await v3Api.updateBillingSettings(workspace.id, {
        billingEmail: billingEmailInput.trim() || undefined,
        monthlySpendCapUsd: Number(spendCapInput) || 500,
      });
      onBillingUpdated(updated);
      showNotice('Billing email and enforced monthly spend cap saved.');
    } catch (err) {
      showError(err);
    } finally {
      setBusy(false);
    }
  }

  function downloadReceipt(inv: InvoiceRecord) {
    const lines = [
      'VEKLOM ACTIVECORE — PAYMENT RECEIPT',
      '===================================',
      `Invoice:     ${inv.invoiceNumber}`,
      `Workspace:   ${workspace.name} (${workspace.id})`,
      `Status:      ${inv.status.toUpperCase()}`,
      `Issued:      ${inv.createdAt}`,
      `Paid At:     ${inv.paidAt ?? 'Unpaid'}`,
      `Method:      ${inv.paymentMethodLabel ?? 'Not yet charged'}`,
      '',
      'Line Items:',
      ...inv.lineItems.map(
        (li) => `  - ${li.label} (${li.quantity} @ ${li.unitPrice}): $${li.amountUsd.toFixed(2)}`
      ),
      '',
      `TOTAL:       $${inv.amountUsd.toFixed(2)} USD`,
    ].join('\n');

    const blob = new Blob([lines], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${inv.invoiceNumber}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const account = billing?.account;
  const openBalance = billing?.openBalanceUsd ?? 0;
  const defaultPm = billing?.paymentMethods.find((p) => p.isDefault) ?? billing?.paymentMethods[0] ?? null;

  return (
    <div className="p-4 space-y-3 text-xs">
      {/* Top Sub-Navigation & Account Balance Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex rounded-md border border-slate-300 bg-slate-100 p-0.5 text-[11px]">
          <button
            type="button"
            onClick={() => setSubTab('overview')}
            className={`inline-flex items-center gap-1 rounded px-2.5 py-1 font-medium ${
              subTab === 'overview' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
            }`}
          >
            <Wallet className="h-3 w-3" aria-hidden="true" />
            Plans & Pay Now
          </button>
          <button
            type="button"
            onClick={() => setSubTab('methods')}
            className={`inline-flex items-center gap-1 rounded px-2.5 py-1 font-medium ${
              subTab === 'methods' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
            }`}
          >
            <CreditCard className="h-3 w-3" aria-hidden="true" />
            Payment Methods ({billing?.paymentMethods.length ?? 0})
          </button>
          <button
            type="button"
            onClick={() => setSubTab('invoices')}
            className={`inline-flex items-center gap-1 rounded px-2.5 py-1 font-medium ${
              subTab === 'invoices' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
            }`}
          >
            <Receipt className="h-3 w-3" aria-hidden="true" />
            Invoices ({billing?.invoices.length ?? 0})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <span className="rounded border border-slate-200 bg-slate-50 px-2 py-1 text-slate-700">
            Credits: <strong className="text-emerald-700">${(account?.creditBalanceUsd ?? 0).toFixed(2)}</strong>
          </span>
          <span className="rounded border border-slate-200 bg-slate-50 px-2 py-1 text-slate-700">
            Open Balance:{' '}
            <strong className={openBalance > 0 ? 'text-amber-700' : 'text-slate-900'}>
              ${openBalance.toFixed(2)}
            </strong>
          </span>
          {openBalance > 0 && (
            <button
              type="button"
              disabled={busy}
              onClick={() => handlePayNow(undefined, false)}
              className="rounded-md bg-blue-600 px-3 py-1 font-sans text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
            >
              Pay ${openBalance.toFixed(2)} Now
            </button>
          )}
        </div>
      </div>

      {notice && (
        <div className="rounded border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-[11px] text-emerald-900 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{notice}</span>
          </div>
          {stripeCheckoutUrl && (
            <a
              href={stripeCheckoutUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 rounded bg-blue-600 px-2.5 py-0.5 font-medium text-white hover:bg-blue-700"
            >
              Open Stripe Checkout
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </a>
          )}
        </div>
      )}
      {error && (
        <div role="alert" className="rounded border border-red-200 bg-red-50 px-3 py-1.5 text-[11px] text-red-800">
          {error}
        </div>
      )}

      {/* TAB 1: PLANS, CREDITS & SPEND CAP */}
      {subTab === 'overview' && (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-7 space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-900">Your Subscription Plan</span>
              <span className="font-mono text-[10px] text-slate-500">
                {billing?.stripeConfigured
                  ? 'Stripe Checkout Connected'
                  : 'Local Ledger (set STRIPE_SECRET_KEY in .env for Stripe Checkout)'}
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              {CLIENT_PLANS.map((plan) => {
                const isCurrent = workspace.planTier === plan.id;
                return (
                  <div
                    key={plan.id}
                    className={`flex flex-col justify-between rounded-md border p-2.5 ${
                      isCurrent ? 'border-blue-600 bg-blue-50/70' : 'border-slate-200 bg-white'
                    }`}
                  >
                    <div>
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-semibold text-slate-900">{plan.name}</span>
                        {isCurrent && (
                          <span className="rounded bg-blue-600 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-white">
                            Active
                          </span>
                        )}
                      </div>
                      <div className="mt-1 font-mono text-sm font-semibold text-slate-900">
                        {plan.priceLabel}
                      </div>
                      <p className="mt-1 text-[10px] leading-snug text-slate-600">{plan.features}</p>
                    </div>
                    <button
                      type="button"
                      disabled={busy || isCurrent}
                      onClick={() => handleSubscribe(plan.id)}
                      className={`mt-2.5 w-full rounded px-2 py-1 text-[11px] font-medium ${
                        isCurrent
                          ? 'border border-blue-200 bg-white text-blue-700 cursor-default'
                          : 'bg-slate-900 text-white hover:bg-slate-800 disabled:opacity-50'
                      }`}
                    >
                      {isCurrent ? 'Current Plan' : `Switch to ${plan.name.split(' ')[0]}`}
                    </button>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="md:col-span-5 rounded-md border border-slate-200 bg-slate-50/70 p-3 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-900">Buy Compute Credits</span>
              <span className="font-mono text-[10px] text-slate-500">
                {billing?.stripeConfigured
                  ? 'Stripe Checkout'
                  : defaultPm
                  ? `${defaultPm.brand} •••• ${defaultPm.last4}`
                  : 'No card saved yet'}
              </span>
            </div>
            <div className="grid grid-cols-3 gap-1.5">
              {[25, 100, 500].map((amt) => (
                <button
                  key={amt}
                  type="button"
                  disabled={busy}
                  onClick={() => handleTopUp(amt)}
                  className="rounded border border-slate-300 bg-white py-1.5 font-mono text-xs font-semibold text-slate-900 hover:border-blue-600 hover:bg-blue-50 disabled:opacity-50"
                >
                  +${amt}
                </button>
              ))}
            </div>

            <form onSubmit={handleSaveSettings} className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-200">
              <div>
                <label htmlFor="billing-email" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Billing Email
                </label>
                <input
                  id="billing-email"
                  type="email"
                  value={billingEmailInput}
                  onChange={(e) => setBillingEmailInput(e.target.value)}
                  placeholder="billing@company.com"
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-900"
                />
              </div>
              <div>
                <label htmlFor="billing-cap" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Monthly Spend Cap ($)
                </label>
                <div className="flex gap-1">
                  <input
                    id="billing-cap"
                    type="number"
                    min={1}
                    max={250000}
                    value={spendCapInput}
                    onChange={(e) => setSpendCapInput(e.target.value)}
                    className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] text-slate-900"
                  />
                  <button
                    type="submit"
                    disabled={busy}
                    className="rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
                  >
                    Save
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* TAB 2: PAYMENT METHODS */}
      {subTab === 'methods' && (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-6 space-y-2">
            <div className="font-semibold text-slate-900">Saved Payment Methods</div>
            {billing && billing.paymentMethods.length > 0 ? (
              <ul className="space-y-1.5">
                {billing.paymentMethods.map((pm) => (
                  <li
                    key={pm.id}
                    className="flex items-center justify-between rounded border border-slate-200 bg-white px-3 py-2"
                  >
                    <div>
                      <div className="font-medium text-slate-900">
                        {pm.brand} <span className="font-mono">•••• {pm.last4}</span>
                        {pm.isDefault && (
                          <span className="ml-2 rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-800">
                            Default
                          </span>
                        )}
                      </div>
                      <div className="text-[10px] text-slate-500">
                        {pm.cardholderName} · Exp {String(pm.expMonth).padStart(2, '0')}/{pm.expYear}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {!pm.isDefault && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handleSetDefault(pm.id)}
                          className="rounded border border-slate-300 px-2 py-0.5 text-[10px] font-medium text-slate-700 hover:bg-slate-50"
                        >
                          Make Default
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={busy}
                        aria-label={`Remove ${pm.brand} ending in ${pm.last4}`}
                        onClick={() => handleRemovePm(pm.id)}
                        className="rounded p-1 text-slate-400 hover:bg-red-50 hover:text-red-600"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <div className="rounded border border-dashed border-slate-300 bg-slate-50/70 p-4 text-center text-slate-500">
                No payment method on file. Add a card or bank account to pay invoices and buy compute credits.
              </div>
            )}
          </div>

          <form
            onSubmit={handleAddPaymentMethod}
            noValidate
            className="md:col-span-6 rounded-md border border-slate-200 bg-slate-50/70 p-3 space-y-2"
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-900">Add Payment Method</span>
              <span className="text-[10px] text-slate-500">Tokenized · Last 4 only</span>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="col-span-2">
                <label htmlFor="pm-holder" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Cardholder / Account Name
                </label>
                <input
                  id="pm-holder"
                  type="text"
                  value={cardholderName}
                  onChange={(e) => setCardholderName(e.target.value)}
                  placeholder="Jordan Lee"
                  className="w-full rounded border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900"
                />
              </div>
              <div>
                <label htmlFor="pm-type" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Method Type
                </label>
                <select
                  id="pm-type"
                  value={cardType}
                  onChange={(e) => setCardType(e.target.value as 'card' | 'ach')}
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
                >
                  <option value="card">Credit / Debit Card</option>
                  <option value="ach">US Bank ACH</option>
                </select>
              </div>
              <div>
                <label htmlFor="pm-brand" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Network
                </label>
                <select
                  id="pm-brand"
                  value={cardType === 'ach' ? 'ACH Bank' : brand}
                  disabled={cardType === 'ach'}
                  onChange={(e) => setBrand(e.target.value)}
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 disabled:bg-slate-100"
                >
                  <option value="Visa">Visa</option>
                  <option value="Mastercard">Mastercard</option>
                  <option value="Amex">Amex</option>
                  <option value="Discover">Discover</option>
                  {cardType === 'ach' && <option value="ACH Bank">ACH Bank</option>}
                </select>
              </div>
              <div>
                <label htmlFor="pm-last4" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Last 4 Digits
                </label>
                <input
                  id="pm-last4"
                  type="text"
                  maxLength={4}
                  value={last4}
                  onChange={(e) => setLast4(e.target.value.replace(/\D/g, '').slice(0, 4))}
                  placeholder="4242"
                  className="w-full rounded border border-slate-300 bg-white px-2.5 py-1 font-mono text-xs text-slate-900"
                />
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                <div>
                  <label htmlFor="pm-mo" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                    Exp Mo
                  </label>
                  <input
                    id="pm-mo"
                    type="number"
                    min={1}
                    max={12}
                    value={expMonth}
                    onChange={(e) => setExpMonth(e.target.value)}
                    className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900"
                  />
                </div>
                <div>
                  <label htmlFor="pm-yr" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                    Exp Yr
                  </label>
                  <input
                    id="pm-yr"
                    type="number"
                    min={2026}
                    max={2045}
                    value={expYear}
                    onChange={(e) => setExpYear(e.target.value)}
                    className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900"
                  />
                </div>
              </div>
            </div>
            <button
              type="submit"
              disabled={busy}
              className="inline-flex w-full items-center justify-center gap-1 rounded bg-blue-600 px-3 py-1.5 font-medium text-white hover:bg-blue-700 disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              Save Payment Method
            </button>
          </form>
        </div>
      )}

      {/* TAB 3: INVOICES & RECEIPTS */}
      {subTab === 'invoices' && (
        <div className="overflow-x-auto rounded border border-slate-200">
          <table className="w-full text-left text-[11px]">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
              <tr>
                <th className="px-3 py-1.5">Invoice #</th>
                <th className="px-2.5 py-1.5">Description</th>
                <th className="px-2.5 py-1.5">Method</th>
                <th className="px-2.5 py-1.5 text-right">Amount</th>
                <th className="px-2.5 py-1.5">Status</th>
                <th className="px-3 py-1.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {billing && billing.invoices.length > 0 ? (
                billing.invoices.map((inv) => (
                  <tr key={inv.id}>
                    <td className="px-3 py-1.5 font-mono font-medium text-slate-900">{inv.invoiceNumber}</td>
                    <td className="px-2.5 py-1.5 text-slate-700">{inv.description}</td>
                    <td className="px-2.5 py-1.5 font-mono text-slate-500">
                      {inv.paymentMethodLabel ?? 'Pending'}
                    </td>
                    <td className="px-2.5 py-1.5 text-right font-mono font-semibold tabular-nums text-slate-900">
                      ${inv.amountUsd.toFixed(2)}
                    </td>
                    <td className="px-2.5 py-1.5">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          inv.status === 'paid'
                            ? 'bg-emerald-50 text-emerald-700'
                            : 'bg-amber-50 text-amber-800'
                        }`}
                      >
                        {inv.status}
                      </span>
                    </td>
                    <td className="px-3 py-1.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {inv.status === 'open' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handlePayNow(inv.id, false)}
                            className="rounded bg-blue-600 px-2 py-0.5 text-[10px] font-medium text-white hover:bg-blue-700"
                          >
                            Pay Now
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => downloadReceipt(inv)}
                          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <Download className="h-3 w-3" aria-hidden="true" />
                          Receipt
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="px-3 py-4 text-center text-slate-500">
                    No invoices yet. Subscribe to a plan or purchase compute credits to generate a receipt.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
