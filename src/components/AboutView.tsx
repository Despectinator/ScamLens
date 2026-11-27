import React from 'react';
import { Cpu, EyeOff, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import { isGeminiConfigured } from '../services/geminiService';

export const AboutView: React.FC = () => {
  const geminiReady = isGeminiConfigured();

  return (
    <div className="space-y-8 max-w-4xl animate-fadeIn">
      <div className="space-y-2">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">
          About ScamLens & Privacy
        </h1>
        <p className="text-sm text-slate-600 leading-relaxed">
          ScamLens is a digital safety assistant designed to help ordinary people pause, spot
          warning signs, and verify suspicious messages, links, and payment requests before acting.
        </p>
      </div>

      {/* How It Works */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-2xl border border-slate-200 bg-white p-5 space-y-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Cpu className="w-4 h-4 text-slate-700" />
            <span>Multi-Layer Real-Time Analysis</span>
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            {geminiReady
              ? 'ScamLens combines Gemini AI message/screenshot inspection with real-time URL extraction, typosquatting detection, your local Threat Watchlist, and optional domain-only Cloudflare Security DNS (1.1.1.2) + RDAP age lookups.'
              : 'ScamLens runs a deterministic local engine for messages alongside real-time URL extraction, typosquatting detection, your local Threat Watchlist, and optional domain-only Cloudflare Security DNS (1.1.1.2) + RDAP age lookups.'}
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-5 space-y-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Lock className="w-4 h-4 text-slate-700" />
            <span>Local-First History & Watchlist</span>
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Your saved scan history and custom Threat Watchlist are stored exclusively inside your
            browser’s <code className="font-mono text-slate-800">localStorage</code>. ScamLens never
            automatically uploads your history or contacts alleged scammers.
          </p>
        </div>
      </div>

      {/* Privacy Statement */}
      <section className="rounded-2xl border border-slate-200 bg-white p-6 space-y-4">
        <div className="flex items-center gap-2">
          <EyeOff className="w-5 h-5 text-slate-700" />
          <h2 className="text-base font-semibold text-slate-900">Privacy & Data Handling</h2>
        </div>

        <div className="space-y-3 text-sm text-slate-600 leading-relaxed">
          <p>
            <strong>External AI Processing Disclosure:</strong>{' '}
            {geminiReady
              ? 'Because Gemini AI is enabled in this environment, message text and uploaded screenshots you explicitly submit for analysis are sent to Google’s Gemini API for processing.'
              : 'Gemini is not connected in this browser-only version. Message and link analysis runs locally; screenshot files can be previewed but are not analyzed.'}
          </p>
          <p>
            <strong>Live Domain Intelligence Disclosure:</strong> Live domain checks are off by
            default. If you opt in, ScamLens queries only extracted hostnames against{' '}
            <code className="font-mono text-slate-800">security.cloudflare-dns.com</code> (1.1.1.2
            malware/phishing DNS filter) and <code className="font-mono text-slate-800">rdap.org</code>{' '}
            (public domain registration age). Full message text and query parameters are never sent
            to those services, and target websites are never opened. As with any network request,
            the providers may receive your IP address and ordinary connection metadata.
          </p>
          <p>
            <strong>Do not submit sensitive credentials:</strong> Never enter or upload passwords,
            one-time passcodes (OTPs), full bank account numbers, payment card CVVs, or unredacted
            CNIC / national ID images. Always redact personal details before uploading screenshots.
          </p>
        </div>
      </section>

      {/* Safety Boundaries & Guarantees */}
      <section className="rounded-2xl border border-amber-200 bg-amber-50/60 p-6 space-y-3">
        <div className="flex items-center gap-2">
          <ShieldAlert className="w-5 h-5 text-amber-800" />
          <h2 className="text-base font-semibold text-amber-950">Important Safety Boundaries</h2>
        </div>
        <ul className="space-y-2 text-sm text-amber-950/90">
          <li className="flex items-start gap-2">
            <ShieldCheck className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
            <span>
              <strong>No guarantee of protection:</strong> ScamLens is an analytical aid. No
              automated tool or DNS blocklist catches every newly launched phishing page or social
              engineering tactic.
            </span>
          </li>
          <li className="flex items-start gap-2">
            <ShieldCheck className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
            <span>
              <strong>Low-risk or unlisted results never prove safety:</strong> A domain that is not
              yet on Cloudflare 1.1.1.2 or returns fewer warning indicators can still be fraudulent.
            </span>
          </li>
          <li className="flex items-start gap-2">
            <ShieldCheck className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
            <span>
              <strong>Links are never visited automatically:</strong> ScamLens never loads HTML or
              executes scripts from submitted URLs. HTTPS (the padlock icon) alone never proves a
              website is trustworthy.
            </span>
          </li>
        </ul>
      </section>
    </div>
  );
};
