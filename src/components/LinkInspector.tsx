import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertCircle,
  ArrowRight,
  Eraser,
  Link2,
  Loader2,
  ShieldAlert,
} from 'lucide-react';
import { EXAMPLE_URLS } from '../data/examples';
import { generateScanId } from '../services/historyStorage';
import { analyzeUrlComprehensive } from '../services/threatIntel';
import { CompletedScan, ExtractedUrlAnalysis } from '../types/scam';
import { RISK_METADATA } from '../utils/reportFormatter';

interface LinkInspectorProps {
  onScanComplete: (scan: CompletedScan) => void;
}

export const LinkInspector: React.FC<LinkInspectorProps> = ({ onScanComplete }) => {
  const [urlInput, setUrlInput] = useState('');
  const [liveChecksEnabled, setLiveChecksEnabled] = useState(false);
  const [isInspecting, setIsInspecting] = useState(false);
  const [livePreview, setLivePreview] = useState<ExtractedUrlAnalysis | null>(null);
  const [liveChecking, setLiveChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Real-time debounced URL pre-inspection as user types or pastes
  useEffect(() => {
    const trimmed = urlInput.trim();
    if (trimmed.length < 4 || !trimmed.includes('.')) {
      setLivePreview(null);
      setLiveChecking(false);
      return;
    }

    let cancelled = false;
    setLiveChecking(true);

    const timer = window.setTimeout(async () => {
      try {
        const outcome = await analyzeUrlComprehensive(trimmed, liveChecksEnabled);
        if (!cancelled) {
          setLivePreview(outcome.extracted);
          setLiveChecking(false);
        }
      } catch {
        if (!cancelled) {
          setLivePreview(null);
          setLiveChecking(false);
        }
      }
    }, 700);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [urlInput, liveChecksEnabled]);

  const handleInspect = async () => {
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setError('Please paste a URL to inspect.');
      return;
    }

    setError(null);
    setIsInspecting(true);

    try {
      const { extracted, analysis } = await analyzeUrlComprehensive(trimmed, liveChecksEnabled);

      const scan: CompletedScan = {
        id: generateScanId(),
        createdAt: new Date().toISOString(),
        category: 'link',
        inputPreview: extracted.details.hostname,
        rawInput: trimmed,
        engine: 'local',
        analysis,
        urlDetails: extracted.details,
        extractedUrls: [extracted],
      };

      onScanComplete(scan);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to parse the submitted URL.');
    } finally {
      setIsInspecting(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Safety notice */}
      <div className="flex items-start gap-2.5 px-3.5 py-2.5 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-600">
        <ShieldAlert className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
        <p>
          <strong>Safe inspection (never opens website):</strong> ScamLens analyses URL structure,
          typosquatting, your local watchlist, and optional domain-only DNS/RDAP intelligence
          without ever loading the target webpage.
        </p>
      </div>

      {/* Input */}
      <div>
        <label htmlFor="url-input" className="block text-sm font-medium text-slate-800 mb-2">
          Suspicious URL or web link
        </label>
        <div className="relative">
          <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none">
            <Link2 className="w-4 h-4 text-slate-400" />
          </div>
          <input
            id="url-input"
            type="text"
            value={urlInput}
            onChange={(e) => {
              setUrlInput(e.target.value);
              if (error) setError(null);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') handleInspect();
            }}
            disabled={isInspecting}
            placeholder="Paste a suspicious link (e.g. https://paypa1-verify.xyz/signin)..."
            className="w-full rounded-xl border border-slate-300 bg-white pl-10 pr-4 py-3 text-sm font-mono text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
          />
        </div>
      </div>

      {/* Real-time live URL triage bar */}
      {(liveChecking || livePreview) && !isInspecting && (
        <div className="rounded-xl border border-slate-200 bg-slate-50/90 px-4 py-3 space-y-2 animate-fadeIn">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-800">
              <Activity className="w-3.5 h-3.5 text-slate-600" />
              <span>Real-Time Link Triage</span>
            </div>

            {liveChecking ? (
              <span className="inline-flex items-center gap-1.5 text-xs text-slate-500">
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span>Checking local signals...</span>
              </span>
            ) : (
              livePreview && (
                <span
                  className={`text-[11px] font-semibold px-2 py-0.5 rounded-full border ${
                    RISK_METADATA[livePreview.riskLevel].badgeClass
                  }`}
                >
                  {RISK_METADATA[livePreview.riskLevel].label} Â·{' '}
                  {livePreview.indicators.length} indicator
                  {livePreview.indicators.length === 1 ? '' : 's'}
                </span>
              )
            )}
          </div>

          {livePreview && (
            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <span className="px-2 py-0.5 rounded bg-white border border-slate-200 font-mono text-slate-800">
                Host: {livePreview.details.hostname}
              </span>

              {livePreview.lookalike.matchType &&
                livePreview.lookalike.matchType !== 'exact_official' && (
                  <span className="px-2 py-0.5 rounded bg-orange-50 border border-orange-200 font-medium text-orange-800">
                    Mimics {livePreview.lookalike.matchedBrand}
                  </span>
                )}

              {livePreview.inLocalWatchlist && (
                <span className="px-2 py-0.5 rounded bg-red-50 border border-red-200 font-medium text-red-800">
                  Flagged in Watchlist
                </span>
              )}

              {livePreview.dnsCheck.status === 'blocked' && (
                <span className="px-2 py-0.5 rounded bg-red-50 border border-red-200 font-medium text-red-800">
                  Cloudflare 1.1.1.2 Blocked
                </span>
              )}
              {livePreview.dnsCheck.status === 'nxdomain' && (
                <span className="px-2 py-0.5 rounded bg-amber-50 border border-amber-200 font-medium text-amber-800">
                  DNS: Non-existent domain
                </span>
              )}
              {livePreview.dnsCheck.status === 'not_listed' && (
                <span className="px-2 py-0.5 rounded bg-white border border-slate-200 text-slate-600">
                  DNS: Not on Cloudflare 1.1.1.2 blocklist
                </span>
              )}

              {livePreview.rdapInfo.status === 'found' &&
                typeof livePreview.rdapInfo.ageDays === 'number' && (
                  <span
                    className={`px-2 py-0.5 rounded border ${
                      livePreview.rdapInfo.ageDays < 30
                        ? 'bg-red-50 border-red-200 text-red-800 font-medium'
                        : livePreview.rdapInfo.ageDays < 90
                          ? 'bg-amber-50 border-amber-200 text-amber-800 font-medium'
                          : 'bg-white border-slate-200 text-slate-600'
                    }`}
                  >
                    Domain age: {livePreview.rdapInfo.ageDays}d
                  </span>
                )}
            </div>
          )}
        </div>
      )}

      {/* Live checks toggle */}
      <label className="flex items-start gap-2.5 text-xs text-slate-600 cursor-pointer select-none">
        <input
          type="checkbox"
          checked={liveChecksEnabled}
          onChange={(e) => setLiveChecksEnabled(e.target.checked)}
          className="mt-0.5 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
        />
        <span>
          <strong className="font-medium text-slate-800">
            Opt in to live domain intelligence (Cloudflare Security DNS + RDAP registration age)
          </strong>{' '}
           Off by default. Queries only the hostname; providers may receive normal connection metadata such as your IP address. Never visits the webpage.
        </span>
      </label>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 px-3.5 py-3 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800"
        >
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <p>{error}</p>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <span className="text-xs text-slate-500">
          Checks typosquatting, DNS blocklist, domain age, IP hosts, shorteners, @ tricks, & files.
        </span>

        <div className="flex items-center gap-2.5 ml-auto">
          <button
            type="button"
            onClick={() => {
              setUrlInput('');
              setLivePreview(null);
              setError(null);
            }}
            disabled={isInspecting || urlInput.length === 0}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-lg border border-slate-200 bg-white text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
          >
            <Eraser className="w-4 h-4" />
            <span>Clear</span>
          </button>

          <button
            type="button"
            onClick={handleInspect}
            disabled={isInspecting}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-sm font-medium shadow-sm disabled:opacity-70 transition-colors"
          >
            {isInspecting ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Inspecting...</span>
              </>
            ) : (
              <>
                <span>Inspect Link</span>
                <ArrowRight className="w-4 h-4" />
              </>
            )}
          </button>
        </div>
      </div>

      {/* Example URLs */}
      <div className="pt-4 border-t border-slate-200">
        <span className="block text-xs font-semibold uppercase tracking-wider text-slate-500 mb-3">
          Sample URLs to test (illustrative examples)
        </span>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          {EXAMPLE_URLS.map((ex) => (
            <button
              key={ex.id}
              type="button"
              onClick={() => {
                setUrlInput(ex.url);
                setError(null);
              }}
              className="text-left p-3 rounded-xl border border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50 transition-colors"
            >
              <div className="text-xs font-semibold text-slate-900 mb-1">{ex.label}</div>
              <div className="text-xs font-mono text-slate-500 truncate">{ex.url}</div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
};
