import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertCircle,
  ArrowRight,
  Eraser,
  Globe,
  Loader2,
  MessageSquareWarning,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { EXAMPLE_MESSAGES } from '../data/examples';
import { isGeminiConfigured } from '../services/geminiService';
import { generateScanId } from '../services/historyStorage';
import { analyzeMessageLocally } from '../services/localAnalyzer';
import {
  analyzeUrlComprehensive,
  extractUrlsFromText,
  mergeMessageWithUrlAnalyses,
} from '../services/threatIntel';
import { CompletedScan, ExtractedUrlAnalysis } from '../types/scam';
import { RISK_METADATA } from '../utils/reportFormatter';

interface MessageScannerProps {
  onScanComplete: (scan: CompletedScan) => void;
  initialText?: string;
}

const ANALYSIS_STEPS = [
  'Reading phrasing, urgency, and payment cues...',
  'Inspecting embedded links & optional threat intelligence...',
  'Compiling structured safety report...',
];

export const MessageScanner: React.FC<MessageScannerProps> = ({
  onScanComplete,
  initialText = '',
}) => {
  const [text, setText] = useState(initialText);
  const [liveChecksEnabled, setLiveChecksEnabled] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [stepIndex, setStepIndex] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [fallbackNotice, setFallbackNotice] = useState<string | null>(null);

  // Real-time preview state
  const [liveUrlPreviews, setLiveUrlPreviews] = useState<ExtractedUrlAnalysis[]>([]);
  const [liveCheckingUrls, setLiveCheckingUrls] = useState(false);

  const geminiReady = isGeminiConfigured();

  const extractedUrlStrings = useMemo(() => extractUrlsFromText(text), [text]);

  const realtimeLocalPreview = useMemo(() => {
    const trimmed = text.trim();
    if (trimmed.length < 15) return null;
    return analyzeMessageLocally(trimmed);
  }, [text]);

  // Real-time debounced inspection of any URLs inside the typed/pasted message
  useEffect(() => {
    if (extractedUrlStrings.length === 0) {
      setLiveUrlPreviews([]);
      setLiveCheckingUrls(false);
      return;
    }

    let cancelled = false;
    setLiveCheckingUrls(true);

    const timer = window.setTimeout(async () => {
      const results: ExtractedUrlAnalysis[] = [];
      for (const rawUrl of extractedUrlStrings) {
        try {
          const outcome = await analyzeUrlComprehensive(rawUrl, liveChecksEnabled);
          results.push(outcome.extracted);
        } catch {
          // Ignore unparseable fragment in live preview
        }
      }
      if (!cancelled) {
        setLiveUrlPreviews(results);
        setLiveCheckingUrls(false);
      }
    }, 700);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [extractedUrlStrings, liveChecksEnabled]);

  const handleSelectExample = (exampleText: string) => {
    setText(exampleText);
    setError(null);
    setFallbackNotice(null);
  };

  const handleClear = () => {
    setText('');
    setError(null);
    setFallbackNotice(null);
    setLiveUrlPreviews([]);
  };

  const handleAnalyse = async () => {
    const trimmed = text.trim();
    if (!trimmed) {
      setError('Please paste a message or select one of the example threats below before analysing.');
      return;
    }

    setError(null);
    setFallbackNotice(null);
    setIsAnalyzing(true);
    setStepIndex(0);

    const stepTimer1 = window.setTimeout(() => setStepIndex(1), 300);
    const stepTimer2 = window.setTimeout(() => setStepIndex(2), 700);

    try {
      const baseAnalysis = analyzeMessageLocally(trimmed);
      const engine: 'local' = 'local';
      const urlPromise = Promise.all(
        extractedUrlStrings.map(async (u) => {
          try {
            const res = await analyzeUrlComprehensive(u, liveChecksEnabled);
            return res.extracted;
          } catch {
            return null;
          }
        })
      );

      const resolvedUrls = (await urlPromise).filter(
        (u): u is ExtractedUrlAnalysis => u !== null
      );

      const finalAnalysis = mergeMessageWithUrlAnalyses(baseAnalysis, resolvedUrls);

      const scan: CompletedScan = {
        id: generateScanId(),
        createdAt: new Date().toISOString(),
        category: 'message',
        inputPreview: trimmed.length > 110 ? `${trimmed.slice(0, 107)}...` : trimmed,
        rawInput: trimmed,
        engine,
        analysis: finalAnalysis,
        extractedUrls: resolvedUrls.length > 0 ? resolvedUrls : undefined,
      };

      onScanComplete(scan);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to complete the scan. Please review your input and try again.'
      );
    } finally {
      window.clearTimeout(stepTimer1);
      window.clearTimeout(stepTimer2);
      setIsAnalyzing(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Privacy reminder */}
      <div className="flex items-start gap-2.5 px-3.5 py-2.5 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-600">
        <ShieldAlert className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
        <p>
          Never paste your passwords, OTPs, full bank account numbers, or card details. Embedded
          links are extracted safely and never opened.
        </p>
      </div>

      {/* Textarea */}
      <div>
        <div className="flex items-center justify-between mb-2">
          <label htmlFor="message-input" className="text-sm font-medium text-slate-800">
            Message or payment request content
          </label>
          <span className="text-xs font-mono text-slate-500">{text.length} characters</span>
        </div>
        <textarea
          id="message-input"
          rows={6}
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            if (error) setError(null);
          }}
          disabled={isAnalyzing}
          placeholder="Paste a suspicious WhatsApp message, SMS, email or payment request here..."
          className="w-full rounded-xl border border-slate-300 bg-white px-4 py-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10 transition-shadow resize-y disabled:bg-slate-50 disabled:text-slate-500"
        />
      </div>

      {/* Real-Time Threat Signal Monitor (live as user types/pastes) */}
      {(realtimeLocalPreview || extractedUrlStrings.length > 0) && !isAnalyzing && (
        <div className="rounded-xl border border-slate-200 bg-slate-50/90 px-4 py-3 space-y-2.5 animate-fadeIn">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-800">
              <Activity className="w-3.5 h-3.5 text-slate-600" />
              <span>Real-Time Signal Monitor</span>
            </div>

            {realtimeLocalPreview && (
              <span
                className={`text-[11px] font-semibold px-2 py-0.5 rounded-full border ${
                  RISK_METADATA[realtimeLocalPreview.riskLevel].badgeClass
                }`}
              >
                {RISK_METADATA[realtimeLocalPreview.riskLevel].label} Â·{' '}
                {realtimeLocalPreview.indicators.length} text signal
                {realtimeLocalPreview.indicators.length === 1 ? '' : 's'}
              </span>
            )}
          </div>

          {/* Live Text Cue Tags */}
          {realtimeLocalPreview && realtimeLocalPreview.indicators.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {realtimeLocalPreview.indicators.slice(0, 4).map((ind, idx) => (
                <span
                  key={idx}
                  className="text-[11px] px-2 py-0.5 rounded-md bg-white border border-slate-200 text-slate-700"
                >
                  {ind.title}
                </span>
              ))}
            </div>
          )}

          {/* Live Extracted URLs Preview */}
          {extractedUrlStrings.length > 0 && (
            <div className="pt-1.5 border-t border-slate-200/80 space-y-1.5">
              <div className="flex items-center justify-between text-[11px] text-slate-600">
                <span className="font-medium flex items-center gap-1.5">
                  <Globe className="w-3.5 h-3.5 text-slate-500" />
                  <span>
                    {extractedUrlStrings.length} embedded link
                    {extractedUrlStrings.length === 1 ? '' : 's'} detected
                  </span>
                </span>
                {liveCheckingUrls && (
                  <span className="inline-flex items-center gap-1 text-slate-500">
                    <Loader2 className="w-3 h-3 animate-spin" />
                    <span>Checking local signals...</span>
                  </span>
                )}
              </div>

              {liveUrlPreviews.map((urlItem) => {
                const urlMeta = RISK_METADATA[urlItem.riskLevel];
                return (
                  <div
                    key={urlItem.rawUrl}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-white border border-slate-200 px-2.5 py-1.5 text-xs"
                  >
                    <span className="font-mono text-slate-800 truncate max-w-[260px] sm:max-w-sm">
                      {urlItem.details.hostname}
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {urlItem.dnsCheck.status === 'blocked' && (
                        <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-red-50 text-red-800 border border-red-200">
                          DNS Blocklist Hit
                        </span>
                      )}
                      {urlItem.inLocalWatchlist && (
                        <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-red-50 text-red-800 border border-red-200">
                          In Watchlist
                        </span>
                      )}
                      {urlItem.lookalike.matchType &&
                        urlItem.lookalike.matchType !== 'exact_official' && (
                          <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-orange-50 text-orange-800 border border-orange-200">
                            Mimics {urlItem.lookalike.matchedBrand}
                          </span>
                        )}
                      {typeof urlItem.rdapInfo.ageDays === 'number' &&
                        urlItem.rdapInfo.ageDays < 30 && (
                          <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-200">
                            {urlItem.rdapInfo.ageDays}d old domain
                          </span>
                        )}
                      <span
                        className={`text-[10px] font-semibold px-1.5 py-0.5 rounded border ${urlMeta.badgeClass}`}
                      >
                        {urlMeta.label}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Live Domain Threat Intel Toggle */}
      <label className="flex items-start gap-2.5 text-xs text-slate-600 cursor-pointer select-none">
        <input
          type="checkbox"
          checked={liveChecksEnabled}
          onChange={(e) => setLiveChecksEnabled(e.target.checked)}
          className="mt-0.5 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
        />
        <span>
          <strong className="font-medium text-slate-800">
            Opt in to live domain intelligence (Cloudflare 1.1.1.2 Security DNS + RDAP age)
          </strong>{' '}
          for links found in messages. Off by default. If enabled, only hostnames are queried; the
          providers may receive normal connection metadata such as your IP address. Target websites
          are never visited.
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

      {fallbackNotice && (
        <div className="flex items-start gap-2.5 px-3.5 py-2.5 rounded-lg bg-amber-50 border border-amber-200 text-xs text-amber-800">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <p>{fallbackNotice}</p>
        </div>
      )}

      {/* Action Buttons */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs text-slate-500">
          <Sparkles className="w-3.5 h-3.5 text-slate-400" />
          <span>
            Engine:{' '}
            <strong className="font-medium text-slate-700">
              {geminiReady ? 'Gemini AI + URL Threat Intel' : 'Local Engine + URL Threat Intel'}
            </strong>
          </span>
        </div>

        <div className="flex items-center gap-2.5 ml-auto">
          <button
            type="button"
            onClick={handleClear}
            disabled={isAnalyzing || text.length === 0}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-lg border border-slate-200 bg-white text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
          >
            <Eraser className="w-4 h-4" />
            <span>Clear</span>
          </button>

          <button
            type="button"
            onClick={handleAnalyse}
            disabled={isAnalyzing}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-sm font-medium shadow-sm disabled:opacity-70 disabled:cursor-wait transition-colors"
          >
            {isAnalyzing ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Analysing...</span>
              </>
            ) : (
              <>
                <span>Analyse</span>
                <ArrowRight className="w-4 h-4" />
              </>
            )}
          </button>
        </div>
      </div>

      {/* Loading Step Animation */}
      {isAnalyzing && (
        <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3.5 space-y-2 animate-fadeIn">
          <div className="flex items-center justify-between text-xs font-medium text-slate-700">
            <span>{ANALYSIS_STEPS[stepIndex]}</span>
            <span className="font-mono text-slate-500">{stepIndex + 1} / 3</span>
          </div>
          <div className="h-1.5 w-full bg-slate-200 rounded-full overflow-hidden">
            <div
              className="h-full bg-slate-900 transition-all duration-300 rounded-full"
              style={{ width: `${((stepIndex + 1) / 3) * 100}%` }}
            />
          </div>
        </div>
      )}

      {/* Example Messages */}
      <div className="pt-4 border-t border-slate-200">
        <div className="flex items-center gap-2 mb-3">
          <MessageSquareWarning className="w-4 h-4 text-slate-500" />
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
            Try an example threat (sample data)
          </span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          {EXAMPLE_MESSAGES.map((example) => {
            const isSelected = text.trim() === example.text;
            return (
              <button
                key={example.id}
                type="button"
                disabled={isAnalyzing}
                onClick={() => handleSelectExample(example.text)}
                className={`text-left p-3 rounded-xl border transition-all ${
                  isSelected
                    ? 'border-slate-900 bg-slate-50 ring-1 ring-slate-900'
                    : 'border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50/70'
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="text-xs font-semibold text-slate-900">{example.label}</span>
                  <span className="text-[11px] font-medium px-2 py-0.5 rounded-full bg-slate-100 text-slate-600">
                    {example.tag}
                  </span>
                </div>
                <p className="text-xs text-slate-600 line-clamp-2">{example.text}</p>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
};
