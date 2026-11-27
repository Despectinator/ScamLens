import React, { useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  BookmarkCheck,
  BookmarkPlus,
  Calendar,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  Flag,
  Globe,
  HelpCircle,
  History,
  Info,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { addToLocalWatchlist, isDomainInWatchlist } from '../services/threatIntel';
import { CompletedScan, RiskLevel } from '../types/scam';
import {
  formatDateTime,
  formatReportAsText,
  RISK_METADATA,
  SEVERITY_STYLES,
} from '../utils/reportFormatter';

interface AnalysisReportProps {
  scan: CompletedScan;
  isSaved: boolean;
  onSaveReport: (scan: CompletedScan) => void;
  onScanAnother: () => void;
  onViewHistory: () => void;
}

function getRiskIcon(level: RiskLevel) {
  switch (level) {
    case 'critical':
      return <AlertOctagon className="w-6 h-6 text-red-700" />;
    case 'high':
      return <ShieldAlert className="w-6 h-6 text-orange-700" />;
    case 'moderate':
      return <AlertTriangle className="w-6 h-6 text-amber-700" />;
    case 'low':
      return <ShieldCheck className="w-6 h-6 text-emerald-700" />;
    case 'inconclusive':
    default:
      return <HelpCircle className="w-6 h-6 text-slate-600" />;
  }
}

export const AnalysisReport: React.FC<AnalysisReportProps> = ({
  scan,
  isSaved,
  onSaveReport,
  onScanAnother,
  onViewHistory,
}) => {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const [flaggedDomains, setFlaggedDomains] = useState<Record<string, boolean>>({});

  const { analysis, urlDetails, extractedUrls } = scan;
  const meta = RISK_METADATA[analysis.riskLevel];

  const handleCopyReport = async () => {
    try {
      const reportText = formatReportAsText(scan);
      await navigator.clipboard.writeText(reportText);
      setCopied(true);
      setCopyError(false);
      window.setTimeout(() => setCopied(false), 2200);
    } catch {
      setCopyError(true);
    }
  };

  const handleFlagDomain = (hostname: string) => {
    addToLocalWatchlist(hostname, `Flagged from scan ${scan.id}`);
    setFlaggedDomains((prev) => ({ ...prev, [hostname]: true }));
  };

  return (
    <div className="space-y-6 animate-fadeIn">
      {/* Top Report Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
          <span className="font-mono font-medium px-2.5 py-1 rounded-md bg-white border border-slate-200 text-slate-700">
            {scan.id}
          </span>
          <span>•</span>
          <span>{formatDateTime(scan.createdAt)}</span>
          <span>•</span>
          <span className="capitalize font-medium text-slate-700">{scan.category} Scan</span>
          <span>•</span>
          <span>{scan.engine === 'gemini' ? 'Gemini AI' : 'Local Engine'}</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleCopyReport}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-xs font-medium text-slate-700 transition-colors"
          >
            {copied ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-600" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" />
                <span>{copyError ? 'Clipboard blocked' : 'Copy report'}</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => onSaveReport(scan)}
            disabled={isSaved}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
              isSaved
                ? 'border-emerald-200 bg-emerald-50 text-emerald-800 cursor-default'
                : 'border-slate-200 bg-white hover:bg-slate-50 text-slate-700'
            }`}
          >
            {isSaved ? (
              <>
                <BookmarkCheck className="w-3.5 h-3.5" />
                <span>Saved to History</span>
              </>
            ) : (
              <>
                <BookmarkPlus className="w-3.5 h-3.5" />
                <span>Save report</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={onViewHistory}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-xs font-medium text-slate-700 transition-colors"
          >
            <History className="w-3.5 h-3.5" />
            <span>View history</span>
          </button>

          <button
            type="button"
            onClick={onScanAnother}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium transition-colors"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Scan another</span>
          </button>
        </div>
      </div>

      {/* A. Risk Classification & B. Summary Card */}
      <section className={`rounded-2xl border p-6 ${meta.panelClass}`}>
        <div className="flex flex-col md:flex-row md:items-start justify-between gap-6">
          <div className="space-y-3 flex-1">
            <div className="inline-flex items-center gap-2.5">
              {getRiskIcon(analysis.riskLevel)}
              <div>
                <div className="flex items-center gap-2.5 flex-wrap">
                  <h2 className={`text-xl font-bold tracking-tight ${meta.textClass}`}>
                    {meta.label}
                  </h2>
                  <span
                    className={`text-xs font-semibold px-2.5 py-0.5 rounded-full border uppercase tracking-wide ${meta.badgeClass}`}
                  >
                    {analysis.riskLevel}
                  </span>
                </div>
                <p className="text-xs font-medium text-slate-600 mt-0.5">{meta.subtitle}</p>
              </div>
            </div>

            <p className="text-sm leading-relaxed text-slate-800">{analysis.summary}</p>
          </div>

          {/* Heuristic Score Visualization */}
          <div className="md:w-64 shrink-0 rounded-xl bg-white/90 border border-slate-200/80 p-4 space-y-2.5">
            <div className="flex items-baseline justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                Heuristic Indicator Index
              </span>
              <span className="text-lg font-bold font-mono text-slate-900">
                {analysis.riskScore}
                <span className="text-xs font-normal text-slate-400">/100</span>
              </span>
            </div>
            <div className="h-2 w-full rounded-full bg-slate-200 overflow-hidden">
              <div
                className={`h-full rounded-full transition-all duration-500 ${meta.barClass}`}
                style={{ width: `${analysis.riskScore}%` }}
              />
            </div>
            <p className="text-[11px] leading-snug text-slate-500">
              Visual communication aid based on detected cues—not a mathematical probability or
              proof of safety.
            </p>
          </div>
        </div>

        {/* Submitted Snippet Preview */}
        <div className="mt-5 pt-4 border-t border-slate-200/80">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1.5">
            Submitted Content
          </div>
          <div className="rounded-lg bg-white/85 border border-slate-200 px-3.5 py-2.5 text-xs font-mono text-slate-700 break-words">
            {scan.rawInput}
          </div>
        </div>
      </section>

      {/* Extracted Links & Live Threat Intelligence */}
      {extractedUrls && extractedUrls.length > 0 && (
        <section className="rounded-2xl border border-slate-200 bg-white p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Shield className="w-5 h-5 text-slate-700" />
              <h3 className="text-base font-semibold text-slate-900">
                Link & Real-Time Threat Intelligence ({extractedUrls.length})
              </h3>
            </div>
          </div>

          <div className="space-y-3">
            {extractedUrls.map((item) => {
              const itemMeta = RISK_METADATA[item.riskLevel];
              const alreadyFlagged =
                flaggedDomains[item.details.hostname] ||
                isDomainInWatchlist(item.details.hostname);

              return (
                <div
                  key={item.rawUrl}
                  className="rounded-xl border border-slate-200 bg-slate-50/60 p-4 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-xs font-mono font-semibold text-slate-900 break-all">
                        {item.details.hostname}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 truncate max-w-xl">
                        {item.rawUrl}
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      <span
                        className={`text-[11px] font-semibold px-2.5 py-0.5 rounded-full border ${itemMeta.badgeClass}`}
                      >
                        {itemMeta.label}
                      </span>

                      <button
                        type="button"
                        disabled={alreadyFlagged}
                        onClick={() => handleFlagDomain(item.details.hostname)}
                        className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border text-[11px] font-medium transition-colors ${
                          alreadyFlagged
                            ? 'border-red-200 bg-red-50 text-red-800 cursor-default'
                            : 'border-slate-200 bg-white hover:bg-slate-50 text-slate-700'
                        }`}
                      >
                        <Flag className="w-3 h-3" />
                        <span>{alreadyFlagged ? 'In Watchlist' : 'Flag to Watchlist'}</span>
                      </button>
                    </div>
                  </div>

                  {/* Live DNS + RDAP telemetry cards */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div className="rounded-lg border border-slate-200 bg-white p-3 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                          {item.dnsCheck.provider}
                        </span>
                        <span
                          className={`text-[10px] font-semibold px-2 py-0.5 rounded-full border ${
                            item.dnsCheck.status === 'blocked'
                              ? 'bg-red-50 text-red-800 border-red-200'
                              : item.dnsCheck.status === 'nxdomain'
                                ? 'bg-amber-50 text-amber-800 border-amber-200'
                                : 'bg-slate-100 text-slate-700 border-slate-200'
                          }`}
                        >
                          {item.dnsCheck.status.replace('_', ' ').toUpperCase()}
                        </span>
                      </div>
                      <p className="text-xs text-slate-600 leading-relaxed">
                        {item.dnsCheck.detail}
                      </p>
                    </div>

                    <div className="rounded-lg border border-slate-200 bg-white p-3 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                          <Calendar className="w-3 h-3" />
                          <span>RDAP Domain Registry</span>
                        </span>
                        {typeof item.rdapInfo.ageDays === 'number' && (
                          <span
                            className={`text-[10px] font-semibold px-2 py-0.5 rounded-full border ${
                              item.rdapInfo.ageDays < 30
                                ? 'bg-red-50 text-red-800 border-red-200'
                                : item.rdapInfo.ageDays < 90
                                  ? 'bg-amber-50 text-amber-800 border-amber-200'
                                  : 'bg-slate-100 text-slate-700 border-slate-200'
                            }`}
                          >
                            {item.rdapInfo.ageDays} DAYS OLD
                          </span>
                        )}
                      </div>
                      <p className="text-xs text-slate-600 leading-relaxed">
                        {item.rdapInfo.detail}
                      </p>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Optional URL Structural Breakdown */}
      {urlDetails && (
        <section className="rounded-2xl border border-slate-200 bg-white p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Globe className="w-5 h-5 text-slate-700" />
            <h3 className="text-base font-semibold text-slate-900">URL Structural Breakdown</h3>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {urlDetails.characteristics.map((item) => {
              const badgeColor =
                item.status === 'warning'
                  ? 'border-red-200 bg-red-50/70'
                  : item.status === 'caution'
                    ? 'border-amber-200 bg-amber-50/70'
                    : 'border-slate-200 bg-slate-50/70';
              return (
                <div key={item.label} className={`rounded-xl border p-3 ${badgeColor}`}>
                  <div className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">
                    {item.label}
                  </div>
                  <div className="text-sm font-mono font-medium text-slate-900 mt-1 break-all">
                    {item.value}
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* C. Warning Indicators */}
      <section className="rounded-2xl border border-slate-200 bg-white p-6 space-y-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-5 h-5 text-slate-700" />
            <h3 className="text-base font-semibold text-slate-900">
              Warning Indicators ({analysis.indicators.length})
            </h3>
          </div>
        </div>

        {analysis.indicators.length === 0 ? (
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-sm text-slate-600">
            No clear warning patterns were extracted from the submitted content. Remember that
            subtle or offline social engineering tactics may still exist outside this text.
          </div>
        ) : (
          <div className="space-y-3">
            {analysis.indicators.map((indicator, idx) => (
              <div
                key={`${indicator.title}-${idx}`}
                className="rounded-xl border border-slate-200 bg-slate-50/50 p-4 space-y-2.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ShieldAlert
                      className={`w-4 h-4 shrink-0 ${
                        indicator.severity === 'high'
                          ? 'text-red-600'
                          : indicator.severity === 'medium'
                            ? 'text-amber-600'
                            : 'text-slate-500'
                      }`}
                    />
                    <h4 className="text-sm font-semibold text-slate-900">{indicator.title}</h4>
                  </div>
                  <span
                    className={`text-[11px] font-semibold uppercase tracking-wide px-2 py-0.5 rounded-full border ${
                      SEVERITY_STYLES[indicator.severity]
                    }`}
                  >
                    {indicator.severity} severity
                  </span>
                </div>

                <div className="rounded-lg bg-white border border-slate-200 px-3 py-2 text-xs text-slate-700">
                  <span className="font-semibold text-slate-500 mr-1.5">Evidence:</span>
                  <span className="font-mono text-slate-900">"{indicator.evidence}"</span>
                </div>

                <p className="text-sm text-slate-600 leading-relaxed">{indicator.explanation}</p>
              </div>
            ))}
          </div>
        )}

        {analysis.positiveSignals.length > 0 && (
          <div className="pt-2">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-2">
              Neutral / Contextual Observations (Not proof of safety)
            </h4>
            <ul className="space-y-1.5">
              {analysis.positiveSignals.map((signal, idx) => (
                <li key={idx} className="flex items-start gap-2 text-xs text-slate-600">
                  <Info className="w-3.5 h-3.5 text-slate-400 shrink-0 mt-0.5" />
                  <span>{signal}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {/* D. Recommended Actions & E. What to Verify */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <section className="rounded-2xl border border-slate-200 bg-white p-6 space-y-3">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-5 h-5 text-emerald-700" />
            <h3 className="text-base font-semibold text-slate-900">Recommended Actions</h3>
          </div>
          <ul className="space-y-2.5">
            {analysis.recommendedActions.map((action, idx) => (
              <li key={idx} className="flex items-start gap-2.5 text-sm text-slate-700">
                <span className="w-5 h-5 rounded-full bg-slate-900 text-white text-xs font-semibold flex items-center justify-center shrink-0 mt-0.5">
                  {idx + 1}
                </span>
                <span className="leading-relaxed">{action}</span>
              </li>
            ))}
          </ul>
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white p-6 space-y-3">
          <div className="flex items-center gap-2">
            <Eye className="w-5 h-5 text-slate-700" />
            <h3 className="text-base font-semibold text-slate-900">What to Verify Independently</h3>
          </div>
          <ul className="space-y-2.5">
            {analysis.whatToVerify.map((item, idx) => (
              <li key={idx} className="flex items-start gap-2.5 text-sm text-slate-700">
                <span className="w-1.5 h-1.5 rounded-full bg-slate-400 shrink-0 mt-2" />
                <span className="leading-relaxed">{item}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>

      {/* F. Limitations */}
      <section className="rounded-2xl border border-slate-200 bg-slate-100/70 p-5 space-y-2.5">
        <div className="flex items-center gap-2">
          <Info className="w-4 h-4 text-slate-600" />
          <h3 className="text-sm font-semibold text-slate-800">Analysis Scope & Limitations</h3>
        </div>
        <ul className="space-y-1.5">
          {analysis.limitations.map((limitation, idx) => (
            <li key={idx} className="flex items-start gap-2 text-xs text-slate-600">
              <span className="text-slate-400 mt-0.5">•</span>
              <span>{limitation}</span>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
};