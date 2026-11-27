import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Search,
  XCircle,
} from 'lucide-react';
import { SCAM_LIBRARY_ITEMS } from '../data/examples';

interface ScamLibraryViewProps {
  onTestSnippetInScanner: (snippet: string) => void;
}

export const ScamLibraryView: React.FC<ScamLibraryViewProps> = ({ onTestSnippetInScanner }) => {
  const [search, setSearch] = useState('');
  const [expandedId, setExpandedId] = useState<string>(SCAM_LIBRARY_ITEMS[0].id);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return SCAM_LIBRARY_ITEMS;
    return SCAM_LIBRARY_ITEMS.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.categoryTag.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q) ||
        item.howItWorks.toLowerCase().includes(q)
    );
  }, [search]);

  return (
    <div className="space-y-6 animate-fadeIn">
      <div className="space-y-2">
        <div className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-500">
          <BookOpen className="w-4 h-4" />
          <span>Fraud Education Reference</span>
        </div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Scam Library</h1>
        <p className="text-sm text-slate-600 max-w-2xl">
          Learn how common digital scams work, which warning signs give them away, and practical
          steps to protect yourself and your family.
        </p>
      </div>

      {/* Search */}
      <div className="relative">
        <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter scam types (e.g. bank, OTP, job, delivery, screenshot)..."
          className="w-full rounded-xl border border-slate-200 bg-white pl-10 pr-4 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
        />
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center">
          <p className="text-sm font-medium text-slate-800">No matching scam categories found</p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((item) => {
            const isExpanded = expandedId === item.id;
            return (
              <div
                key={item.id}
                className="rounded-2xl border border-slate-200 bg-white overflow-hidden transition-shadow"
              >
                <button
                  type="button"
                  onClick={() => setExpandedId(isExpanded ? '' : item.id)}
                  className="w-full text-left px-5 py-4 flex items-center justify-between gap-4 hover:bg-slate-50/70 transition-colors"
                  aria-expanded={isExpanded}
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-base font-semibold text-slate-900">{item.title}</h2>
                      <span className="text-[11px] font-medium px-2.5 py-0.5 rounded-full bg-slate-100 text-slate-600">
                        {item.categoryTag}
                      </span>
                    </div>
                    <p className="text-xs sm:text-sm text-slate-600">{item.summary}</p>
                  </div>
                  {isExpanded ? (
                    <ChevronUp className="w-5 h-5 text-slate-400 shrink-0" />
                  ) : (
                    <ChevronDown className="w-5 h-5 text-slate-400 shrink-0" />
                  )}
                </button>

                {isExpanded && (
                  <div className="px-5 pb-5 pt-2 border-t border-slate-100 space-y-5 animate-fadeIn">
                    <div>
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-1.5">
                        How It Works
                      </h3>
                      <p className="text-sm text-slate-700 leading-relaxed">{item.howItWorks}</p>
                    </div>

                    <div className="rounded-xl bg-slate-50 border border-slate-200 p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="space-y-1">
                        <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                          Illustrative Example
                        </span>
                        <p className="text-xs font-mono text-slate-800">"{item.sampleSnippet}"</p>
                      </div>
                      <button
                        type="button"
                        onClick={() => onTestSnippetInScanner(item.sampleSnippet)}
                        className="shrink-0 px-3 py-1.5 rounded-lg bg-white border border-slate-300 hover:bg-slate-100 text-xs font-medium text-slate-800 transition-colors"
                      >
                        Test in Scanner
                      </button>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                      <div className="rounded-xl border border-amber-200/80 bg-amber-50/40 p-4 space-y-2">
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-900">
                          <AlertTriangle className="w-4 h-4 text-amber-700" />
                          <span>Common Warning Signs</span>
                        </div>
                        <ul className="space-y-1.5">
                          {item.warningSigns.map((sign, i) => (
                            <li key={i} className="text-xs text-slate-700 flex items-start gap-1.5">
                              <span className="text-amber-600 mt-0.5">•</span>
                              <span>{sign}</span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      <div className="rounded-xl border border-emerald-200/80 bg-emerald-50/40 p-4 space-y-2">
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-900">
                          <CheckCircle2 className="w-4 h-4 text-emerald-700" />
                          <span>What to Do</span>
                        </div>
                        <ul className="space-y-1.5">
                          {item.whatToDo.map((step, i) => (
                            <li key={i} className="text-xs text-slate-700 flex items-start gap-1.5">
                              <span className="text-emerald-600 mt-0.5">•</span>
                              <span>{step}</span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      <div className="rounded-xl border border-red-200/80 bg-red-50/40 p-4 space-y-2">
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-red-900">
                          <XCircle className="w-4 h-4 text-red-700" />
                          <span>What Not to Do</span>
                        </div>
                        <ul className="space-y-1.5">
                          {item.whatNotToDo.map((dont, i) => (
                            <li key={i} className="text-xs text-slate-700 flex items-start gap-1.5">
                              <span className="text-red-600 mt-0.5">•</span>
                              <span>{dont}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};