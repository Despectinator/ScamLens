import React, { useMemo, useState } from 'react';
import {
  Clock,
  ExternalLink,
  Flag,
  Image as ImageIcon,
  Link2,
  MessageSquareText,
  Plus,
  Search,
  Trash2,
} from 'lucide-react';
import { searchScanHistory } from '../services/historyStorage';
import {
  addToLocalWatchlist,
  getLocalWatchlist,
  removeFromLocalWatchlist,
} from '../services/threatIntel';
import { ScanCategory, ScanHistoryEntry, WatchlistEntry } from '../types/scam';
import { formatDateTime, RISK_METADATA } from '../utils/reportFormatter';

interface HistoryViewProps {
  entries: ScanHistoryEntry[];
  onViewEntry: (entry: ScanHistoryEntry) => void;
  onDeleteEntry: (id: string) => void;
  onClearAll: () => void;
  onStartScan: () => void;
}

function getCategoryIcon(category: ScanCategory) {
  switch (category) {
    case 'link':
      return <Link2 className="w-3.5 h-3.5" />;
    case 'screenshot':
      return <ImageIcon className="w-3.5 h-3.5" />;
    case 'message':
    default:
      return <MessageSquareText className="w-3.5 h-3.5" />;
  }
}

export const HistoryView: React.FC<HistoryViewProps> = ({
  entries,
  onViewEntry,
  onDeleteEntry,
  onClearAll,
  onStartScan,
}) => {
  const [subTab, setSubTab] = useState<'history' | 'watchlist'>('history');
  const [query, setQuery] = useState('');
  const [confirmClear, setConfirmClear] = useState(false);

  const [watchlist, setWatchlist] = useState<WatchlistEntry[]>(() => getLocalWatchlist());
  const [newDomain, setNewDomain] = useState('');
  const [newNote, setNewNote] = useState('');
  const [watchlistError, setWatchlistError] = useState<string | null>(null);

  const filtered = useMemo(() => searchScanHistory(entries, query), [entries, query]);

  const handleAddWatchlistDomain = (e: React.FormEvent) => {
    e.preventDefault();
    const input = newDomain.trim();
    let cleaned = '';
    try {
      const candidate = /^[a-z][a-z\d+.-]*:\/\//i.test(input) ? input : `https://${input}`;
      const parsed = new URL(candidate);
      if (!parsed.username && !parsed.password && parsed.hostname.includes('.')) {
        cleaned = parsed.hostname.toLowerCase();
      }
    } catch {
      // Validation message below covers malformed hostnames.
    }

    if (!cleaned) {
      setWatchlistError('Enter a valid domain name (e.g. suspicious-login.xyz).');
      return;
    }

    setWatchlistError(null);
    const updated = addToLocalWatchlist(cleaned, newNote);
    setWatchlist(updated);
    setNewDomain('');
    setNewNote('');
  };

  return (
    <div className="space-y-6 animate-fadeIn">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            History & Watchlist
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Stored strictly in your browser’s local storage. Nothing is uploaded automatically.
          </p>
        </div>

        {/* Sub-tab Switcher */}
        <div className="inline-flex p-1 rounded-xl bg-slate-200/70 border border-slate-200 self-start">
          <button
            type="button"
            onClick={() => setSubTab('history')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
              subTab === 'history' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
            }`}
          >
            <Clock className="w-3.5 h-3.5" />
            <span>Scan History ({entries.length})</span>
          </button>
          <button
            type="button"
            onClick={() => setSubTab('watchlist')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
              subTab === 'watchlist' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
            }`}
          >
            <Flag className="w-3.5 h-3.5" />
            <span>Threat Watchlist ({watchlist.length})</span>
          </button>
        </div>
      </div>

      {subTab === 'history' ? (
        <>
          {entries.length > 0 && (
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
              <div className="relative flex-1">
                <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search by Scan ID, text snippet, category, or risk level..."
                  className="w-full rounded-xl border border-slate-200 bg-white pl-10 pr-4 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                />
              </div>

              {confirmClear ? (
                <div className="flex items-center gap-2 bg-red-50 border border-red-200 rounded-lg px-3 py-2 shrink-0">
                  <span className="text-xs font-medium text-red-800">Clear all history?</span>
                  <button
                    type="button"
                    onClick={() => {
                      onClearAll();
                      setConfirmClear(false);
                    }}
                    className="text-xs font-semibold text-red-700 hover:underline"
                  >
                    Confirm
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmClear(false)}
                    className="text-xs text-slate-600 hover:underline"
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setConfirmClear(true)}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 rounded-xl border border-slate-200 bg-white hover:bg-red-50 hover:border-red-200 hover:text-red-700 text-xs font-medium text-slate-700 transition-colors shrink-0"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Clear history</span>
                </button>
              )}
            </div>
          )}

          {entries.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-10 text-center space-y-3">
              <div className="w-11 h-11 rounded-full bg-slate-100 flex items-center justify-center mx-auto">
                <Clock className="w-5 h-5 text-slate-500" />
              </div>
              <h2 className="text-base font-semibold text-slate-900">Your scan history is empty</h2>
              <p className="text-sm text-slate-600 max-w-md mx-auto">
                When you analyse a message, link, or screenshot, you can save and review the full
                report here anytime.
              </p>
              <button
                type="button"
                onClick={onStartScan}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-sm font-medium transition-colors"
              >
                <span>Start a New Scan</span>
              </button>
            </div>
          ) : filtered.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center space-y-2">
              <p className="text-sm font-medium text-slate-800">No matching scans found</p>
              <p className="text-xs text-slate-500">Try clearing your search filter.</p>
            </div>
          ) : (
            <div className="space-y-3">
              {filtered.map((entry) => {
                const meta = RISK_METADATA[entry.riskLevel];
                return (
                  <div
                    key={entry.id}
                    className="rounded-2xl border border-slate-200 bg-white p-4 sm:p-5 hover:border-slate-300 transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                  >
                    <div className="space-y-2 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-medium px-2 py-0.5 rounded bg-slate-100 text-slate-700">
                          {entry.id}
                        </span>
                        <span
                          className={`text-[11px] font-semibold px-2.5 py-0.5 rounded-full border ${meta.badgeClass}`}
                        >
                          {meta.label}
                        </span>
                        <span className="inline-flex items-center gap-1 text-xs text-slate-500 capitalize">
                          {getCategoryIcon(entry.category)}
                          <span>{entry.category}</span>
                        </span>
                        <span className="text-xs text-slate-400">•</span>
                        <span className="text-xs text-slate-500">
                          {formatDateTime(entry.createdAt)}
                        </span>
                      </div>

                      <p className="text-sm font-medium text-slate-900 truncate">
                        {entry.inputPreview}
                      </p>
                      <p className="text-xs text-slate-600 line-clamp-2">{entry.summary}</p>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => onViewEntry(entry)}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-xs font-medium text-slate-800 transition-colors"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                        <span>View Report</span>
                      </button>

                      <button
                        type="button"
                        onClick={() => onDeleteEntry(entry.id)}
                        aria-label={`Delete scan ${entry.id}`}
                        className="p-2 rounded-lg border border-slate-200 text-slate-500 hover:text-red-700 hover:bg-red-50 hover:border-red-200 transition-colors"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </>
      ) : (
        <div className="space-y-5">
          <form
            onSubmit={handleAddWatchlistDomain}
            className="rounded-2xl border border-slate-200 bg-white p-5 space-y-3"
          >
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Add Domain to Local Threat Watchlist
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Any domain added here is automatically flagged as Critical Risk in real time if it
                appears in future messages or links.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <input
                type="text"
                value={newDomain}
                onChange={(e) => {
                  setNewDomain(e.target.value);
                  setWatchlistError(null);
                }}
                placeholder="Domain (e.g. fake-bank-verify.xyz)"
                className="rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-slate-900 focus:outline-none"
              />
              <input
                type="text"
                value={newNote}
                onChange={(e) => setNewNote(e.target.value)}
                placeholder="Optional note (e.g. Fake parcel SMS)"
                className="rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium transition-colors"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add to Watchlist</span>
              </button>
            </div>

            {watchlistError && <p className="text-xs text-red-700">{watchlistError}</p>}
          </form>

          {watchlist.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center space-y-1.5">
              <p className="text-sm font-medium text-slate-800">No domains in your local watchlist</p>
              <p className="text-xs text-slate-500">
                Add suspicious domains above or click "Flag to Watchlist" inside any scan report.
              </p>
            </div>
          ) : (
            <div className="space-y-2.5">
              {watchlist.map((item) => (
                <div
                  key={item.domain}
                  className="rounded-xl border border-slate-200 bg-white px-4 py-3 flex items-center justify-between gap-4"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-mono font-semibold text-slate-900 truncate">
                      {item.domain}
                    </div>
                    <div className="text-xs text-slate-500">
                      Added {formatDateTime(item.addedAt)}
                      {item.note ? ` • ${item.note}` : ''}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setWatchlist(removeFromLocalWatchlist(item.domain))}
                    className="p-2 rounded-lg border border-slate-200 text-slate-500 hover:text-red-700 hover:bg-red-50 hover:border-red-200 transition-colors"
                    aria-label={`Remove ${item.domain} from watchlist`}
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
