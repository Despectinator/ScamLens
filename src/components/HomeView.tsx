import React from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Clock,
  Image as ImageIcon,
  Link2,
  MessageSquareText,
  ShieldCheck,
} from 'lucide-react';
import { EDUCATIONAL_WARNING_SIGNS } from '../data/examples';
import { CompletedScan, ScanCategory, ScanHistoryEntry } from '../types/scam';
import { formatDateTime, RISK_METADATA } from '../utils/reportFormatter';
import { MessageScanner } from './MessageScanner';

interface HomeViewProps {
  selectedMode: ScanCategory;
  onSelectMode: (mode: ScanCategory) => void;
  onScanComplete: (scan: CompletedScan) => void;
  recentHistory: ScanHistoryEntry[];
  onOpenHistoryEntry: (entry: ScanHistoryEntry) => void;
  onGoToHistory: () => void;
  onGoToLibrary: () => void;
}

export const HomeView: React.FC<HomeViewProps> = ({
  selectedMode,
  onSelectMode,
  onScanComplete,
  recentHistory,
  onOpenHistoryEntry,
  onGoToHistory,
  onGoToLibrary,
}) => {
  const modeOptions: {
    id: ScanCategory;
    title: string;
    desc: string;
    icon: React.ReactNode;
  }[] = [
    {
      id: 'message',
      title: 'Scan a message',
      desc: 'Check suspicious WhatsApp chats, SMS, emails, or payment requests.',
      icon: <MessageSquareText className="w-5 h-5" />,
    },
    {
      id: 'link',
      title: 'Inspect a link',
      desc: 'Check URLs locally for lookalike domains, shorteners, and IP tricks.',
      icon: <Link2 className="w-5 h-5" />,
    },
    {
      id: 'screenshot',
      title: 'Analyse a screenshot',
      desc: 'Upload a redacted chat or receipt screenshot for AI inspection.',
      icon: <ImageIcon className="w-5 h-5" />,
    },
  ];

  return (
    <div className="space-y-12">
      {/* Hero Section */}
      <section className="pt-2 space-y-6">
        <div className="max-w-3xl space-y-3">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-white border border-slate-200 text-xs font-medium text-slate-600 shadow-sm">
            <ShieldCheck className="w-3.5 h-3.5 text-slate-700" />
            <span>Think twice. Check first.</span>
          </div>
          <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-900">
            Not sure it's safe? Check before you click.
          </h1>
          <p className="text-base sm:text-lg text-slate-600 leading-relaxed">
            Analyse suspicious messages, links and payment requests before they put you at risk.
          </p>
        </div>

        {/* Three Analysis Options */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
          {modeOptions.map((option) => {
            const active = selectedMode === option.id;
            return (
              <button
                key={option.id}
                type="button"
                onClick={() => onSelectMode(option.id)}
                className={`text-left p-4 rounded-2xl border transition-all flex items-start gap-3.5 ${
                  active
                    ? 'border-slate-900 bg-white ring-1 ring-slate-900 shadow-sm'
                    : 'border-slate-200 bg-white hover:border-slate-300'
                }`}
              >
                <div
                  className={`p-2.5 rounded-xl shrink-0 ${
                    active ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-700'
                  }`}
                >
                  {option.icon}
                </div>
                <div>
                  <div className="text-sm font-semibold text-slate-900 flex items-center gap-1.5">
                    <span>{option.title}</span>
                  </div>
                  <p className="text-xs text-slate-600 mt-1 leading-relaxed">{option.desc}</p>
                </div>
              </button>
            );
          })}
        </div>

        {/* Immediate Scanner Workspace on Home */}
        <div className="rounded-2xl border border-slate-200 bg-white p-5 sm:p-7 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-4 mb-5 border-b border-slate-100">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Quick Message Scanner</h2>
              <p className="text-xs text-slate-500">
                Paste a message below or select "Fake prize" to see a complete ScamLens report.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onSelectMode('link')}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900"
            >
              <span>Inspect a link instead</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <MessageScanner onScanComplete={onScanComplete} />
        </div>
      </section>

      {/* Recent Activity Section */}
      <section className="space-y-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4 text-slate-500" />
            <h2 className="text-base font-semibold text-slate-900">Recent Activity</h2>
          </div>
          {recentHistory.length > 0 && (
            <button
              type="button"
              onClick={onGoToHistory}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900"
            >
              <span>View all history</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {recentHistory.length === 0 ? (
          <div className="rounded-2xl border border-slate-200 bg-white p-6 text-center space-y-1.5">
            <p className="text-sm font-medium text-slate-700">No scans recorded yet</p>
            <p className="text-xs text-slate-500">
              Completed scans are stored locally in your browser so you can revisit them anytime.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
            {recentHistory.slice(0, 3).map((entry) => {
              const meta = RISK_METADATA[entry.riskLevel];
              return (
                <button
                  key={entry.id}
                  type="button"
                  onClick={() => onOpenHistoryEntry(entry)}
                  className="text-left rounded-2xl border border-slate-200 bg-white p-4 hover:border-slate-300 transition-colors space-y-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-mono text-slate-500">{entry.id}</span>
                    <span
                      className={`text-[11px] font-semibold px-2 py-0.5 rounded-full border ${meta.badgeClass}`}
                    >
                      {meta.label}
                    </span>
                  </div>
                  <p className="text-xs font-medium text-slate-900 line-clamp-2">
                    {entry.inputPreview}
                  </p>
                  <div className="flex items-center justify-between text-[11px] text-slate-500 pt-1">
                    <span className="capitalize">{entry.category}</span>
                    <span>{formatDateTime(entry.createdAt)}</span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>

      {/* Educational Warning Signs */}
      <section className="space-y-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-slate-500" />
            <h2 className="text-base font-semibold text-slate-900">
              Common Digital Warning Signs
            </h2>
          </div>
          <button
            type="button"
            onClick={onGoToLibrary}
            className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900"
          >
            <span>Explore Scam Library</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
          {EDUCATIONAL_WARNING_SIGNS.map((item) => (
            <div
              key={item.title}
              className="rounded-2xl border border-slate-200 bg-white p-4 space-y-1.5"
            >
              <h3 className="text-sm font-semibold text-slate-900">{item.title}</h3>
              <p className="text-xs text-slate-600 leading-relaxed">{item.description}</p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};