import React from 'react';
import { AppTab } from '../types/scam';

interface FooterProps {
  onNavigate: (tab: AppTab) => void;
}

export const Footer: React.FC<FooterProps> = ({ onNavigate }) => {
  return (
    <footer className="border-t border-slate-200 bg-white mt-16">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 py-8 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="text-sm font-semibold text-slate-900">
            ScamLens <span className="font-normal text-slate-500">— Think twice. Check first.</span>
          </div>
          <p className="text-xs text-slate-500">
            Informational digital safety aid. Never submit passwords, OTPs, or payment card details.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs font-medium text-slate-600">
          <button type="button" onClick={() => onNavigate('scan')} className="hover:text-slate-900">
            Scanner
          </button>
          <button
            type="button"
            onClick={() => onNavigate('library')}
            className="hover:text-slate-900"
          >
            Scam Library
          </button>
          <button
            type="button"
            onClick={() => onNavigate('history')}
            className="hover:text-slate-900"
          >
            History
          </button>
          <button type="button" onClick={() => onNavigate('about')} className="hover:text-slate-900">
            Privacy & Safety
          </button>
        </div>
      </div>
    </footer>
  );
};