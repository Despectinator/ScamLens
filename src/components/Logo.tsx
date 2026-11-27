import React from 'react';

interface LogoProps {
  size?: 'sm' | 'md' | 'lg';
  showTagline?: boolean;
}

export const Logo: React.FC<LogoProps> = ({ size = 'md', showTagline = false }) => {
  const iconDims = size === 'lg' ? 'w-10 h-10' : size === 'sm' ? 'w-7 h-7' : 'w-8 h-8';
  const titleSize = size === 'lg' ? 'text-xl' : size === 'sm' ? 'text-base' : 'text-lg';

  return (
    <div className="inline-flex items-center gap-2.5 select-none">
      <div
        className={`${iconDims} rounded-lg bg-slate-900 text-white flex items-center justify-center shadow-sm border border-slate-800 shrink-0`}
        aria-hidden="true"
      >
        <svg viewBox="0 0 32 32" fill="none" className="w-5 h-5">
          {/* Outer shield contour */}
          <path
            d="M16 4L6.5 8.2V15.4C6.5 21.3 10.6 26.6 16 28.2C21.4 26.6 25.5 21.3 25.5 15.4V8.2L16 4Z"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinejoin="round"
          />
          {/* Precision inspection lens */}
          <circle cx="15.2" cy="15.2" r="4.2" stroke="currentColor" strokeWidth="1.9" />
          <path
            d="M18.3 18.3L21 21"
            stroke="#94A3B8"
            strokeWidth="2"
            strokeLinecap="round"
          />
        </svg>
      </div>
      <div className="flex flex-col leading-tight">
        <span className={`${titleSize} font-semibold tracking-tight text-slate-900`}>
          Scam<span className="text-slate-500 font-medium">Lens</span>
        </span>
        {showTagline && (
          <span className="text-[11px] font-medium text-slate-500 tracking-wide">
            Think twice. Check first.
          </span>
        )}
      </div>
    </div>
  );
};