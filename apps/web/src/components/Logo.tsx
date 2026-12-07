import { useId } from 'react';

export const BRAND_NAME = 'SAFER';

/**
 * The SAFER mark: a rounded teal tile holding a shield with a check, i.e. code that has
 * been scanned, fixed and verified safe.
 */
export function LogoMark({ size = 32, className }: { size?: number; className?: string }) {
  const id = useId().replace(/:/g, '');
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox="0 0 40 40"
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        <linearGradient
          id={`${id}-bg`}
          x1="0"
          y1="0"
          x2="40"
          y2="40"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0" stopColor="#0891b2" />
          <stop offset="0.5" stopColor="#0d9488" />
          <stop offset="1" stopColor="#22c55e" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="36" height="36" rx="11" fill={`url(#${id}-bg)`} />
      <path
        d="M20 8.6 29.4 12v7c0 6-3.9 10.8-9.4 12.6-5.5-1.8-9.4-6.6-9.4-12.6v-7z"
        fill="#fff"
        fillOpacity="0.2"
        stroke="#fff"
        strokeWidth="2.2"
        strokeLinejoin="round"
      />
      <path
        d="M15.6 19.8 18.9 23.1 24.8 16.6"
        fill="none"
        stroke="#fff"
        strokeWidth="2.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/** Mark plus wordmark. The text stays real text so it is read and selectable. */
export function Logo({ size = 30 }: { size?: number }) {
  return (
    <span className="logo">
      <LogoMark size={size} className="logo-mark" />
      <span className="logo-word">
        SAFE<span className="logo-word-accent">R</span>
      </span>
    </span>
  );
}
