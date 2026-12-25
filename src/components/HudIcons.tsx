import React from 'react';

export const BrandShieldIcon: React.FC<{ className?: string }> = ({ className = 'w-11 h-12' }) => (
  <svg viewBox="0 0 64 72" fill="none" className={className} aria-hidden="true">
    <defs>
      <linearGradient id="nsBrandShieldGrad" x1="10" y1="6" x2="54" y2="66" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#3cefff" />
        <stop offset="55%" stopColor="#008cff" />
        <stop offset="100%" stopColor="#0055ff" />
      </linearGradient>
      <linearGradient id="nsBrandShieldInner" x1="32" y1="12" x2="32" y2="60" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#073b8f" />
        <stop offset="100%" stopColor="#041e58" />
      </linearGradient>
      <filter id="nsBrandGlow" x="-40%" y="-40%" width="180%" height="180%">
        <feGaussianBlur stdDeviation="3.5" result="blur" />
        <feMerge>
          <feMergeNode in="blur" />
          <feMergeNode in="SourceGraphic" />
        </feMerge>
      </filter>
    </defs>
    <g filter="url(#nsBrandGlow)">
      <path
        d="M32 5L9 13.5V33.5C9 48.2 18.8 59.8 32 66C45.2 59.8 55 48.2 55 33.5V13.5L32 5Z"
        fill="url(#nsBrandShieldInner)"
        stroke="url(#nsBrandShieldGrad)"
        strokeWidth="4.2"
        strokeLinejoin="round"
      />
      <path
        d="M21.5 34.5L29 42L43.5 26.5"
        stroke="#7ceeff"
        strokeWidth="5.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </g>
  </svg>
);

export const EventsBarsIcon: React.FC<{ className?: string }> = ({ className = 'w-14 h-12' }) => (
  <svg viewBox="0 0 64 56" fill="none" className={className} aria-hidden="true">
    <defs>
      <linearGradient id="nsBarsGrad" x1="0" y1="48" x2="64" y2="8" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#0284ff" />
        <stop offset="100%" stopColor="#35e5ff" />
      </linearGradient>
      <filter id="nsBarsGlow" x="-30%" y="-30%" width="160%" height="160%">
        <feGaussianBlur stdDeviation="3" result="blur" />
        <feMerge>
          <feMergeNode in="blur" />
          <feMergeNode in="SourceGraphic" />
        </feMerge>
      </filter>
    </defs>
    <g filter="url(#nsBarsGlow)">
      <rect x="7" y="31" width="9" height="19" rx="2.5" fill="url(#nsBarsGrad)" />
      <rect x="20.5" y="23" width="9" height="27" rx="2.5" fill="url(#nsBarsGrad)" />
      <rect x="34" y="15" width="9" height="35" rx="2.5" fill="url(#nsBarsGrad)" />
      <rect x="47.5" y="7" width="9" height="43" rx="2.5" fill="url(#nsBarsGrad)" />
    </g>
  </svg>
);

export const ThreatsTriangleIcon: React.FC<{ className?: string }> = ({ className = 'w-14 h-12' }) => (
  <svg viewBox="0 0 64 58" fill="none" className={className} aria-hidden="true">
    <defs>
      <linearGradient id="nsWarnGrad" x1="32" y1="5" x2="32" y2="54" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#ff6477" />
        <stop offset="100%" stopColor="#e52445" />
      </linearGradient>
      <filter id="nsWarnGlow" x="-30%" y="-30%" width="160%" height="160%">
        <feGaussianBlur stdDeviation="3" result="blur" />
        <feMerge>
          <feMergeNode in="blur" />
          <feMergeNode in="SourceGraphic" />
        </feMerge>
      </filter>
    </defs>
    <g filter="url(#nsWarnGlow)">
      <path
        d="M27.6 8.5C29.5 5.1 34.5 5.1 36.4 8.5L58.4 47.5C60.3 50.8 57.9 55 54 55H10C6.1 55 3.7 50.8 5.6 47.5L27.6 8.5Z"
        fill="url(#nsWarnGrad)"
      />
      <rect x="29.1" y="21" width="5.8" height="17.5" rx="2.9" fill="#18050b" />
      <circle cx="32" cy="45.2" r="3.4" fill="#18050b" />
    </g>
  </svg>
);

export const BlockedShieldIcon: React.FC<{ className?: string }> = ({ className = 'w-12 h-14' }) => (
  <svg viewBox="0 0 60 66" fill="none" className={className} aria-hidden="true">
    <defs>
      <linearGradient id="nsBlockedGrad" x1="30" y1="4" x2="30" y2="62" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#2affb2" />
        <stop offset="100%" stopColor="#00c778" />
      </linearGradient>
      <filter id="nsBlockedGlow" x="-35%" y="-35%" width="170%" height="170%">
        <feGaussianBlur stdDeviation="3" result="blur" />
        <feMerge>
          <feMergeNode in="blur" />
          <feMergeNode in="SourceGraphic" />
        </feMerge>
      </filter>
    </defs>
    <g filter="url(#nsBlockedGlow)">
      <path
        d="M30 4L8 12V31.5C8 46 17.5 57 30 62.5C42.5 57 52 46 52 31.5V12L30 4Z"
        fill="url(#nsBlockedGrad)"
      />
      <path
        d="M20.5 32.5L27.2 39.2L40.5 25"
        stroke="#042419"
        strokeWidth="5.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </g>
  </svg>
);

export const CyberShieldEmblem: React.FC<{
  active: boolean;
  onClick: () => void;
}> = ({ active, onClick }) => (
  <button
    type="button"
    onClick={onClick}
    title="Open NetShield AI Agent Controls & Reasoning Console"
    aria-label="Open NetShield AI Agent Controls and Reasoning Console"
    className="group relative flex items-center justify-center w-full h-full cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#00d9ff] rounded-full"
  >
    <svg
      viewBox="0 0 300 300"
      className="w-full h-full max-w-[300px] max-h-[250px] transition-transform duration-300 group-hover:scale-[1.03]"
      fill="none"
    >
      <defs>
        <radialGradient id="nsEmblemHalo" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor={active ? '#00d9ff' : '#38bdf8'} stopOpacity="0.45" />
          <stop offset="48%" stopColor="#008cff" stopOpacity="0.22" />
          <stop offset="100%" stopColor="#010612" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="nsEmblemRingGrad" x1="60" y1="60" x2="240" y2="240" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#72f6ff" />
          <stop offset="50%" stopColor="#00aaff" />
          <stop offset="100%" stopColor="#26f3ff" />
        </linearGradient>
        <filter id="nsEmblemBloom" x="-35%" y="-35%" width="170%" height="170%">
          <feGaussianBlur stdDeviation="5.5" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        <filter id="nsShieldSoft" x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="4" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      {/* Ambient radial halo */}
      <circle cx="150" cy="150" r="142" fill="url(#nsEmblemHalo)" />

      {/* Outer circuit rays & node endpoints */}
      <g stroke="#00c8ff" strokeOpacity="0.38" strokeWidth="1.2">
        <path d="M150 6V28" />
        <path d="M150 272V294" />
        <path d="M12 150H36" />
        <path d="M264 150H288" />
        <path d="M46 46L66 66" />
        <path d="M254 46L234 66" />
        <path d="M46 254L66 234" />
        <path d="M254 254L234 234" />
        <path d="M10 92H34L48 106" />
        <path d="M290 92H266L252 106" />
        <path d="M10 208H34L48 194" />
        <path d="M290 208H266L252 194" />
        <circle cx="10" cy="92" r="2.2" fill="#00e1ff" />
        <circle cx="290" cy="92" r="2.2" fill="#00e1ff" />
        <circle cx="10" cy="208" r="2.2" fill="#00e1ff" />
        <circle cx="290" cy="208" r="2.2" fill="#00e1ff" />
        <circle cx="46" cy="46" r="2.2" fill="#00e1ff" />
        <circle cx="254" cy="46" r="2.2" fill="#00e1ff" />
        <circle cx="46" cy="254" r="2.2" fill="#00e1ff" />
        <circle cx="254" cy="254" r="2.2" fill="#00e1ff" />
      </g>

      {/* Outer fine segmented ring */}
      <g className={active ? 'shield-spin-slow' : ''}>
        <circle
          cx="150"
          cy="150"
          r="116"
          stroke="#00bfff"
          strokeOpacity="0.45"
          strokeWidth="1.5"
          strokeDasharray="18 10 4 10"
        />
        <circle
          cx="150"
          cy="150"
          r="105"
          stroke="#00e5ff"
          strokeOpacity="0.58"
          strokeWidth="2.5"
          strokeDasharray="44 18 12 18"
        />
      </g>

      {/* Thick glowing main cyan ring */}
      <g filter="url(#nsEmblemBloom)">
        <circle
          cx="150"
          cy="150"
          r="86"
          stroke="url(#nsEmblemRingGrad)"
          strokeWidth="11"
        />
      </g>

      {/* Inner technical counter-rotating ring */}
      <g className={active ? 'shield-spin-reverse' : ''}>
        <circle
          cx="150"
          cy="150"
          r="70"
          stroke="#67f3ff"
          strokeOpacity="0.72"
          strokeWidth="3"
          strokeDasharray="28 14 8 14"
        />
        <circle
          cx="150"
          cy="150"
          r="60"
          stroke="#00b8ff"
          strokeOpacity="0.42"
          strokeWidth="1.4"
          strokeDasharray="4 6"
        />
      </g>

      {/* Dark core circle */}
      <circle cx="150" cy="150" r="56" fill="#020f28" fillOpacity="0.92" />

      {/* Center glowing shield with checkmark */}
      <g filter="url(#nsShieldSoft)">
        <path
          d="M150 107L117 119.5V147.5C117 169 130.5 186.5 150 195C169.5 186.5 183 169 183 147.5V119.5L150 107Z"
          fill="#032657"
          stroke={active ? '#4cf7ff' : '#38bdf8'}
          strokeWidth="6.2"
          strokeLinejoin="round"
        />
        <path
          d="M135 150.5L145.5 161L166.5 139.5"
          stroke={active ? '#64f9ff' : '#7dd3fc'}
          strokeWidth="6.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
    </svg>
  </button>
);
