import React from 'react';

export function TangyMascotMark({ size = 28, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={`shrink-0 ${className}`}
      aria-hidden="true"
    >
      <rect
        x="2.5"
        y="2.5"
        width="59"
        height="59"
        rx="16"
        fill="#2A2827"
        stroke="#FFA344"
        strokeOpacity="0.72"
        strokeWidth="2.6"
      />
      {/* Dorsal tangy-apricot spikes */}
      <path d="M40 13L50 10L46 21Z" fill="#FFA344" />
      <path d="M45 23L55 24L47 33Z" fill="#FFA344" />
      <path d="M44 35L53 39L43 45Z" fill="#FFA344" />
      {/* Matte-charcoal dino head silhouette */}
      <path
        d="M14 29C14 20.5 21 14 30.5 14C39.5 14 46 20.5 46 29.5V43C46 47.5 42.5 51 38 51H26C21.5 51 18.5 47.5 18.5 43V40.5H15C12.2 40.5 10.5 38.4 10.5 35.6C10.5 32.8 12 30.4 14 29Z"
        fill="#353230"
        stroke="#4E4A45"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M13.5 36.5C16.5 37.8 20.5 37.8 23.5 36.4"
        stroke="#FFA344"
        strokeWidth="1.7"
        strokeLinecap="round"
      />
      <circle cx="15.5" cy="31.5" r="1.4" fill="#FFA344" />
      <circle cx="19.5" cy="31.5" r="1.4" fill="#FFA344" />
      {/* High-contrast eyes with dark pupils */}
      <ellipse cx="24" cy="24.5" rx="4.2" ry="5" fill="#FFFFFF" />
      <ellipse cx="34.5" cy="24.5" rx="4.2" ry="5" fill="#FFFFFF" />
      <circle cx="23.3" cy="25" r="2.2" fill="#181716" />
      <circle cx="33.8" cy="25" r="2.2" fill="#181716" />
      <circle cx="24.5" cy="23.5" r="0.8" fill="#FFFFFF" />
      <circle cx="35" cy="23.5" r="0.8" fill="#FFFFFF" />
    </svg>
  );
}

const WORDMARK_SIZES = {
  sm: {
    mark: 22,
    text: 'text-[14px]',
    gap: 'gap-2',
    tag: 'text-[10px]',
  },
  md: {
    mark: 28,
    text: 'text-[17px]',
    gap: 'gap-2.5',
    tag: 'text-[11px]',
  },
  lg: {
    mark: 34,
    text: 'text-[22px]',
    gap: 'gap-3',
    tag: 'text-xs',
  },
};

export function TangyWordmark({
  size = 'md',
  showTag = false,
  className = '',
}) {
  const spec = WORDMARK_SIZES[size] || WORDMARK_SIZES.md;

  return (
    <span className={`inline-flex items-center ${spec.gap} ${className}`}>
      <TangyMascotMark size={spec.mark} />
      <span className="inline-flex flex-col leading-none">
        <span
          className={`font-display font-semibold tracking-[-0.03em] ${spec.text}`}
        >
          <span className="text-[#F0F0EF]">Tangy</span>
          <span className="bg-gradient-to-r from-[#FFA344] to-[#FFB96B] bg-clip-text text-transparent">
            Sauce
          </span>
        </span>
        {showTag && (
          <span
            className={`mt-0.5 font-sans font-medium tracking-[-0.01em] text-[#9B9A97] ${spec.tag}`}
          >
            Cloud AI Security
          </span>
        )}
      </span>
    </span>
  );
}
