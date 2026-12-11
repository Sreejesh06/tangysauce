import React, { Component, useEffect, useRef, useState } from 'react';
import { DotLottieReact, setWasmUrl } from '@lottiefiles/dotlottie-react';
import { useMotion } from '../../motion/MotionProvider';

let wasmConfigured = false;
function ensureLocalWasm() {
  if (wasmConfigured || typeof window === 'undefined') return;
  try {
    setWasmUrl('/dotlottie-player.wasm');
    wasmConfigured = true;
  } catch {
    // Fallback handled gracefully by inline SVG
  }
}
ensureLocalWasm();

export function TangyBrandMark({ size = 32, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <rect
        x="1.5"
        y="1.5"
        width="33"
        height="33"
        rx="10"
        fill="#FFFDF9"
        stroke="rgba(26, 24, 22, 0.12)"
        strokeWidth="1.25"
      />
      {/* Warm apricot discovery lens */}
      <circle cx="15" cy="18" r="8.25" fill="#E06D3B" fillOpacity="0.22" />
      <circle
        cx="15"
        cy="18"
        r="8.25"
        stroke="#E06D3B"
        strokeWidth="1.7"
      />
      {/* Soft lavender correlation lens */}
      <circle cx="21.5" cy="18" r="7.5" fill="#7C5CBF" fillOpacity="0.16" />
      <circle
        cx="21.5"
        cy="18"
        r="7.5"
        stroke="#7C5CBF"
        strokeWidth="1.6"
      />
      {/* Verified focal node */}
      <circle cx="18.25" cy="18" r="2.6" fill="#1A1816" />
      <circle cx="25.5" cy="10.5" r="2" fill="#2E8B6E" />
    </svg>
  );
}

export function BentoCardArtwork({ variant = 'panes', className = '' }) {
  const baseClass = `pointer-events-none select-none ${className}`;

  if (variant === 'orb-flow') {
    return (
      <svg
        viewBox="0 0 280 180"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={baseClass}
        aria-hidden="true"
      >
        <circle cx="212" cy="52" r="46" fill="#7C5CBF" fillOpacity="0.1" />
        <circle cx="148" cy="112" r="34" fill="#E06D3B" fillOpacity="0.12" />
        <path
          d="M36 124 C 90 124, 96 62, 152 62 C 194 62, 206 108, 248 108"
          stroke="#7C5CBF"
          strokeOpacity="0.34"
          strokeWidth="1.75"
          strokeDasharray="4 4"
        />
        <path
          d="M36 74 C 98 74, 108 118, 174 118 C 214 118, 224 62, 250 62"
          stroke="#E06D3B"
          strokeOpacity="0.35"
          strokeWidth="1.75"
        />
        <circle cx="152" cy="62" r="5" fill="#FFFFFF" stroke="#7C5CBF" strokeWidth="2" />
        <circle cx="174" cy="118" r="5" fill="#FFFFFF" stroke="#E06D3B" strokeWidth="2" />
        <circle cx="248" cy="108" r="4.5" fill="#2E8B6E" fillOpacity="0.7" />
      </svg>
    );
  }

  if (variant === 'shield-mesh') {
    return (
      <svg
        viewBox="0 0 280 180"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={baseClass}
        aria-hidden="true"
      >
        <path
          d="M206 24 L244 39 V76 C244 104 227 126 206 138 C185 126 168 104 168 76 V39 L206 24 Z"
          fill="#2E8B6E"
          fillOpacity="0.1"
          stroke="#2E8B6E"
          strokeOpacity="0.35"
          strokeWidth="1.6"
        />
        <path
          d="M193 80 L202 89 L221 70"
          stroke="#2E8B6E"
          strokeWidth="2.2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <rect
          x="36"
          y="42"
          width="106"
          height="24"
          rx="8"
          fill="#FFFFFF"
          fillOpacity="0.72"
          stroke="rgba(46,139,110,0.22)"
        />
        <rect
          x="52"
          y="78"
          width="96"
          height="24"
          rx="8"
          fill="#FFFFFF"
          fillOpacity="0.65"
          stroke="rgba(46,139,110,0.2)"
        />
        <rect
          x="66"
          y="114"
          width="88"
          height="24"
          rx="8"
          fill="#FFFFFF"
          fillOpacity="0.58"
          stroke="rgba(46,139,110,0.18)"
        />
      </svg>
    );
  }

  if (variant === 'port-radar') {
    return (
      <svg
        viewBox="0 0 280 180"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={baseClass}
        aria-hidden="true"
      >
        <circle cx="198" cy="88" r="62" stroke="#C84B5A" strokeOpacity="0.18" strokeDasharray="3 4" />
        <circle cx="198" cy="88" r="42" stroke="#E06D3B" strokeOpacity="0.25" />
        <circle cx="198" cy="88" r="22" fill="#C84B5A" fillOpacity="0.08" stroke="#C84B5A" strokeOpacity="0.34" />
        <line x1="126" y1="88" x2="198" y2="88" stroke="#C84B5A" strokeOpacity="0.35" strokeWidth="1.6" />
        <circle cx="198" cy="88" r="4.5" fill="#C84B5A" />
        <circle cx="228" cy="60" r="4" fill="#E06D3B" />
        <rect
          x="34"
          y="74"
          width="88"
          height="28"
          rx="14"
          fill="#FFFFFF"
          fillOpacity="0.78"
          stroke="rgba(200,75,90,0.28)"
        />
      </svg>
    );
  }

  if (variant === 'agent-chain') {
    return (
      <svg
        viewBox="0 0 280 180"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={baseClass}
        aria-hidden="true"
      >
        <rect x="30" y="38" width="66" height="32" rx="10" fill="#FFFFFF" fillOpacity="0.8" stroke="rgba(224,109,59,0.32)" />
        <rect x="114" y="74" width="72" height="32" rx="10" fill="#FFFFFF" fillOpacity="0.8" stroke="rgba(124,92,191,0.32)" />
        <rect x="184" y="116" width="70" height="32" rx="10" fill="#FFFFFF" fillOpacity="0.8" stroke="rgba(200,75,90,0.34)" />
        <path
          d="M96 54 C 122 54, 102 90, 114 90"
          stroke="#E06D3B"
          strokeOpacity="0.45"
          strokeWidth="1.6"
        />
        <path
          d="M186 90 C 204 90, 198 116, 212 116"
          stroke="#7C5CBF"
          strokeOpacity="0.45"
          strokeWidth="1.6"
        />
        <circle cx="96" cy="54" r="3" fill="#E06D3B" />
        <circle cx="186" cy="90" r="3" fill="#7C5CBF" />
      </svg>
    );
  }

  if (variant === 'cli-playbook') {
    return (
      <svg
        viewBox="0 0 280 180"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={baseClass}
        aria-hidden="true"
      >
        <rect
          x="58"
          y="32"
          width="192"
          height="112"
          rx="14"
          fill="#FFFFFF"
          fillOpacity="0.72"
          stroke="rgba(43,122,158,0.22)"
        />
        <line x1="76" y1="62" x2="188" y2="62" stroke="#2B7A9E" strokeOpacity="0.32" strokeWidth="4" strokeLinecap="round" />
        <line x1="76" y1="84" x2="218" y2="84" stroke="#7C5CBF" strokeOpacity="0.24" strokeWidth="4" strokeLinecap="round" />
        <line x1="76" y1="106" x2="164" y2="106" stroke="#2E8B6E" strokeOpacity="0.32" strokeWidth="4" strokeLinecap="round" />
        <circle cx="222" cy="122" r="11" fill="#2E8B6E" fillOpacity="0.16" />
        <path d="M217 122 L221 126 L228 118" stroke="#2E8B6E" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    );
  }

  // Default: 'panes'
  return (
    <svg
      viewBox="0 0 280 180"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={baseClass}
      aria-hidden="true"
    >
      <rect
        x="42"
        y="30"
        width="130"
        height="84"
        rx="14"
        fill="#FFFFFF"
        fillOpacity="0.58"
        stroke="rgba(224,109,59,0.26)"
      />
      <rect
        x="96"
        y="56"
        width="142"
        height="92"
        rx="14"
        fill="#FFFFFF"
        fillOpacity="0.78"
        stroke="rgba(124,92,191,0.26)"
      />
      <circle cx="122" cy="84" r="8" fill="#E06D3B" fillOpacity="0.22" />
      <line x1="140" y1="80" x2="214" y2="80" stroke="#1A1816" strokeOpacity="0.16" strokeWidth="3.5" strokeLinecap="round" />
      <line x1="140" y1="92" x2="192" y2="92" stroke="#1A1816" strokeOpacity="0.1" strokeWidth="3.5" strokeLinecap="round" />
      <rect x="114" y="112" width="48" height="16" rx="8" fill="#2E8B6E" fillOpacity="0.18" />
    </svg>
  );
}

function SvgSignalFallback({ src, size, className }) {
  const isShield = String(src).includes('shield');
  if (isShield) {
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        className={className}
        aria-hidden="true"
      >
        <path
          d="M12 3L20 6.2V11.8C20 16.5 16.6 19.9 12 21.5C7.4 19.9 4 16.5 4 11.8V6.2L12 3Z"
          fill="#2E8B6E"
          fillOpacity="0.14"
          stroke="#2E8B6E"
          strokeWidth="1.8"
          strokeLinejoin="round"
        />
        <path
          d="M8.8 12.2L11 14.4L15.4 9.8"
          stroke="#2E8B6E"
          strokeWidth="1.9"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    );
  }
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9" stroke="#E06D3B" strokeOpacity="0.28" strokeWidth="1.6" />
      <circle cx="12" cy="12" r="5.5" stroke="#7C5CBF" strokeOpacity="0.4" strokeWidth="1.5" />
      <circle cx="12" cy="12" r="2.8" fill="#E06D3B" />
    </svg>
  );
}

class LottieErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  componentDidCatch() {
    // Render clean inline SVG fallback
  }

  render() {
    if (this.state.hasError) {
      return this.props.fallback;
    }
    return this.props.children;
  }
}

export function LottieSignal({
  src = '/lottie/radar-pulse.json',
  loop = true,
  playSegment = null,
  size = 28,
  className = '',
}) {
  const { prefersReducedMotion, freezeTime } = useMotion();
  const containerRef = useRef(null);
  const [dotLottie, setDotLottie] = useState(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    ensureLocalWasm();
  }, []);

  useEffect(() => {
    if (!dotLottie) return undefined;

    const handleLoadError = () => setFailed(true);
    const handleLoad = () => {
      try {
        if (freezeTime !== null) {
          const total = dotLottie.totalFrames || 60;
          const target = Math.min(total - 1, Math.max(0, Math.round((freezeTime * 30) % total)));
          dotLottie.pause();
          dotLottie.setFrame(target);
        } else if (prefersReducedMotion) {
          const total = dotLottie.totalFrames || 60;
          dotLottie.pause();
          dotLottie.setFrame(Math.min(total - 1, Math.round(total * 0.55)));
        }
      } catch {
        setFailed(true);
      }
    };

    dotLottie.addEventListener('loadError', handleLoadError);
    dotLottie.addEventListener('load', handleLoad);
    if (dotLottie.isLoaded) handleLoad();

    return () => {
      dotLottie.removeEventListener('loadError', handleLoadError);
      dotLottie.removeEventListener('load', handleLoad);
    };
  }, [dotLottie, freezeTime, prefersReducedMotion]);

  // Pause animation when scrolled out of viewport
  useEffect(() => {
    const el = containerRef.current;
    if (!el || !dotLottie || prefersReducedMotion || freezeTime !== null) {
      return undefined;
    }

    const observer = new IntersectionObserver(
      ([entry]) => {
        try {
          if (entry?.isIntersecting) {
            dotLottie.play();
          } else {
            dotLottie.pause();
          }
        } catch {
          // Ignore lifecycle races
        }
      },
      { threshold: 0.05 }
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, [dotLottie, prefersReducedMotion, freezeTime]);

  const fallback = (
    <SvgSignalFallback src={src} size={size} className={className} />
  );

  if (failed || prefersReducedMotion) {
    return (
      <span
        ref={containerRef}
        className={`inline-flex items-center justify-center shrink-0 ${className}`}
        style={{ width: size, height: size }}
      >
        {fallback}
      </span>
    );
  }

  return (
    <span
      ref={containerRef}
      className={`inline-flex items-center justify-center shrink-0 ${className}`}
      style={{ width: size, height: size }}
    >
      <LottieErrorBoundary fallback={fallback}>
        <DotLottieReact
          src={src}
          loop={freezeTime === null ? loop : false}
          autoplay={freezeTime === null && !prefersReducedMotion}
          segment={Array.isArray(playSegment) ? playSegment : undefined}
          dotLottieRefCallback={setDotLottie}
          style={{ width: size, height: size }}
        />
      </LottieErrorBoundary>
    </span>
  );
}
