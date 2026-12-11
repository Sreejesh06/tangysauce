import React, { Component, useEffect, useRef, useState } from 'react';
import { DotLottieReact, setWasmUrl } from '@lottiefiles/dotlottie-react';
import { useMotion } from '../../motion/MotionProvider';
import { TangyMascotMark } from '../landing/TangyMascotEmblem';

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
  return <TangyMascotMark size={size} className={className} />;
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
          fill="#4DAB9A"
          fillOpacity="0.16"
          stroke="#4DAB9A"
          strokeWidth="1.8"
          strokeLinejoin="round"
        />
        <path
          d="M8.8 12.2L11 14.4L15.4 9.8"
          stroke="#4DAB9A"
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
      <circle cx="12" cy="12" r="9" stroke="#FFA344" strokeOpacity="0.3" strokeWidth="1.6" />
      <circle cx="12" cy="12" r="5.5" stroke="#9A6DD7" strokeOpacity="0.45" strokeWidth="1.5" />
      <circle cx="12" cy="12" r="2.8" fill="#FFA344" />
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
