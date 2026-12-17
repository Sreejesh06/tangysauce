import React, {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import { Flip } from 'gsap/Flip';
import Lenis from 'lenis';
import 'lenis/dist/lenis.css';

gsap.registerPlugin(ScrollTrigger, Flip);

const MotionContext = createContext({
  prefersReducedMotion: false,
  freezeTime: null,
});

function parseFreezeTime() {
  if (typeof window === 'undefined') return null;
  const params = new URLSearchParams(window.location.search);
  const raw = params.get('t');
  if (raw === null || raw === '') return null;
  const num = Number.parseFloat(raw);
  return Number.isFinite(num) && num >= 0 ? num : null;
}

export function useMotion() {
  return useContext(MotionContext);
}

export function MotionProvider({ mode = 'landing', children }) {
  const [prefersReducedMotion, setPrefersReducedMotion] = useState(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return false;
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  });

  const [freezeTime] = useState(() => parseFreezeTime());

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return undefined;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = (event) => setPrefersReducedMotion(event.matches);
    setPrefersReducedMotion(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  // Sync Lenis smooth scroll with GSAP ScrollTrigger ONLY on landing mode
  useEffect(() => {
    if (mode !== 'landing' || prefersReducedMotion || freezeTime !== null) {
      return undefined;
    }

    const lenis = new Lenis({
      duration: 1.05,
      easing: (t) => Math.min(1, 1.001 - Math.pow(2, -10 * t)),
      smoothWheel: true,
    });

    const onScroll = () => ScrollTrigger.update();
    lenis.on('scroll', onScroll);

    const tick = (time) => {
      lenis.raf(time * 1000);
    };
    gsap.ticker.add(tick);
    gsap.ticker.lagSmoothing(0);

    return () => {
      gsap.ticker.remove(tick);
      lenis.off('scroll', onScroll);
      lenis.destroy();
    };
  }, [mode, prefersReducedMotion, freezeTime]);

  // Freeze harness (?t=<seconds>) for deterministic visual snapshots
  useEffect(() => {
    if (freezeTime === null) {
      if (gsap.globalTimeline.paused()) {
        gsap.globalTimeline.resume();
      }
      return undefined;
    }

    let cancelled = false;
    const applyFreeze = () => {
      if (cancelled) return;
      gsap.globalTimeline.pause();
      gsap.globalTimeline.seek(freezeTime, false);
      window.__ready = true;
    };

    applyFreeze();
    const raf = requestAnimationFrame(() => {
      applyFreeze();
      if (document.fonts && document.fonts.ready) {
        document.fonts.ready.then(() => {
          requestAnimationFrame(applyFreeze);
        });
      }
    });

    return () => {
      cancelled = true;
      cancelAnimationFrame(raf);
    };
  }, [freezeTime, mode]);

  const value = useMemo(
    () => ({ prefersReducedMotion, freezeTime }),
    [prefersReducedMotion, freezeTime]
  );

  return (
    <MotionContext.Provider value={value}>
      <div className="surface-grain min-h-screen">{children}</div>
    </MotionContext.Provider>
  );
}

const CURSOR_TONE_STYLES = {
  apricot: {
    bg: 'rgba(37, 37, 37, 0.94)',
    border: 'rgba(255, 163, 68, 0.32)',
    dot: '#FFA344',
    text: '#E6E6E5',
  },
  lavender: {
    bg: 'rgba(37, 37, 37, 0.94)',
    border: 'rgba(154, 109, 215, 0.32)',
    dot: '#9A6DD7',
    text: '#E6E6E5',
  },
  sky: {
    bg: 'rgba(37, 37, 37, 0.94)',
    border: 'rgba(82, 156, 202, 0.32)',
    dot: '#529CCA',
    text: '#E6E6E5',
  },
  mint: {
    bg: 'rgba(37, 37, 37, 0.94)',
    border: 'rgba(77, 171, 154, 0.32)',
    dot: '#4DAB9A',
    text: '#E6E6E5',
  },
  rose: {
    bg: 'rgba(37, 37, 37, 0.94)',
    border: 'rgba(255, 115, 105, 0.32)',
    dot: '#FF7369',
    text: '#E6E6E5',
  },
};

export function CustomCursor() {
  const { prefersReducedMotion, freezeTime } = useMotion();
  const followerRef = useRef(null);
  const wasHoveringRef = useRef(false);
  const visibleRef = useRef(false);
  const labelRef = useRef('');
  const toneRef = useRef('apricot');
  const [enabled, setEnabled] = useState(false);
  const [visible, setVisible] = useState(false);
  const [label, setLabel] = useState('');
  const [tone, setTone] = useState('apricot');

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return undefined;
    const fineMq = window.matchMedia('(pointer: fine)');
    const update = () => {
      setEnabled(fineMq.matches && !prefersReducedMotion && freezeTime === null);
    };
    update();
    fineMq.addEventListener('change', update);
    return () => fineMq.removeEventListener('change', update);
  }, [prefersReducedMotion, freezeTime]);

  useEffect(() => {
    if (!enabled || !followerRef.current) return undefined;
    const el = followerRef.current;

    const xTo = gsap.quickTo(el, 'x', { duration: 0.12, ease: 'power2.out' });
    const yTo = gsap.quickTo(el, 'y', { duration: 0.12, ease: 'power2.out' });

    const syncCursorState = (nextVisible, nextLabel, nextTone) => {
      if (visibleRef.current !== nextVisible) {
        visibleRef.current = nextVisible;
        setVisible(nextVisible);
      }
      if (labelRef.current !== nextLabel) {
        labelRef.current = nextLabel;
        setLabel(nextLabel);
      }
      if (nextTone !== undefined && toneRef.current !== nextTone) {
        toneRef.current = nextTone;
        setTone(nextTone);
      }
    };

    const isTextInput = (target) => {
      if (!(target instanceof Element)) return false;
      const tag = target.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
      return Boolean(target.closest('[contenteditable="true"]'));
    };

    const onMove = (event) => {
      if (isTextInput(event.target)) {
        wasHoveringRef.current = false;
        syncCursorState(false, '');
        return;
      }

      const host =
        event.target instanceof Element
          ? event.target.closest('[data-cursor-label]')
          : null;
      const nextLabel = host
        ? (host.getAttribute('data-cursor-label') || '').trim()
        : '';

      if (nextLabel) {
        const nextX = event.clientX + 14;
        const nextY = event.clientY + 14;
        if (!wasHoveringRef.current) {
          gsap.set(el, { x: nextX, y: nextY });
          wasHoveringRef.current = true;
        }
        xTo(nextX);
        yTo(nextY);
        const rawTone = host.getAttribute('data-cursor-tone') || 'apricot';
        const validTone = CURSOR_TONE_STYLES[rawTone] ? rawTone : 'apricot';
        syncCursorState(true, nextLabel, validTone);
      } else {
        wasHoveringRef.current = false;
        syncCursorState(false, '');
      }
    };

    const onLeave = () => {
      wasHoveringRef.current = false;
      syncCursorState(false, '');
    };

    window.addEventListener('pointermove', onMove, { passive: true });
    document.addEventListener('mouseleave', onLeave);
    return () => {
      window.removeEventListener('pointermove', onMove);
      document.removeEventListener('mouseleave', onLeave);
      wasHoveringRef.current = false;
      syncCursorState(false, '');
    };
  }, [enabled]);

  if (!enabled) return null;

  const palette = CURSOR_TONE_STYLES[tone] || CURSOR_TONE_STYLES.apricot;
  const hasLabel = Boolean(label);
  const showPill = visible && hasLabel;

  return (
    <div
      ref={followerRef}
      aria-hidden="true"
      className="pointer-events-none fixed top-0 left-0 z-[90] transition-opacity duration-150"
      style={{
        opacity: showPill ? 1 : 0,
      }}
    >
      {hasLabel && (
        <div
          className="flex items-center gap-2 rounded-full px-2.5 py-1 backdrop-blur-md transition-transform duration-150"
          style={{
            transform: showPill ? 'scale(1)' : 'scale(0.94)',
            backgroundColor: palette.bg,
            border: `1px solid ${palette.border}`,
            boxShadow: '0 8px 24px -6px rgba(0, 0, 0, 0.5)',
          }}
        >
          <span
            className="h-1.5 w-1.5 shrink-0 rounded-full"
            style={{ backgroundColor: palette.dot }}
          />
          <span
            className="whitespace-nowrap font-sans text-[11px] font-semibold tracking-tight"
            style={{ color: palette.text }}
          >
            {label}
          </span>
        </div>
      )}
    </div>
  );
}

export function AmbientBackground({ variant = 'landing' }) {
  if (variant === 'dashboard') {
    return (
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 top-0 z-0 h-[440px] overflow-hidden"
      >
        <div
          className="absolute inset-0"
          style={{
            background:
              'radial-gradient(ellipse 68% 55% at 50% -8%, rgba(255, 163, 68, 0.075) 0%, rgba(154, 109, 215, 0.05) 45%, transparent 80%)',
          }}
        />
        <img
          src="/media/hero-amber-grain.jpg"
          alt=""
          className="h-full w-full object-cover opacity-[0.16] mix-blend-lighten"
          style={{
            WebkitMaskImage:
              'linear-gradient(to bottom, rgba(0,0,0,0.85) 0%, rgba(0,0,0,0.3) 55%, transparent 100%)',
            maskImage:
              'linear-gradient(to bottom, rgba(0,0,0,0.85) 0%, rgba(0,0,0,0.3) 55%, transparent 100%)',
          }}
        />
      </div>
    );
  }

  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 overflow-hidden"
    >
      {/* Subtle warm-dark top ambient radial glows */}
      <div
        className="absolute -top-32 left-[-8%] h-[42rem] w-[42rem] rounded-full blur-3xl"
        style={{
          background:
            'radial-gradient(circle, oklch(0.30 0.045 55 / 0.20) 0%, transparent 70%)',
        }}
      />
      <div
        className="absolute -top-24 right-[-6%] h-[38rem] w-[38rem] rounded-full blur-3xl"
        style={{
          background:
            'radial-gradient(circle, oklch(0.28 0.045 295 / 0.16) 0%, transparent 70%)',
        }}
      />
    </div>
  );
}

export function KineticText({
  as = 'h1',
  text = '',
  accentText = '',
  split = 'words',
  className = '',
  delay = 0,
}) {
  const Component = as;
  const { prefersReducedMotion, freezeTime } = useMotion();
  const rootRef = useRef(null);

  const fullText = `${text}${accentText ? ` ${accentText}` : ''}`.trim();

  const tokenize = (str, isAccent) => {
    if (!str) return [];
    if (split === 'lines') {
      return [{ chunk: str, isAccent, trailingSpace: false }];
    }
    if (split === 'chars') {
      return Array.from(str).map((ch) => ({
        chunk: ch === ' ' ? '\u00A0' : ch,
        isAccent,
        trailingSpace: false,
      }));
    }
    const words = str.trim().split(/\s+/);
    return words.map((word, idx) => ({
      chunk: word,
      isAccent,
      trailingSpace: idx < words.length - 1,
    }));
  };

  const segments = useMemo(() => {
    const mainSegs = tokenize(text, false);
    const accentSegs = tokenize(accentText, true);
    if (mainSegs.length > 0 && accentSegs.length > 0 && split === 'words') {
      mainSegs[mainSegs.length - 1].trailingSpace = true;
    }
    return [...mainSegs, ...accentSegs];
  }, [text, accentText, split]);

  useEffect(() => {
    const root = rootRef.current;
    if (!root || prefersReducedMotion) return undefined;

    let ctx;
    let cancelled = false;

    const run = () => {
      if (cancelled || !rootRef.current) return;
      ctx = gsap.context(() => {
        const targets = root.querySelectorAll('[data-kinetic-unit]');
        if (!targets.length) return;

        const tl = gsap.timeline({ delay: freezeTime !== null ? 0 : delay });
        tl.fromTo(
          targets,
          {
            yPercent: 108,
            opacity: 0.001,
            fontVariationSettings: '"wght" 360',
          },
          {
            yPercent: 0,
            opacity: 1,
            fontVariationSettings: '"wght" 680',
            duration: 0.75,
            ease: 'power4.out',
            stagger: split === 'chars' ? 0.018 : 0.045,
          }
        );

        if (freezeTime !== null) {
          tl.pause();
          tl.seek(Math.max(0, freezeTime));
        }
      }, root);
    };

    if (freezeTime !== null) {
      run();
    } else if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(run);
    } else {
      run();
    }

    return () => {
      cancelled = true;
      if (ctx) ctx.revert();
    };
  }, [fullText, split, delay, prefersReducedMotion, freezeTime]);

  return (
    <Component ref={rootRef} aria-label={fullText} className={className}>
      <span aria-hidden="true" className="inline">
        {segments.map((seg, index) => (
          <React.Fragment key={`${seg.chunk}-${index}`}>
            <span
              className={
                split === 'lines' ? 'motion-line-mask' : 'motion-word-mask'
              }
            >
              <span
                data-kinetic-unit
                className={
                  seg.isAccent
                    ? 'font-display font-semibold tracking-[-0.03em] text-[#FFA344] inline-block will-change-transform'
                    : 'inline-block will-change-transform'
                }
              >
                {seg.chunk}
              </span>
            </span>
            {seg.trailingSpace ? ' ' : null}
          </React.Fragment>
        ))}
      </span>
    </Component>
  );
}

export function MagneticButton({
  as = 'button',
  strength = 0.2,
  cursorLabel,
  className = '',
  children,
  ...props
}) {
  const Component = as;
  const { prefersReducedMotion, freezeTime } = useMotion();
  const btnRef = useRef(null);
  const quickRef = useRef(null);

  useEffect(() => {
    const el = btnRef.current;
    if (!el || prefersReducedMotion || freezeTime !== null) return undefined;
    if (
      typeof window !== 'undefined' &&
      window.matchMedia &&
      !window.matchMedia('(pointer: fine)').matches
    ) {
      return undefined;
    }

    quickRef.current = {
      x: gsap.quickTo(el, 'x', { duration: 0.35, ease: 'power3.out' }),
      y: gsap.quickTo(el, 'y', { duration: 0.35, ease: 'power3.out' }),
    };

    return () => {
      gsap.set(el, { x: 0, y: 0 });
      quickRef.current = null;
    };
  }, [prefersReducedMotion, freezeTime]);

  const handlePointerMove = (event) => {
    props.onPointerMove?.(event);
    if (!quickRef.current || !btnRef.current) return;
    const rect = btnRef.current.getBoundingClientRect();
    const dx = (event.clientX - (rect.left + rect.width / 2)) * strength;
    const dy = (event.clientY - (rect.top + rect.height / 2)) * strength;
    const clampedX = Math.max(-10, Math.min(10, dx));
    const clampedY = Math.max(-10, Math.min(10, dy));
    quickRef.current.x(clampedX);
    quickRef.current.y(clampedY);
  };

  const handlePointerLeave = (event) => {
    props.onPointerLeave?.(event);
    if (!quickRef.current) return;
    quickRef.current.x(0);
    quickRef.current.y(0);
  };

  return (
    <Component
      ref={btnRef}
      data-cursor-label={cursorLabel || undefined}
      {...props}
      onPointerMove={handlePointerMove}
      onPointerLeave={handlePointerLeave}
      className={className}
    >
      {children}
    </Component>
  );
}
