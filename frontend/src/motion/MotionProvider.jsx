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
    bg: 'rgba(255, 241, 232, 0.92)',
    border: 'rgba(224, 109, 59, 0.42)',
    dot: '#E06D3B',
    text: '#7A3013',
  },
  lavender: {
    bg: 'rgba(244, 239, 255, 0.92)',
    border: 'rgba(124, 92, 191, 0.4)',
    dot: '#7C5CBF',
    text: '#47307A',
  },
  sky: {
    bg: 'rgba(236, 247, 252, 0.92)',
    border: 'rgba(43, 122, 158, 0.38)',
    dot: '#2B7A9E',
    text: '#1B4E66',
  },
  mint: {
    bg: 'rgba(235, 249, 243, 0.92)',
    border: 'rgba(46, 139, 110, 0.38)',
    dot: '#2E8B6E',
    text: '#195744',
  },
  rose: {
    bg: 'rgba(254, 239, 241, 0.92)',
    border: 'rgba(200, 75, 90, 0.4)',
    dot: '#C84B5A',
    text: '#7B2330',
  },
};

export function CustomCursor() {
  const { prefersReducedMotion, freezeTime } = useMotion();
  const followerRef = useRef(null);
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

    const xTo = gsap.quickTo(el, 'x', { duration: 0.28, ease: 'power3.out' });
    const yTo = gsap.quickTo(el, 'y', { duration: 0.28, ease: 'power3.out' });

    const isTextInput = (target) => {
      if (!(target instanceof Element)) return false;
      const tag = target.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
      return Boolean(target.closest('[contenteditable="true"]'));
    };

    const onMove = (event) => {
      if (isTextInput(event.target)) {
        setVisible(false);
        return;
      }
      setVisible(true);
      xTo(event.clientX + 14);
      yTo(event.clientY + 14);

      const host =
        event.target instanceof Element
          ? event.target.closest('[data-cursor-label]')
          : null;
      if (host) {
        const nextLabel = host.getAttribute('data-cursor-label') || '';
        const nextTone = host.getAttribute('data-cursor-tone') || 'apricot';
        setLabel(nextLabel);
        setTone(CURSOR_TONE_STYLES[nextTone] ? nextTone : 'apricot');
      } else {
        setLabel('');
      }
    };

    const onLeave = () => setVisible(false);

    window.addEventListener('pointermove', onMove, { passive: true });
    document.addEventListener('mouseleave', onLeave);
    return () => {
      window.removeEventListener('pointermove', onMove);
      document.removeEventListener('mouseleave', onLeave);
    };
  }, [enabled]);

  if (!enabled) return null;

  const palette = CURSOR_TONE_STYLES[tone] || CURSOR_TONE_STYLES.apricot;
  const hasLabel = Boolean(label);

  return (
    <div
      ref={followerRef}
      aria-hidden="true"
      className="pointer-events-none fixed top-0 left-0 z-[90] transition-opacity duration-200"
      style={{
        opacity: visible ? 1 : 0,
        transform: 'translate3d(-100px, -100px, 0)',
      }}
    >
      <div
        className="flex items-center gap-2 rounded-full backdrop-blur-md transition-all duration-200"
        style={{
          padding: hasLabel ? '5px 11px' : '0px',
          width: hasLabel ? 'auto' : '11px',
          height: hasLabel ? 'auto' : '11px',
          backgroundColor: hasLabel ? palette.bg : 'rgba(224, 109, 59, 0.24)',
          border: `1px solid ${hasLabel ? palette.border : 'rgba(224, 109, 59, 0.5)'}`,
          boxShadow: '0 6px 20px -6px rgba(26, 24, 22, 0.16)',
        }}
      >
        {hasLabel && (
          <>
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
          </>
        )}
      </div>
    </div>
  );
}

const CONSTELLATION_NODES = Array.from({ length: 18 }, (_, index) => {
  const col = index % 6;
  const row = Math.floor(index / 6);
  const colors = [
    'rgba(224, 109, 59, 0.34)',
    'rgba(124, 92, 191, 0.30)',
    'rgba(43, 122, 158, 0.28)',
    'rgba(46, 139, 110, 0.30)',
  ];
  return {
    id: index,
    bx: 0.08 + col * 0.165 + ((index * 17) % 7) * 0.01,
    by: 0.14 + row * 0.31 + ((index * 13) % 5) * 0.015,
    rx: 0.018 + (index % 3) * 0.008,
    ry: 0.02 + (index % 4) * 0.007,
    phaseOffset: (index * Math.PI * 2) / 9,
    radius: 2 + (index % 3) * 0.9,
    color: colors[index % colors.length],
  };
});

export function AmbientBackground({ variant = 'landing' }) {
  const { prefersReducedMotion, freezeTime } = useMotion();
  const containerRef = useRef(null);
  const canvasRef = useRef(null);
  const isVisibleRef = useRef(true);

  useEffect(() => {
    const container = containerRef.current;
    const canvas = canvasRef.current;
    if (!container || !canvas) return undefined;

    const ctx = canvas.getContext('2d');
    if (!ctx) return undefined;

    let width = 0;
    let height = 0;
    let dpr = 1;
    let rafId = 0;
    const startTime = performance.now();

    const resize = () => {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = container.clientWidth || window.innerWidth;
      height = container.clientHeight || window.innerHeight;
      canvas.width = Math.max(1, Math.floor(width * dpr));
      canvas.height = Math.max(1, Math.floor(height * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const drawFrame = (seconds) => {
      ctx.clearRect(0, 0, width, height);
      const period = 16;
      const phase = ((seconds % period) / period) * Math.PI * 2;
      const nodeAlphaScale = variant === 'dashboard' ? 0.45 : 0.95;

      const pts = CONSTELLATION_NODES.map((n) => ({
        x: (n.bx + Math.sin(phase + n.phaseOffset) * n.rx) * width,
        y: (n.by + Math.cos(phase * 1 + n.phaseOffset * 1.1) * n.ry) * height,
        radius: n.radius,
        color: n.color,
      }));

      ctx.lineWidth = 1;
      for (let i = 0; i < pts.length; i += 1) {
        for (let j = i + 1; j < pts.length; j += 1) {
          const dx = pts[i].x - pts[j].x;
          const dy = pts[i].y - pts[j].y;
          const dist = Math.hypot(dx, dy);
          if (dist < 190) {
            const alpha = (1 - dist / 190) * 0.08 * nodeAlphaScale;
            ctx.strokeStyle = `rgba(92, 82, 72, ${alpha.toFixed(4)})`;
            ctx.beginPath();
            ctx.moveTo(pts[i].x, pts[i].y);
            ctx.lineTo(pts[j].x, pts[j].y);
            ctx.stroke();
          }
        }
      }

      for (const p of pts) {
        ctx.save();
        ctx.globalAlpha = nodeAlphaScale;
        ctx.fillStyle = p.color;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }
    };

    resize();

    const observer = new IntersectionObserver(
      ([entry]) => {
        isVisibleRef.current = Boolean(entry?.isIntersecting);
      },
      { threshold: 0.01 }
    );
    observer.observe(container);

    const onVisibility = () => {
      if (document.hidden) {
        cancelAnimationFrame(rafId);
      } else if (!prefersReducedMotion && freezeTime === null) {
        rafId = requestAnimationFrame(loop);
      }
    };

    const loop = (now) => {
      if (!document.hidden && isVisibleRef.current) {
        drawFrame((now - startTime) / 1000);
      }
      rafId = requestAnimationFrame(loop);
    };

    window.addEventListener('resize', resize, { passive: true });
    document.addEventListener('visibilitychange', onVisibility);

    if (freezeTime !== null) {
      drawFrame(freezeTime);
    } else if (prefersReducedMotion) {
      drawFrame(0);
    } else {
      drawFrame(0);
      rafId = requestAnimationFrame(loop);
    }

    return () => {
      cancelAnimationFrame(rafId);
      observer.disconnect();
      window.removeEventListener('resize', resize);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [variant, prefersReducedMotion, freezeTime]);

  const isDashboard = variant === 'dashboard';

  return (
    <div
      ref={containerRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 overflow-hidden"
    >
      {/* Soft OKLCH dawn radial washes */}
      <div
        className="absolute -top-32 left-[-8%] h-[42rem] w-[42rem] rounded-full blur-3xl"
        style={{
          opacity: isDashboard ? 0.28 : 0.56,
          background:
            'radial-gradient(circle, oklch(0.92 0.065 48 / 0.72) 0%, transparent 70%)',
        }}
      />
      <div
        className="absolute -top-24 right-[-6%] h-[38rem] w-[38rem] rounded-full blur-3xl"
        style={{
          opacity: isDashboard ? 0.22 : 0.48,
          background:
            'radial-gradient(circle, oklch(0.92 0.052 295 / 0.65) 0%, transparent 70%)',
        }}
      />
      {!isDashboard && (
        <div
          className="absolute top-[38%] left-[26%] h-[34rem] w-[34rem] rounded-full blur-3xl"
          style={{
            opacity: 0.36,
            background:
              'radial-gradient(circle, oklch(0.93 0.045 162 / 0.55) 0%, transparent 72%)',
          }}
        />
      )}
      <canvas ref={canvasRef} className="absolute inset-0 h-full w-full" />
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
                    ? 'font-editorial italic font-normal inline-block will-change-transform'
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
