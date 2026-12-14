import { useEffect, useRef, useState } from 'react';

export function useAnimatedNumber(target: number, durationMs = 260): number {
  const [display, setDisplay] = useState<number>(target);
  const currentRef = useRef<number>(target);

  useEffect(() => {
    const prefersReduced =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (prefersReduced || !Number.isFinite(target)) {
      currentRef.current = target;
      setDisplay(target);
      return;
    }

    const startVal = currentRef.current;
    const delta = target - startVal;
    if (Math.abs(delta) < 0.0001) {
      currentRef.current = target;
      setDisplay(target);
      return;
    }

    let rafId = 0;
    const t0 = performance.now();

    const step = (now: number) => {
      const elapsed = Math.min(1, (now - t0) / durationMs);
      const eased = 1 - Math.pow(1 - elapsed, 3);
      const next = startVal + delta * eased;
      currentRef.current = next;
      setDisplay(next);
      if (elapsed < 1) {
        rafId = requestAnimationFrame(step);
      } else {
        currentRef.current = target;
        setDisplay(target);
      }
    };

    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [target, durationMs]);

  return display;
}
