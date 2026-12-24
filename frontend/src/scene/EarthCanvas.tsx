import React, { useEffect, useRef, useState } from 'react';
import { Canvas } from '@react-three/fiber';
import { HolographicEarth, type GlobeTelemetryNode } from './HolographicEarth';

interface EarthCanvasProps {
  scrollProgressRef: React.MutableRefObject<number>;
  selectedNodeId: string | null;
  signalFilter: 'all' | 'threat' | 'core';
  onSelectNode: (node: GlobeTelemetryNode | null) => void;
  onBeatChange?: (beatIndex: number) => void;
}

class WebGLErrorBoundary extends React.Component<
  { children: React.ReactNode; fallback: React.ReactNode },
  { hasError: boolean }
> {
  constructor(props: { children: React.ReactNode; fallback: React.ReactNode }) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  render() {
    if (this.state.hasError) return this.props.fallback;
    return this.props.children;
  }
}

function EarthSvgFallback() {
  return (
    <div className="flex h-full w-full items-center justify-center bg-[#05070B]">
      <svg
        viewBox="0 0 420 420"
        className="h-[min(78vw,560px)] w-[min(78vw,560px)] opacity-90"
        aria-label="AEGIS holographic globe fallback"
      >
        <defs>
          <radialGradient id="aegisGlobeGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#0e2a5c" stopOpacity="0.6" />
            <stop offset="68%" stopColor="#07152e" stopOpacity="0.92" />
            <stop offset="92%" stopColor="#00D6FF" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#05070B" stopOpacity="0" />
          </radialGradient>
        </defs>
        <circle cx="210" cy="210" r="185" fill="url(#aegisGlobeGlow)" />
        <circle cx="210" cy="210" r="142" fill="#071226" stroke="#287BFF" strokeOpacity="0.5" strokeWidth="1.2" />
        <ellipse cx="210" cy="210" rx="142" ry="54" fill="none" stroke="#287BFF" strokeOpacity="0.25" />
        <ellipse cx="210" cy="210" rx="54" ry="142" fill="none" stroke="#287BFF" strokeOpacity="0.25" />
        <ellipse cx="210" cy="210" rx="185" ry="44" fill="none" stroke="#00D6FF" strokeOpacity="0.3" transform="rotate(-18 210 210)" />
        <circle cx="165" cy="175" r="4" fill="#00D6FF" />
        <circle cx="255" cy="155" r="4" fill="#287BFF" />
        <circle cx="275" cy="235" r="5" fill="#FF4057" />
        <path d="M165 175 Q215 110 255 155" fill="none" stroke="#00D6FF" strokeOpacity="0.7" strokeWidth="1.3" />
        <path d="M255 155 Q290 190 275 235" fill="none" stroke="#FF4057" strokeOpacity="0.75" strokeWidth="1.4" />
      </svg>
    </div>
  );
}

function supportsWebGL(): boolean {
  try {
    const canvas = document.createElement('canvas');
    return Boolean(
      window.WebGLRenderingContext &&
        (canvas.getContext('webgl') || canvas.getContext('experimental-webgl')),
    );
  } catch {
    return false;
  }
}

export function EarthCanvas({
  scrollProgressRef,
  selectedNodeId,
  signalFilter,
  onSelectNode,
  onBeatChange,
}: EarthCanvasProps) {
  const [webglReady, setWebglReady] = useState<boolean>(true);
  const [reducedMotion, setReducedMotion] = useState(false);
  const dragOffsetRef = useRef({ yaw: 0, pitch: 0 });
  const dragStartRef = useRef<{ x: number; y: number; yaw: number; pitch: number } | null>(null);

  useEffect(() => {
    setWebglReady(supportsWebGL());
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setReducedMotion(mq.matches);
    const handler = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, []);

  if (!webglReady) {
    return <EarthSvgFallback />;
  }

  return (
    <WebGLErrorBoundary fallback={<EarthSvgFallback />}>
      <div
        className="h-full w-full cursor-grab active:cursor-grabbing"
        onPointerDown={(e) => {
          dragStartRef.current = {
            x: e.clientX,
            y: e.clientY,
            yaw: dragOffsetRef.current.yaw,
            pitch: dragOffsetRef.current.pitch,
          };
        }}
        onPointerMove={(e) => {
          if (!dragStartRef.current) return;
          const dx = e.clientX - dragStartRef.current.x;
          const dy = e.clientY - dragStartRef.current.y;
          dragOffsetRef.current = {
            yaw: dragStartRef.current.yaw + dx * 0.0055,
            pitch: Math.max(-0.55, Math.min(0.55, dragStartRef.current.pitch + dy * 0.0035)),
          };
        }}
        onPointerUp={() => {
          dragStartRef.current = null;
        }}
        onPointerLeave={() => {
          dragStartRef.current = null;
        }}
      >
        <Canvas
          dpr={[1, 2]}
          camera={{ position: [0, 0.25, 6.4], fov: 42, near: 0.1, far: 100 }}
          gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
          onPointerMissed={() => onSelectNode(null)}
          className="h-full w-full"
        >
          <color attach="background" args={['#05070B']} />
          <fog attach="fog" args={['#05070B', 9, 24]} />
          <HolographicEarth
            scrollProgressRef={scrollProgressRef}
            reducedMotion={reducedMotion}
            selectedNodeId={selectedNodeId}
            signalFilter={signalFilter}
            dragOffsetRef={dragOffsetRef}
            onSelectNode={onSelectNode}
            onBeatChange={onBeatChange}
          />
        </Canvas>
      </div>
    </WebGLErrorBoundary>
  );
}
