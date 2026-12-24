import { useEffect, useMemo, useRef, useState } from 'react';
import { useFrame, useThree } from '@react-three/fiber';
import { Html } from '@react-three/drei';
import * as THREE from 'three';
import { createEarthTexture, latLonToVec3 } from './earthTextures';
import { sampleStoryState } from './keyframes';

export interface GlobeTelemetryNode {
  id: string;
  label: string;
  lat: number;
  lon: number;
  kind: 'core' | 'signal' | 'threat';
  source: string;
  detail: string;
}

export const GLOBE_NODES: GlobeTelemetryNode[] = [
  {
    id: 'n-edge-us',
    label: 'edge-gw-01',
    lat: 39.0,
    lon: -77.5,
    kind: 'core',
    source: 'Firewall',
    detail: 'Perimeter telemetry ingress & rate-limit enforcement',
  },
  {
    id: 'n-auth-eu',
    label: 'vpn-gw-01',
    lat: 50.1,
    lon: 8.7,
    kind: 'signal',
    source: 'Authentication',
    detail: 'Identity & SSO logon correlation gateway',
  },
  {
    id: 'n-dc-sg',
    label: 'dc-core-01',
    lat: 1.35,
    lon: 103.8,
    kind: 'threat',
    source: 'Endpoint + DNS',
    detail: 'Lateral SMB pivot & DNS beacon convergence target',
  },
  {
    id: 'n-soc-in',
    label: 'aegis-hub-blr',
    lat: 12.97,
    lon: 77.59,
    kind: 'core',
    source: 'Correlator',
    detail: 'Multi-source temporal DAG & triage hub',
  },
  {
    id: 'n-web-uk',
    label: 'web-edge-02',
    lat: 51.5,
    lon: -0.1,
    kind: 'threat',
    source: 'Firewall',
    detail: 'Volumetric flood & WebAttack monitoring point',
  },
  {
    id: 'n-dns-jp',
    label: 'dns-resolver-tyo',
    lat: 35.7,
    lon: 139.7,
    kind: 'signal',
    source: 'DNS',
    detail: 'Entropy & DGA query inspection sensor',
  },
  {
    id: 'n-ext-br',
    label: 'egress-gru',
    lat: -23.5,
    lon: -46.6,
    kind: 'signal',
    source: 'Network Flow',
    detail: 'CIC-IDS2017 flow anomaly collector',
  },
  {
    id: 'n-ext-au',
    label: 'sensor-syd',
    lat: -33.8,
    lon: 151.2,
    kind: 'core',
    source: 'Endpoint',
    detail: 'EDR process & script execution telemetry',
  },
  {
    id: 'n-ext-za',
    label: 'relay-jnb',
    lat: -26.2,
    lon: 28.0,
    kind: 'threat',
    source: 'Firewall',
    detail: 'External probe cluster (sandboxed)',
  },
  {
    id: 'n-ext-ca',
    label: 'collector-yyz',
    lat: 43.7,
    lon: -79.4,
    kind: 'signal',
    source: 'Network Flow',
    detail: 'Flow feature normalization collector',
  },
];

const ARC_PAIRS: Array<[number, number, boolean]> = [
  [0, 1, false],
  [1, 2, true],
  [4, 2, true],
  [0, 4, false],
  [3, 2, false],
  [3, 5, false],
  [5, 2, true],
  [6, 0, false],
  [7, 5, false],
  [8, 1, true],
  [9, 0, false],
  [3, 1, false],
];

const RADIUS = 1.95;

const ATMOSPHERE_VERTEX = `
  varying vec3 vNormal;
  varying vec3 vWorldPos;
  void main() {
    vNormal = normalize(normalMatrix * normal);
    vec4 worldPos = modelMatrix * vec4(position, 1.0);
    vWorldPos = worldPos.xyz;
    gl_Position = projectionMatrix * viewMatrix * worldPos;
  }
`;

const ATMOSPHERE_FRAGMENT = `
  uniform vec3 uColorInner;
  uniform vec3 uColorOuter;
  uniform float uIntensity;
  varying vec3 vNormal;
  void main() {
    float fresnel = pow(0.68 - dot(vNormal, vec3(0.0, 0.0, 1.0)), 3.2);
    fresnel = clamp(fresnel, 0.0, 1.0);
    vec3 color = mix(uColorInner, uColorOuter, fresnel);
    gl_FragColor = vec4(color, fresnel * uIntensity);
  }
`;

interface HolographicEarthProps {
  scrollProgressRef: React.MutableRefObject<number>;
  reducedMotion: boolean;
  selectedNodeId: string | null;
  signalFilter: 'all' | 'threat' | 'core';
  dragOffsetRef: React.MutableRefObject<{ yaw: number; pitch: number }>;
  onSelectNode: (node: GlobeTelemetryNode | null) => void;
  onBeatChange?: (beatIndex: number) => void;
  interactive?: boolean;
}

export function HolographicEarth({
  scrollProgressRef,
  reducedMotion,
  selectedNodeId,
  signalFilter,
  dragOffsetRef,
  onSelectNode,
  onBeatChange,
  interactive = true,
}: HolographicEarthProps) {
  const { camera, pointer } = useThree();
  const groupRef = useRef<THREE.Group>(null);
  const ringARef = useRef<THREE.Mesh>(null);
  const ringBRef = useRef<THREE.Mesh>(null);
  const arcMaterialsRef = useRef<THREE.LineBasicMaterial[]>([]);
  const pulseMeshesRef = useRef<Array<THREE.Mesh | null>>([]);
  const threatHalosRef = useRef<Array<THREE.Mesh | null>>([]);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const lookAtVec = useMemo(() => new THREE.Vector3(), []);
  const targetCamVec = useMemo(() => new THREE.Vector3(), []);
  const lastBeatRef = useRef(-1);

  const earthTexture = useMemo(() => createEarthTexture(), []);

  const atmosphereMaterial = useMemo(
    () =>
      new THREE.ShaderMaterial({
        vertexShader: ATMOSPHERE_VERTEX,
        fragmentShader: ATMOSPHERE_FRAGMENT,
        uniforms: {
          uColorInner: { value: new THREE.Color('#287BFF') },
          uColorOuter: { value: new THREE.Color('#00D6FF') },
          uIntensity: { value: 0.72 },
        },
        blending: THREE.AdditiveBlending,
        side: THREE.BackSide,
        transparent: true,
        depthWrite: false,
      }),
    [],
  );

  // Subtle ambient dust particles
  const starGeo = useMemo(() => {
    const count = 480;
    const pos = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      const r = 6.5 + Math.random() * 14;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      pos[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      pos[i * 3 + 1] = r * Math.cos(phi);
      pos[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
    }
    const geo = new THREE.BufferGeometry();
    geo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
    return geo;
  }, []);

  // Precompute node positions & curved orbital arcs
  const nodePositions = useMemo(
    () => GLOBE_NODES.map((n) => latLonToVec3(n.lat, n.lon, RADIUS + 0.025)),
    [],
  );

  const arcs = useMemo(() => {
    return ARC_PAIRS.map(([fromIdx, toIdx, isThreat], idx) => {
      const a = nodePositions[fromIdx];
      const b = nodePositions[toIdx];
      const mid = a.clone().add(b).multiplyScalar(0.5);
      const dist = a.distanceTo(b);
      mid.normalize().multiplyScalar(RADIUS + 0.28 + dist * 0.22);
      const curve = new THREE.QuadraticBezierCurve3(a, mid, b);
      const pts = curve.getPoints(44);
      const geometry = new THREE.BufferGeometry().setFromPoints(pts);
      const material = new THREE.LineBasicMaterial({
        color: isThreat ? '#FF4057' : idx % 2 === 0 ? '#00D6FF' : '#287BFF',
        transparent: true,
        opacity: isThreat ? 0.55 : 0.45,
        depthWrite: false,
      });
      return { curve, geometry, material, isThreat, speed: 0.16 + (idx % 4) * 0.045, offset: idx * 0.17 };
    });
  }, [nodePositions]);

  // Dispose GPU assets cleanly on unmount
  useEffect(() => {
    return () => {
      earthTexture.dispose();
      atmosphereMaterial.dispose();
      starGeo.dispose();
      arcs.forEach((a) => {
        a.geometry.dispose();
        a.material.dispose();
      });
    };
  }, [earthTexture, atmosphereMaterial, starGeo, arcs]);

  arcMaterialsRef.current = arcs.map((a) => a.material);

  useFrame((state, delta) => {
    const dt = Math.min(delta, 0.05);
    const t = state.clock.elapsedTime;
    const story = sampleStoryState(scrollProgressRef.current);

    if (story.activeBeatIndex !== lastBeatRef.current) {
      lastBeatRef.current = story.activeBeatIndex;
      onBeatChange?.(story.activeBeatIndex);
    }

    // Smooth camera interpolation with gentle cursor parallax
    const px = interactive && !reducedMotion ? pointer.x * 0.35 : 0;
    const py = interactive && !reducedMotion ? pointer.y * 0.22 : 0;
    targetCamVec.set(story.camera[0] + px, story.camera[1] + py, story.camera[2]);
    camera.position.lerp(targetCamVec, reducedMotion ? 1 : Math.min(1, dt * 3.8));
    lookAtVec.lerp(new THREE.Vector3(...story.lookAt), reducedMotion ? 1 : Math.min(1, dt * 3.8));
    camera.lookAt(lookAtVec);

    // Globe rotation (combines story keyframe + gentle drift + user pointer drag)
    if (groupRef.current) {
      const drift = reducedMotion ? 0 : t * 0.075;
      groupRef.current.rotation.y = THREE.MathUtils.lerp(
        groupRef.current.rotation.y,
        story.globeRotationY + drift + dragOffsetRef.current.yaw,
        reducedMotion ? 1 : Math.min(1, dt * 4.2),
      );
      groupRef.current.rotation.x = THREE.MathUtils.lerp(
        groupRef.current.rotation.x,
        0.18 + dragOffsetRef.current.pitch + (reducedMotion ? 0 : pointer.y * 0.06),
        reducedMotion ? 1 : Math.min(1, dt * 3.2),
      );
    }

    // Orbital rings opacity & subtle spin
    if (ringARef.current) {
      ringARef.current.rotation.z = reducedMotion ? 0.3 : t * 0.09;
      (ringARef.current.material as THREE.MeshBasicMaterial).opacity = 0.08 + story.ringOpacity * 0.22;
    }
    if (ringBRef.current) {
      ringBRef.current.rotation.z = reducedMotion ? -0.4 : -t * 0.065;
      (ringBRef.current.material as THREE.MeshBasicMaterial).opacity = 0.05 + story.ringOpacity * 0.16;
    }

    // Arc opacity & travelling signal packets (respects signalFilter)
    arcs.forEach((arc, i) => {
      const mat = arcMaterialsRef.current[i];
      const matchesFilter =
        signalFilter === 'all' ||
        (signalFilter === 'threat' && arc.isThreat) ||
        (signalFilter === 'core' && !arc.isThreat);
      if (mat) {
        const baseOp = arc.isThreat
          ? 0.14 + story.threatIntensity * 0.76
          : 0.16 + story.arcOpacity * 0.58;
        mat.opacity = matchesFilter ? baseOp : 0.04;
      }
      const mesh = pulseMeshesRef.current[i];
      if (mesh) {
        mesh.visible = matchesFilter;
        const u = reducedMotion ? (arc.offset % 1) : (t * arc.speed + arc.offset) % 1;
        mesh.position.copy(arc.curve.getPointAt(u));
        const s = arc.isThreat ? 0.85 + story.threatIntensity * 0.55 : 0.78 + story.arcOpacity * 0.3;
        mesh.scale.setScalar(s);
      }
    });

    // Threat node pulse
    threatHalosRef.current.forEach((halo, i) => {
      if (!halo) return;
      const pulse = reducedMotion ? 1.2 : 1 + Math.sin(t * 2.8 + i) * 0.35;
      halo.scale.setScalar(pulse * (0.9 + story.threatIntensity * 0.7));
      (halo.material as THREE.MeshBasicMaterial).opacity = 0.12 + story.threatIntensity * 0.38;
    });
  });

  return (
    <>
      <ambientLight intensity={0.45} color="#7ea8ff" />
      <directionalLight position={[6, 4, 5]} intensity={1.35} color="#c7e4ff" />
      <pointLight position={[-5, -2, -4]} intensity={0.7} color="#00D6FF" />

      {/* Subtle ambient star / dust field */}
      <points geometry={starGeo}>
        <pointsMaterial
          color="#92b4e8"
          size={0.032}
          transparent
          opacity={0.42}
          sizeAttenuation
          depthWrite={false}
        />
      </points>

      {/* Main globe group */}
      <group ref={groupRef}>
        {/* Core holographic sphere */}
        <mesh>
          <sphereGeometry args={[RADIUS, 64, 64]} />
          <meshStandardMaterial
            map={earthTexture}
            color="#d9ecff"
            emissive="#092147"
            emissiveIntensity={0.65}
            roughness={0.48}
            metalness={0.28}
          />
        </mesh>

        {/* Subtle wireframe graticule shell */}
        <mesh>
          <sphereGeometry args={[RADIUS + 0.012, 32, 24]} />
          <meshBasicMaterial
            color="#287BFF"
            wireframe
            transparent
            opacity={0.065}
            depthWrite={false}
          />
        </mesh>

        {/* Atmospheric Fresnel rim glow */}
        <mesh material={atmosphereMaterial}>
          <sphereGeometry args={[RADIUS + 0.28, 64, 64]} />
        </mesh>

        {/* Tilted orbital telemetry rings */}
        <mesh ref={ringARef} rotation={[Math.PI * 0.44, 0.2, 0]}>
          <torusGeometry args={[RADIUS + 0.62, 0.008, 8, 128]} />
          <meshBasicMaterial color="#00D6FF" transparent opacity={0.24} depthWrite={false} />
        </mesh>
        <mesh ref={ringBRef} rotation={[Math.PI * 0.54, -0.35, 0.2]}>
          <torusGeometry args={[RADIUS + 0.92, 0.006, 8, 128]} />
          <meshBasicMaterial color="#287BFF" transparent opacity={0.14} depthWrite={false} />
        </mesh>

        {/* Curved orbital arcs + travelling signal particles */}
        {arcs.map((arc, i) => (
          <group key={i}>
            <line>
              <primitive object={arc.geometry} attach="geometry" />
              <primitive object={arc.material} attach="material" />
            </line>
            <mesh
              ref={(el) => {
                pulseMeshesRef.current[i] = el;
              }}
            >
              <sphereGeometry args={[0.028, 10, 10]} />
              <meshBasicMaterial
                color={arc.isThreat ? '#FF4057' : '#00D6FF'}
                transparent
                opacity={0.95}
              />
            </mesh>
          </group>
        ))}

        {/* Interactive surface nodes */}
        {GLOBE_NODES.map((node, i) => {
          const pos = nodePositions[i];
          const isThreat = node.kind === 'threat';
          const isSelected = selectedNodeId === node.id;
          const isHovered = hoveredNodeId === node.id;
          const color = isThreat ? '#FF4057' : node.kind === 'core' ? '#00D6FF' : '#287BFF';
          const dimmedByFilter =
            (signalFilter === 'threat' && !isThreat) ||
            (signalFilter === 'core' && isThreat);
          return (
            <group key={node.id} position={pos}>
              <mesh
                onClick={(e) => {
                  e.stopPropagation();
                  onSelectNode(isSelected ? null : node);
                }}
                onPointerOver={(e) => {
                  e.stopPropagation();
                  setHoveredNodeId(node.id);
                  document.body.style.cursor = 'pointer';
                }}
                onPointerOut={() => {
                  setHoveredNodeId((prev) => (prev === node.id ? null : prev));
                  document.body.style.cursor = 'auto';
                }}
              >
                <sphereGeometry
                  args={[isSelected ? 0.074 : isHovered ? 0.062 : isThreat ? 0.05 : 0.04, 16, 16]}
                />
                <meshBasicMaterial
                  color={color}
                  transparent={dimmedByFilter}
                  opacity={dimmedByFilter ? 0.25 : 1}
                />
              </mesh>
              {isThreat && (
                <mesh
                  ref={(el) => {
                    threatHalosRef.current[i] = el;
                  }}
                >
                  <sphereGeometry args={[0.095, 16, 16]} />
                  <meshBasicMaterial
                    color="#FF4057"
                    transparent
                    opacity={dimmedByFilter ? 0.06 : 0.28}
                    depthWrite={false}
                  />
                </mesh>
              )}
              {isHovered && (
                <Html distanceFactor={8} position={[0, 0.16, 0]} center>
                  <div className="pointer-events-none whitespace-nowrap rounded-md border border-[#287BFF]/45 bg-[#0A0F18]/94 px-2.5 py-1.5 text-left shadow-2xl backdrop-blur-md">
                    <div className="flex items-center gap-1.5">
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ backgroundColor: color }}
                      />
                      <span className="font-mono text-[10px] font-medium text-[#F5F7FA]">
                        {node.label}
                      </span>
                      <span className="font-mono text-[9px] uppercase text-[#00D6FF]">
                        · {node.source}
                      </span>
                    </div>
                  </div>
                </Html>
              )}
            </group>
          );
        })}
      </group>

      {/* Reflective dark platform plane below globe */}
      <mesh position={[0, -2.65, 0]} rotation={[-Math.PI / 2, 0, 0]}>
        <circleGeometry args={[6.5, 64]} />
        <meshStandardMaterial
          color="#060a12"
          roughness={0.32}
          metalness={0.78}
          transparent
          opacity={0.62}
        />
      </mesh>
      <mesh position={[0, -2.63, 0]} rotation={[-Math.PI / 2, 0, 0]}>
        <ringGeometry args={[2.1, 2.13, 96]} />
        <meshBasicMaterial color="#287BFF" transparent opacity={0.18} />
      </mesh>
    </>
  );
}
