export interface StoryBeat {
  id: string;
  number: string;
  label: string;
  start: number;
  end: number;
  headline: string;
  subcopy: string;
  camera: [number, number, number];
  lookAt: [number, number, number];
  globeRotationY: number;
  arcOpacity: number;
  threatIntensity: number;
  ringOpacity: number;
  panelOpacity: number;
  dimBackdrop: number;
  align: 'left' | 'right' | 'center';
}

export const STORY_BEATS: StoryBeat[] = [
  {
    id: 'orbit',
    number: '01',
    label: 'THE ORBIT',
    start: 0.0,
    end: 0.2,
    headline: 'See Beyond the Noise.',
    subcopy: 'Autonomous intelligence for a world of evolving, fragmented telemetry.',
    camera: [0, 0.25, 6.4],
    lookAt: [0, 0, 0],
    globeRotationY: 0.2,
    arcOpacity: 0.28,
    threatIntensity: 0.12,
    ringOpacity: 0.22,
    panelOpacity: 0,
    dimBackdrop: 0,
    align: 'center',
  },
  {
    id: 'signal',
    number: '02',
    label: 'THE SIGNAL',
    start: 0.2,
    end: 0.4,
    headline: 'Every Signal Has a Story.',
    subcopy:
      'Firewall, authentication, DNS, and endpoint logs normalized into a unified defensive fabric.',
    camera: [-1.45, 0.55, 5.1],
    lookAt: [0.35, 0.05, 0],
    globeRotationY: 1.35,
    arcOpacity: 0.85,
    threatIntensity: 0.28,
    ringOpacity: 0.5,
    panelOpacity: 0.35,
    dimBackdrop: 0.05,
    align: 'left',
  },
  {
    id: 'threat',
    number: '03',
    label: 'THE THREAT',
    start: 0.4,
    end: 0.6,
    headline: 'Connect What Others Miss.',
    subcopy:
      'Burst deduplication collapses noise while convergent paths expose slow, multi-stage intrusions.',
    camera: [1.55, 0.72, 4.45],
    lookAt: [-0.25, 0.1, 0],
    globeRotationY: 2.55,
    arcOpacity: 1.0,
    threatIntensity: 1.0,
    ringOpacity: 0.72,
    panelOpacity: 0.75,
    dimBackdrop: 0.1,
    align: 'right',
  },
  {
    id: 'intelligence',
    number: '04',
    label: 'THE INTELLIGENCE',
    start: 0.6,
    end: 0.8,
    headline: 'From Fragmented Alerts to Connected Intelligence.',
    subcopy:
      'Directed causal graphs map every hop to verified MITRE ATT&CK techniques and root-cause timelines.',
    camera: [0.25, 1.55, 5.25],
    lookAt: [0, -0.05, 0],
    globeRotationY: 3.7,
    arcOpacity: 0.9,
    threatIntensity: 0.78,
    ringOpacity: 1.0,
    panelOpacity: 1.0,
    dimBackdrop: 0.18,
    align: 'left',
  },
  {
    id: 'response',
    number: '05',
    label: 'THE RESPONSE',
    start: 0.8,
    end: 1.0,
    headline: 'Intelligence Into Action.',
    subcopy: 'Investigate. Understand. Respond — with human-approved sandbox containment.',
    camera: [0, 0.55, 6.8],
    lookAt: [0, -0.15, 0],
    globeRotationY: 4.55,
    arcOpacity: 0.45,
    threatIntensity: 0.42,
    ringOpacity: 0.55,
    panelOpacity: 0.2,
    dimBackdrop: 0.45,
    align: 'center',
  },
];

function lerp(a: number, b: number, t: number) {
  return a + (b - a) * t;
}

function smoothstep(t: number) {
  const c = Math.max(0, Math.min(1, t));
  return c * c * (3 - 2 * c);
}

export interface InterpolatedSceneState {
  camera: [number, number, number];
  lookAt: [number, number, number];
  globeRotationY: number;
  arcOpacity: number;
  threatIntensity: number;
  ringOpacity: number;
  panelOpacity: number;
  dimBackdrop: number;
  activeBeatIndex: number;
}

export function sampleStoryState(progress: number): InterpolatedSceneState {
  const p = Math.max(0, Math.min(1, progress));
  // Centers of each beat
  const anchors = STORY_BEATS.map((b) => (b.start + b.end) / 2);

  let activeBeatIndex = 0;
  for (let i = 0; i < STORY_BEATS.length; i++) {
    if (p >= STORY_BEATS[i].start) activeBeatIndex = i;
  }

  if (p <= anchors[0]) {
    const b = STORY_BEATS[0];
    return {
      camera: [...b.camera],
      lookAt: [...b.lookAt],
      globeRotationY: b.globeRotationY,
      arcOpacity: b.arcOpacity,
      threatIntensity: b.threatIntensity,
      ringOpacity: b.ringOpacity,
      panelOpacity: b.panelOpacity,
      dimBackdrop: b.dimBackdrop,
      activeBeatIndex: 0,
    };
  }
  if (p >= anchors[anchors.length - 1]) {
    const b = STORY_BEATS[STORY_BEATS.length - 1];
    return {
      camera: [...b.camera],
      lookAt: [...b.lookAt],
      globeRotationY: b.globeRotationY,
      arcOpacity: b.arcOpacity,
      threatIntensity: b.threatIntensity,
      ringOpacity: b.ringOpacity,
      panelOpacity: b.panelOpacity,
      dimBackdrop: b.dimBackdrop,
      activeBeatIndex: STORY_BEATS.length - 1,
    };
  }

  let idx = 0;
  for (let i = 0; i < anchors.length - 1; i++) {
    if (p >= anchors[i] && p <= anchors[i + 1]) {
      idx = i;
      break;
    }
  }
  const a = STORY_BEATS[idx];
  const b = STORY_BEATS[idx + 1];
  const localT = smoothstep((p - anchors[idx]) / (anchors[idx + 1] - anchors[idx]));

  return {
    camera: [
      lerp(a.camera[0], b.camera[0], localT),
      lerp(a.camera[1], b.camera[1], localT),
      lerp(a.camera[2], b.camera[2], localT),
    ],
    lookAt: [
      lerp(a.lookAt[0], b.lookAt[0], localT),
      lerp(a.lookAt[1], b.lookAt[1], localT),
      lerp(a.lookAt[2], b.lookAt[2], localT),
    ],
    globeRotationY: lerp(a.globeRotationY, b.globeRotationY, localT),
    arcOpacity: lerp(a.arcOpacity, b.arcOpacity, localT),
    threatIntensity: lerp(a.threatIntensity, b.threatIntensity, localT),
    ringOpacity: lerp(a.ringOpacity, b.ringOpacity, localT),
    panelOpacity: lerp(a.panelOpacity, b.panelOpacity, localT),
    dimBackdrop: lerp(a.dimBackdrop, b.dimBackdrop, localT),
    activeBeatIndex,
  };
}
