import * as THREE from 'three';

/**
 * Simplified low-vertex continental outlines in [lon, lat] degrees so the
 * procedural holographic Earth texture renders crisp recognizable landmasses
 * completely offline with zero external image fetches.
 */
const CONTINENTS: Array<Array<[number, number]>> = [
  // North America
  [
    [-168, 66], [-140, 70], [-115, 70], [-92, 68], [-78, 62], [-64, 58],
    [-55, 48], [-66, 44], [-74, 40], [-81, 31], [-82, 25], [-90, 29],
    [-97, 26], [-96, 19], [-87, 21], [-83, 10], [-78, 8], [-82, 8],
    [-87, 13], [-93, 15], [-105, 20], [-112, 28], [-118, 34], [-125, 43],
    [-128, 50], [-138, 58], [-152, 60], [-164, 56],
  ],
  // Greenland
  [
    [-52, 60], [-42, 60], [-30, 68], [-19, 77], [-24, 82], [-50, 82],
    [-68, 78], [-58, 70],
  ],
  // South America
  [
    [-78, 9], [-70, 12], [-60, 8], [-50, 1], [-40, -3], [-35, -8],
    [-39, -15], [-42, -23], [-52, -34], [-62, -40], [-66, -48], [-70, -55],
    [-75, -50], [-73, -38], [-71, -24], [-80, -6], [-80, 2],
  ],
  // Europe
  [
    [-9, 37], [-9, 43], [-2, 43], [2, 51], [8, 54], [10, 58], [5, 61],
    [14, 68], [28, 71], [38, 66], [42, 60], [38, 48], [29, 46], [26, 40],
    [20, 39], [16, 41], [12, 44], [5, 43], [0, 39], [-5, 36],
  ],
  // UK
  [
    [-6, 50], [2, 51], [1, 55], [-3, 58], [-6, 57], [-5, 52],
  ],
  // Africa
  [
    [-17, 15], [-13, 27], [-6, 35], [10, 37], [15, 32], [25, 32], [33, 31],
    [39, 20], [43, 12], [51, 11], [47, 2], [41, -7], [40, -16], [35, -24],
    [28, -33], [18, -34], [14, -22], [11, -9], [8, 4], [2, 6], [-8, 5],
    [-16, 11],
  ],
  // Asia
  [
    [28, 41], [40, 44], [48, 46], [42, 60], [58, 68], [75, 72], [104, 76],
    [136, 72], [165, 68], [172, 62], [158, 52], [141, 54], [135, 44],
    [129, 36], [121, 39], [122, 31], [116, 22], [108, 17], [104, 11],
    [99, 13], [96, 18], [91, 22], [86, 20], [80, 12], [77, 8], [72, 20],
    [66, 25], [56, 26], [48, 30], [36, 33], [32, 37],
  ],
  // Japan
  [
    [130, 31], [136, 34], [141, 36], [145, 44], [141, 43], [135, 36],
  ],
  // Australia
  [
    [114, -22], [122, -17], [131, -12], [138, -14], [143, -11], [149, -20],
    [153, -28], [150, -37], [140, -38], [130, -32], [115, -34],
  ],
  // SE Asia islands (simplified)
  [
    [96, 5], [105, -6], [116, -8], [118, -2], [109, 2],
  ],
];

function pointInPolygon(lon: number, lat: number, poly: Array<[number, number]>): boolean {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const xi = poly[i][0];
    const yi = poly[i][1];
    const xj = poly[j][0];
    const yj = poly[j][1];
    const intersect =
      yi > lat !== yj > lat && lon < ((xj - xi) * (lat - yi)) / (yj - yi + 1e-9) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function isLand(lon: number, lat: number): boolean {
  return CONTINENTS.some((poly) => pointInPolygon(lon, lat, poly));
}

export function createEarthTexture(): THREE.CanvasTexture {
  const width = 1024;
  const height = 512;
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    return new THREE.CanvasTexture(canvas);
  }

  // Deep ocean base
  const oceanGrad = ctx.createLinearGradient(0, 0, 0, height);
  oceanGrad.addColorStop(0, '#060c18');
  oceanGrad.addColorStop(0.5, '#071226');
  oceanGrad.addColorStop(1, '#050a14');
  ctx.fillStyle = oceanGrad;
  ctx.fillRect(0, 0, width, height);

  // Subtle lat/lon lines
  ctx.strokeStyle = 'rgba(40, 123, 255, 0.10)';
  ctx.lineWidth = 1;
  for (let lat = -60; lat <= 60; lat += 30) {
    const y = ((90 - lat) / 180) * height;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }
  for (let lon = -150; lon <= 180; lon += 30) {
    const x = ((lon + 180) / 360) * width;
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
    ctx.stroke();
  }

  // Crisp continental silhouettes (subtle fill + sharp outline)
  for (const poly of CONTINENTS) {
    ctx.beginPath();
    poly.forEach(([lon, lat], i) => {
      const x = ((lon + 180) / 360) * width;
      const y = ((90 - lat) / 180) * height;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.closePath();
    ctx.fillStyle = 'rgba(18, 48, 96, 0.65)';
    ctx.fill();
    ctx.strokeStyle = 'rgba(0, 214, 255, 0.35)';
    ctx.lineWidth = 1.2;
    ctx.stroke();
  }

  // Holographic dot-matrix overlay inside landmasses
  const stepLon = 2.6;
  const stepLat = 2.6;
  for (let lat = -58; lat <= 80; lat += stepLat) {
    for (let lon = -178; lon <= 178; lon += stepLon) {
      if (isLand(lon, lat)) {
        const x = ((lon + 180) / 360) * width;
        const y = ((90 - lat) / 180) * height;
        const jitter = Math.sin(lon * 1.7 + lat * 2.3) * 0.5 + 0.5;
        ctx.fillStyle =
          jitter > 0.78 ? 'rgba(0, 214, 255, 0.85)' : 'rgba(40, 123, 255, 0.55)';
        ctx.fillRect(x - 1, y - 1, jitter > 0.78 ? 2.4 : 1.7, jitter > 0.78 ? 2.4 : 1.7);
      }
    }
  }

  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  texture.anisotropy = 4;
  texture.needsUpdate = true;
  return texture;
}

export function latLonToVec3(lat: number, lon: number, radius: number): THREE.Vector3 {
  const phi = ((90 - lat) * Math.PI) / 180;
  const theta = ((lon + 180) * Math.PI) / 180;
  return new THREE.Vector3(
    -radius * Math.sin(phi) * Math.cos(theta),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta),
  );
}
