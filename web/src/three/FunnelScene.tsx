import { useMemo, useRef } from 'react';
import { useFrame, useThree } from '@react-three/fiber';
import { Environment, Lightformer } from '@react-three/drei';
import { EffectComposer, Bloom, Vignette } from '@react-three/postprocessing';
import * as THREE from 'three';
import { useSectionProgress, useParallax, ease, makeLabelTexture, reducedMotion } from '../kit/shared';

/**
 * The vulnscan pipeline as a physical line along +x:
 *   targets (-14) → scanners (-6) → Finding merge (-1) → LLM triage gate (3) → ground truth (8) → report (12)
 * Each particle is one alert. Counts and outcomes follow the measured v3-fast triage run on the
 * real apps (results/report.md): 79 true + 131 false positives judged; 72/79 TPs kept, 60/131 FPs removed.
 */
export const STATIONS = [-14, -6, -1, 3, 8, 12];
const N_TP = 79, N_FP = 131, TP_DROPPED = 79 - 72, FP_DROPPED = 60;
const N = N_TP + N_FP;
const LANES = [1.6, 0, -1.6];
const GATE_X = 3;
const START_X = -14, END_X = 12;
const DURATION = 11;
const FLOOR_Y = -3.4;

type P = { tp: boolean; drop: boolean; lane: number; out: number; phase: number; jy: number; jz: number; speed: number };

function makeParticles(): P[] {
  // deterministic assignment so the on-screen proportions are exactly the measured ones
  let seed = 7;
  const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const ps: P[] = [];
  for (let i = 0; i < N; i++) {
    const tp = i < N_TP;
    const drop = tp ? i < TP_DROPPED : i - N_TP < FP_DROPPED;
    ps.push({ tp, drop, lane: i % 3, out: (i * 7) % 3, phase: rnd(), jy: rnd() - 0.5, jz: rnd() - 0.5, speed: 0.92 + rnd() * 0.16 });
  }
  return ps;
}

const C_NEUTRAL = new THREE.Color(1.5, 1.6, 1.75);
const C_TP = new THREE.Color(0.9, 3.2, 0.7);
const C_FP_KEPT = new THREE.Color(0.85, 0.75, 0.55);
const C_DROP = new THREE.Color(3.4, 0.5, 0.25);
const sstep = (a: number, b: number, x: number) => { const t = Math.min(1, Math.max(0, (x - a) / (b - a))); return t * t * (3 - 2 * t); };

function Alerts() {
  const ref = useRef<THREE.InstancedMesh>(null!);
  const ps = useMemo(makeParticles, []);
  const m4 = useMemo(() => new THREE.Matrix4(), []);
  const q = useMemo(() => new THREE.Quaternion(), []);
  const v = useMemo(() => new THREE.Vector3(), []);
  const sc = useMemo(() => new THREE.Vector3(), []);
  const col = useMemo(() => new THREE.Color(), []);
  const still = reducedMotion();
  useFrame(({ clock }) => {
    const time = still ? 6 : clock.elapsedTime;
    for (let i = 0; i < N; i++) {
      const p = ps[i];
      const u = ((time * p.speed) / DURATION + p.phase) % 1;
      let x = START_X + (END_X - START_X) * u;
      let y: number, z: number, s = 1;
      const ly = LANES[p.lane];
      if (x < -6) {
        const k = sstep(-14, -6.5, x);
        y = THREE.MathUtils.lerp(p.jy * 2.6, ly, k);
        z = p.jz * 1.6 * (1 - k) + p.jz * 0.5 * k;
        s = 0.55 + 0.45 * k;
      } else if (x < GATE_X) {
        const k = sstep(-5.5, -1, x);
        y = THREE.MathUtils.lerp(ly, p.jy * 0.9, k);
        z = THREE.MathUtils.lerp(p.jz * 0.5, p.jz * 0.9, k);
      } else if (!p.drop) {
        const k = sstep(GATE_X + 0.5, 10.5, x);
        y = THREE.MathUtils.lerp(p.jy * 0.9, LANES[p.out] + p.jy * 0.5, k);
        z = THREE.MathUtils.lerp(p.jz * 0.9, 0.35 + p.jz * 0.4, k);
        if (x > 11.4) s = Math.max(0, 1 - (x - 11.4) / 0.6);
      } else {
        const tg = ((x - GATE_X) / (END_X - START_X)) * DURATION;
        x = GATE_X + 0.3 + tg * 0.9;
        y = Math.max(FLOOR_Y + 0.08, p.jy * 0.9 - 2.6 * tg * tg);
        z = p.jz * 0.9 + p.jz * tg * 0.8;
        if (y <= FLOOR_Y + 0.09) s = Math.max(0, 1 - (tg - 1.1) * 0.5);
      }
      v.set(x, y, z);
      sc.setScalar(s);
      m4.compose(v, q, sc);
      ref.current.setMatrixAt(i, m4);
      if (x < GATE_X) col.copy(C_NEUTRAL);
      else if (p.drop) col.copy(C_DROP);
      else if (x < 7.6) col.copy(p.tp ? C_TP : C_FP_KEPT).lerp(C_NEUTRAL, 0.0);
      else col.copy(p.tp ? C_TP : C_FP_KEPT);
      ref.current.setColorAt(i, col);
    }
    ref.current.instanceMatrix.needsUpdate = true;
    if (ref.current.instanceColor) ref.current.instanceColor.needsUpdate = true;
  });
  return (
    <instancedMesh ref={ref} args={[undefined, undefined, N]} frustumCulled={false}>
      <boxGeometry args={[0.1, 0.1, 0.1]} />
      <meshBasicMaterial toneMapped={false} />
    </instancedMesh>
  );
}

function label(text: string, sub?: string, color = 'rgba(232,238,244,0.95)') {
  return makeLabelTexture((ctx, w, h) => {
    ctx.clearRect(0, 0, w, h);
    ctx.textAlign = 'left';
    ctx.textBaseline = 'alphabetic';
    ctx.fillStyle = color;
    ctx.font = '700 80px "Archivo Variable", "Arial Black", sans-serif';
    ctx.fillText(text, 8, sub ? 88 : 150);
    if (sub) {
      ctx.fillStyle = 'rgba(194,204,214,0.96)';
      let size = 62;
      ctx.font = `500 ${size}px "JetBrains Mono Variable", monospace`;
      const wMax = w - 20;
      const m = ctx.measureText(sub).width;
      if (m > wMax) { size = Math.floor((size * wMax) / m); ctx.font = `500 ${size}px "JetBrains Mono Variable", monospace`; }
      ctx.fillText(sub, 10, 178);
    }
  }, 1024, 220);
}

function Label({ tex, position, w = 3 }: { tex: THREE.Texture; position: [number, number, number]; w?: number }) {
  return (
    <mesh position={position}>
      <planeGeometry args={[w, (w * 220) / 1024]} />
      <meshBasicMaterial map={tex} transparent toneMapped={false} depthWrite={false} />
    </mesh>
  );
}

function useBrushed() {
  return useMemo(() => {
    const c = document.createElement('canvas');
    c.width = c.height = 128;
    const x = c.getContext('2d')!;
    x.fillStyle = '#5c5c5c';
    x.fillRect(0, 0, 128, 128);
    for (let i = 0; i < 400; i++) {
      const g = 60 + Math.random() * 100;
      x.fillStyle = `rgb(${g},${g},${g})`;
      x.fillRect(Math.random() * 128, 0, Math.random() * 1.2, 128);
    }
    const t = new THREE.CanvasTexture(c);
    t.wrapS = t.wrapT = THREE.RepeatWrapping;
    return t;
  }, []);
}

function Targets() {
  const rough = useBrushed();
  const names = ['DVWA', 'DVPWA', 'PYGOAT', 'SYNTHETIC ×38', 'CVE @vuln/@fixed'];
  const texs = useMemo(() => names.map((n) => makeLabelTexture((ctx, w, h) => {
    ctx.fillStyle = '#0b1118'; ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = 'rgba(56,225,255,0.9)'; ctx.fillRect(0, 0, 10, h);
    ctx.fillStyle = 'rgba(232,238,244,0.92)'; ctx.font = '600 64px "JetBrains Mono Variable", monospace'; ctx.textBaseline = 'middle';
    ctx.fillText(n, 40, h / 2 + 4);
  }, 1024, 128)), []);
  return (
    <group position={[-14, 0, 0]}>
      {names.map((n, i) => (
        <group key={n} position={[0, 1.7 - i * 0.85, 0]}>
          <mesh>
            <boxGeometry args={[2.6, 0.5, 1.4]} />
            <meshPhysicalMaterial color="#5a6572" metalness={0.85} roughness={0.35} roughnessMap={rough} />
          </mesh>
          <mesh position={[0, 0, 0.705]}>
            <planeGeometry args={[2.5, 0.31]} />
            <meshBasicMaterial map={texs[i]} toneMapped={false} />
          </mesh>
        </group>
      ))}
    </group>
  );
}

function Scanners() {
  const names: [string, string][] = [['SEMGREP', 'registry: p/php, p/python'], ['SEMGREP', 'custom taint rules'], ['PYSA', 'inter-procedural']];
  const texs = useMemo(() => names.map(([a, b]) => label(a, b)), []);
  const rings = useRef<THREE.Mesh[]>([]);
  useFrame(({ clock }) => rings.current.forEach((r, i) => { if (r) r.rotation.x = clock.elapsedTime * (0.6 + i * 0.2); }));
  return (
    <group position={[-6, 0, 0]}>
      {LANES.map((y, i) => (
        <group key={i} position={[0, y, 0]}>
          <mesh ref={(m) => { if (m) rings.current[i] = m; }} rotation-y={Math.PI / 2}>
            <torusGeometry args={[0.55, 0.035, 10, 48]} />
            <meshBasicMaterial color={[0.5, 2.6, 3.4]} toneMapped={false} />
          </mesh>
          <mesh rotation-y={Math.PI / 2}>
            <circleGeometry args={[0.5, 40]} />
            <meshBasicMaterial color="#38e1ff" transparent opacity={0.07} depthWrite={false} side={THREE.DoubleSide} />
          </mesh>
          <Label tex={texs[i]} position={[0.2, 0.68, 0]} w={2.2} />
        </group>
      ))}
    </group>
  );
}

function Gate() {
  const ring = useRef<THREE.Mesh>(null!);
  const scan = useRef<THREE.Mesh>(null!);
  useFrame(({ clock }) => {
    ring.current.rotation.x = Math.sin(clock.elapsedTime * 0.4) * 0.08;
    scan.current.position.y = Math.sin(clock.elapsedTime * 1.4) * 1.7;
  });
  return (
    <group position={[GATE_X, 0, 0]}>
      <mesh rotation-z={Math.PI / 2}>
        <cylinderGeometry args={[2.15, 2.15, 0.22, 64]} />
        <meshPhysicalMaterial color="#d8ecff" transmission={0.92} roughness={0.42} thickness={0.7} ior={1.45} clearcoat={0.3} metalness={0} />
      </mesh>
      <mesh ref={ring} rotation-y={Math.PI / 2}>
        <torusGeometry args={[2.28, 0.13, 32, 96]} />
        <meshPhysicalMaterial color="#e6eef6" metalness={1} roughness={0.05} clearcoat={1} envMapIntensity={2} />
      </mesh>
      <mesh ref={scan} rotation-y={Math.PI / 2}>
        <planeGeometry args={[3.6, 0.025]} />
        <meshBasicMaterial color={[0.6, 2.8, 3.6]} toneMapped={false} transparent opacity={0.8} />
      </mesh>
      <Label tex={useMemo(() => label('LLM TRIAGE', 'qwen3:8b, JSON schema, temp 0'), [])} position={[0.2, 2.9, 0]} w={2.8} />
      <mesh rotation-x={-Math.PI / 2} position={[1.6, FLOOR_Y + 0.02, 0]}>
        <circleGeometry args={[1.9, 48]} />
        <meshBasicMaterial color={[1.4, 0.18, 0.08]} toneMapped={false} transparent opacity={0.14} depthWrite={false} />
      </mesh>
      <Label tex={useMemo(() => label('REJECTED', '60/131 FPs removed, 7/79 TPs lost', 'rgba(255,74,45,0.95)'), [])} position={[1.9, FLOOR_Y + 0.75, 1.2]} w={2.6} />
    </group>
  );
}

function Merge() {
  return (
    <group position={[-1, 0, 0]}>
      <mesh rotation-y={Math.PI / 2}>
        <torusGeometry args={[1.05, 0.025, 8, 64]} />
        <meshBasicMaterial color={[1.2, 1.4, 1.6]} toneMapped={false} transparent opacity={0.7} />
      </mesh>
      <Label tex={useMemo(() => label('FINDING', 'tool, CWE, trace, id'), [])} position={[0.2, 1.55, 0]} w={2.1} />
    </group>
  );
}

function Lattice() {
  const ref = useRef<THREE.InstancedMesh>(null!);
  const cells = useMemo(() => {
    const out: THREE.Vector3[] = [];
    for (let y = -2; y <= 2; y++) for (let z = -1; z <= 1; z++) out.push(new THREE.Vector3(0, y * 0.85, z * 0.85));
    return out;
  }, []);
  const m4 = useMemo(() => new THREE.Matrix4(), []);
  const col = useMemo(() => new THREE.Color(), []);
  useFrame(({ clock }) => {
    cells.forEach((c, i) => {
      m4.makeTranslation(c.x, c.y, c.z);
      ref.current.setMatrixAt(i, m4);
      const f = Math.max(0, Math.sin(clock.elapsedTime * 2.2 + i * 1.7));
      col.setRGB(0.25 + f * 0.4, 0.6 + f * 1.6, 0.8 + f * 0.3);
      ref.current.setColorAt(i, col);
    });
    ref.current.instanceMatrix.needsUpdate = true;
    if (ref.current.instanceColor) ref.current.instanceColor.needsUpdate = true;
  });
  return (
    <group position={[8, 0, 0]}>
      <instancedMesh ref={ref} args={[undefined, undefined, cells.length]}>
        <boxGeometry args={[0.6, 0.6, 0.6]} />
        <meshBasicMaterial wireframe toneMapped={false} />
      </instancedMesh>
      <Label tex={useMemo(() => label('GROUND TRUTH', 'CWE family + location'), [])} position={[0.2, 2.6, 0]} w={2.6} />
    </group>
  );
}

function Report() {
  const panes: [string, string][] = [['38% → 50%', 'precision on real apps'], ['72/79 (91%)', 'true positives kept'], ['60/131 (46%)', 'false positives removed']];
  const texs = useMemo(() => panes.map(([a, b]) => makeLabelTexture((ctx, w, h) => {
    const g = ctx.createLinearGradient(0, 0, w, h);
    g.addColorStop(0, '#0e1a24'); g.addColorStop(1, '#070c12');
    ctx.fillStyle = g; ctx.fillRect(0, 0, w, h);
    ctx.strokeStyle = 'rgba(56,225,255,0.6)'; ctx.lineWidth = 6; ctx.strokeRect(3, 3, w - 6, h - 6);
    ctx.fillStyle = '#e8eef4'; ctx.font = '800 118px "Archivo Variable", "Arial Black", sans-serif'; ctx.textBaseline = 'alphabetic';
    ctx.fillText(a, 48, 210);
    ctx.fillStyle = 'rgba(124,255,107,0.95)'; ctx.font = '500 52px "JetBrains Mono Variable", monospace';
    ctx.fillText(b.toUpperCase(), 52, 300);
  }, 1024, 380)), []);
  return (
    <group position={[12.6, 0, 0.3]}>
      {panes.map((_, i) => (
        <mesh key={i} position={[0, LANES[i], 0]} rotation-y={-0.32}>
          <planeGeometry args={[2.9, 1.08]} />
          <meshBasicMaterial map={texs[i]} toneMapped={false} />
        </mesh>
      ))}
    </group>
  );
}

const floorFrag = /* glsl */ `
  varying vec2 vP;
  float ln(float v){ float d = abs(fract(v - .5) - .5) / fwidth(v); return 1. - min(d, 1.); }
  void main(){
    float g = max(ln(vP.x), ln(vP.y)) * .32;
    float fade = smoothstep(22., 4., abs(vP.x)) * smoothstep(12., 2., abs(vP.y));
    gl_FragColor = vec4(vec3(.36, .52, .66) * g * fade, 1.);
  }`;
function Floor() {
  return (
    <mesh rotation-x={-Math.PI / 2} position={[0, FLOOR_Y, 0]}>
      <planeGeometry args={[56, 26]} />
      <shaderMaterial vertexShader={`varying vec2 vP; void main(){ vP = position.xy; gl_Position = projectionMatrix * modelViewMatrix * vec4(position,1.); }`} fragmentShader={floorFrag} />
    </mesh>
  );
}

export default function FunnelScene({ section, mode }: { section: HTMLElement; mode: 'hero' | 'tour' }) {
  const { camera, size } = useThree();
  const mobile = size.width < 800;
  const prog = useSectionProgress(section, 'top top', mode === 'hero' ? 'bottom top' : 'bottom bottom');
  useParallax(0.06);
  const look = useMemo(() => new THREE.Vector3(), []);
  const still = reducedMotion();
  useFrame(({ clock }) => {
    const p = prog.current.value;
    const cam = camera as THREE.PerspectiveCamera;
    const t = still ? 0 : clock.elapsedTime;
    if (mode === 'hero') {
      const f = ease(p);
      if (mobile) {
        camera.position.set(GATE_X - 1 + Math.sin(t * 0.15) * 1.2, 4 + f * 3, 15 - f * 3);
        look.set(GATE_X - 0.5, 1.6, 0);
        cam.fov = 52;
      } else {
        camera.position.set(-1 + Math.sin(t * 0.12) * 1.6 + f * 4, 5.2 + f * 2.5, 21 - f * 6);
        look.set(-3.4 + f * 4, 1.1, 0);
        cam.fov = 40;
      }
    } else {
      const n = STATIONS.length - 1;
      const raw = Math.min(n, Math.max(0, p * n * 1.08 - 0.04));
      const i = Math.min(n - 1, Math.floor(raw));
      const k = sstep(0.25, 0.85, raw - i);
      const x = THREE.MathUtils.lerp(STATIONS[i], STATIONS[i + 1], k);
      if (mobile) {
        camera.position.set(x + 0.4, 2.2, 13);
        look.set(x + 0.4, -0.9, 0);
        cam.fov = 50;
      } else {
        camera.position.set(x - 4.2, 2.4, 9.5);
        look.set(x - 2.4, -0.1, 0);
        cam.fov = 42;
      }
    }
    camera.lookAt(look);
    cam.updateProjectionMatrix();
  }, 0);

  return (
    <>
      <color attach="background" args={['#04060a']} />
      <fog attach="fog" args={['#04060a', 14, 40]} />
      <directionalLight position={[4, 10, 8]} intensity={1.4} color="#eaf4ff" />
      <pointLight position={[GATE_X, 1, -4]} intensity={45} color="#38e1ff" distance={14} />
      <pointLight position={[GATE_X + 1.5, -2.6, 1.5]} intensity={18} color="#ff4a2d" distance={6} />
      <hemisphereLight args={['#3a5068', '#04060a', 0.9]} />
      <Environment resolution={128} frames={1}>
        <Lightformer form="rect" intensity={6} position={[0, 6, 6]} rotation-x={Math.PI / 2.6} scale={[16, 1.2, 1]} />
        <Lightformer form="rect" intensity={3} color="#38e1ff" position={[-6, 1, 4]} rotation-y={Math.PI / 3} scale={[8, 0.6, 1]} />
        <Lightformer form="rect" intensity={2.5} color="#ff6a3d" position={[7, 0, 3]} rotation-y={-Math.PI / 3} scale={[3, 0.4, 1]} />
        <Lightformer form="circle" intensity={4} position={[0, 9, 0]} rotation-x={Math.PI / 2} scale={8} />
        <Lightformer form="rect" intensity={3} position={[0, 2, -8]} scale={[12, 3, 1]} />
      </Environment>

      <Floor />
      <Targets />
      <Scanners />
      <Merge />
      <Gate />
      <Lattice />
      <Report />
      <Alerts />

      <EffectComposer multisampling={0} enableNormalPass={false}>
        <Bloom mipmapBlur luminanceThreshold={0.85} intensity={0.9} />
        <Vignette offset={0.25} darkness={0.8} />
      </EffectComposer>
    </>
  );
}
