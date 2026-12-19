// Lightweight live 3D risk preview for the dashboard. Strict-CSP safe, no OrbitControls.
import * as THREE from "./vendor/three.module.js";
import { readSeed, webglSupported, disposeObject, bindMotionToggle, buildTopology } from "./telemetry_common.js";

const host = document.getElementById("dashboard-3d-canvas");
const emptyEl = document.getElementById("dashboard-3d-empty");
const fallbackEl = document.querySelector("[data-webgl-fallback]");
const data = readSeed("overview-seed");
data.nodes = data.nodes.slice(0, 48);

function fallback() {
  if (host) host.hidden = true;
  if (fallbackEl) fallbackEl.hidden = false;
  const b = document.getElementById("dashboard-motion-toggle");
  if (b) b.disabled = true;
}

function init() {
  if (!host) return;
  if (!data.nodes.length) {
    host.hidden = true;
    if (emptyEl) emptyEl.hidden = false;
    const b = document.getElementById("dashboard-motion-toggle");
    if (b) b.disabled = true;
    return;
  }
  if (!webglSupported()) throw new Error("WebGL unavailable");
  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  const canvas = renderer.domElement;
  canvas.style.width = "100%";
  canvas.style.height = "100%";
  canvas.style.display = "block";
  host.appendChild(canvas);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(50, 1, 0.1, 300);
  scene.add(new THREE.AmbientLight(0xffffff, 0.9));
  const sun = new THREE.DirectionalLight(0xffffff, 1.6);
  sun.position.set(10, 20, 14);
  scene.add(sun);
  const glow = new THREE.PointLight(0x38bdf8, 400, 80, 2);
  glow.position.set(0, 6, 0);
  scene.add(glow);

  const topo = buildTopology(data);
  scene.add(topo.group);
  const dist = Math.min(50, Math.max(14, topo.extent * 1.55 + 5));
  camera.position.set(0, dist * 0.42, dist * 0.92);
  camera.lookAt(0, 0, 0);

  let onScreen = true;
  let raf = 0;
  let last = performance.now();
  let rendered = false;

  function render() {
    renderer.render(scene, camera);
    rendered = true;
  }
  function frame(now) {
    raf = 0;
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;
    topo.group.rotation.y += dt * 0.15;
    render();
    schedule();
  }
  function schedule() {
    const want = !motion.paused && onScreen && !document.hidden;
    if (want && !raf) {
      last = performance.now();
      raf = requestAnimationFrame(frame);
    } else if (!want && raf) {
      cancelAnimationFrame(raf);
      raf = 0;
    }
  }
  const motion = bindMotionToggle(document.getElementById("dashboard-motion-toggle"), () => {
    render();
    schedule();
  });

  function resize() {
    const w = host.clientWidth, h = host.clientHeight;
    if (!w || !h) return;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    render();
  }
  const ro = new ResizeObserver(resize);
  ro.observe(host);
  resize();
  if (!rendered) render();

  let io = null;
  if ("IntersectionObserver" in window) {
    io = new IntersectionObserver((entries) => {
      onScreen = entries.some((e) => e.isIntersecting);
      schedule();
    });
    io.observe(host);
  }
  const onVis = () => schedule();
  document.addEventListener("visibilitychange", onVis);
  schedule();

  window.addEventListener("pagehide", () => {
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
    ro.disconnect();
    if (io) io.disconnect();
    document.removeEventListener("visibilitychange", onVis);
    disposeObject(scene);
    renderer.dispose();
  });
}

try {
  init();
} catch (err) {
  fallback();
}
window.addEventListener("pageshow", (e) => {
  if (e.persisted) window.location.reload();
});
