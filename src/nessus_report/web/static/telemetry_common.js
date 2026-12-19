// Shared helpers for the 3D telemetry views (overview.js, dashboard_widget.js).
// ESM, no inline code, no innerHTML: every DOM value goes through textContent / properties.
import * as THREE from "./vendor/three.module.js";

export const SEV = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  clean: "#38bdf8",
};
const DEFAULT_BRAND = "#0ea5e9";
const HEX = /^#[0-9a-fA-F]{6}$/;

export function t(key, values) {
  return typeof window.uiT === "function" ? window.uiT(key, values) : key;
}

export function readSeed(id) {
  try {
    const el = document.getElementById(id);
    const d = el ? JSON.parse(el.textContent || "{}") : {};
    return normalize(d);
  } catch (err) {
    return normalize({});
  }
}

export function normalize(d) {
  d = d && typeof d === "object" ? d : {};
  return {
    kpis: d.kpis && typeof d.kpis === "object" ? d.kpis : {},
    clients: Array.isArray(d.clients) ? d.clients : [],
    nodes: Array.isArray(d.nodes) ? d.nodes : [],
    filters: d.filters && typeof d.filters === "object" ? d.filters : {},
  };
}

export function webglSupported() {
  try {
    const c = document.createElement("canvas");
    return !!(c.getContext("webgl2") || c.getContext("webgl"));
  } catch (err) {
    return false;
  }
}

export function brandColor(value) {
  return typeof value === "string" && HEX.test(value) ? value : DEFAULT_BRAND;
}

export function severityOf(node) {
  if (node.critical > 0) return "critical";
  if (node.high > 0) return "high";
  if (node.medium > 0) return "medium";
  return "clean";
}

function score(node) {
  return (node.critical || 0) * 10 + (node.high || 0) * 4 + (node.medium || 0);
}

export function severityLine(n) {
  return (
    t("Critical") + " " + (n.critical || 0) + "  \u00b7  " +
    t("High") + " " + (n.high || 0) + "  \u00b7  " +
    t("Medium") + " " + (n.medium || 0)
  );
}

export function requestHref(id) {
  return "/requests/" + Number(id);
}

// Dispose every geometry and material under ``root`` (shared ones only once).
export function disposeObject(root) {
  const seen = new Set();
  const drop = (res) => {
    if (res && !seen.has(res)) {
      seen.add(res);
      res.dispose();
    }
  };
  root.traverse((o) => {
    if (o.geometry) drop(o.geometry);
    if (o.material) (Array.isArray(o.material) ? o.material : [o.material]).forEach(drop);
  });
}

// Pause/Resume button + prefers-reduced-motion. Returns {paused}; calls onChange(paused).
export function bindMotionToggle(button, onChange) {
  const mq = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
  const state = { paused: !!(mq && mq.matches) };
  const label = button && button.querySelector("[data-motion-label]");
  const pauseIcon = button && button.querySelector(".icon-pause");
  const playIcon = button && button.querySelector(".icon-play");
  function paint() {
    if (!button) return;
    button.setAttribute("aria-pressed", String(state.paused));
    if (label) label.textContent = t(state.paused ? "Resume motion" : "Pause motion");
    if (pauseIcon) pauseIcon.hidden = state.paused;
    if (playIcon) playIcon.hidden = !state.paused;
  }
  if (button) {
    button.addEventListener("click", () => {
      state.paused = !state.paused;
      paint();
      onChange(state.paused);
    });
  }
  if (mq) {
    const listener = (e) => {
      state.paused = e.matches;
      paint();
      onChange(state.paused);
    };
    if (mq.addEventListener) mq.addEventListener("change", listener);
    else if (mq.addListener) mq.addListener(listener);
  }
  paint();
  return state;
}

// Build the risk topology: one core per client, hosts on a sphere around it.
// Returns {group, pickables, spinners, extent}; the caller owns disposal (disposeObject).
export function buildTopology(data) {
  const group = new THREE.Group();
  const pickables = [];
  const spinners = [];
  const byClient = new Map();
  data.nodes.forEach((n) => {
    if (!byClient.has(n.client_id)) byClient.set(n.client_id, []);
    byClient.get(n.client_id).push(n);
  });
  const clients = data.clients;
  const ring = clients.length > 1 ? Math.min(30, 7 + clients.length * 3.2) : 0;
  const coreGeo = new THREE.IcosahedronGeometry(1.4, 1);
  const hostGeo = new THREE.SphereGeometry(1, 16, 12);
  let extent = 6;

  clients.forEach((c, i) => {
    const hosts = byClient.get(c.id) || [];
    const angle = clients.length > 1 ? (i / clients.length) * Math.PI * 2 : 0;
    const pivot = new THREE.Group();
    pivot.position.set(Math.cos(angle) * ring, 0, Math.sin(angle) * ring);
    group.add(pivot);
    spinners.push(pivot);

    const colour = new THREE.Color(brandColor(c.brand_color));
    const core = new THREE.Mesh(
      coreGeo,
      new THREE.MeshStandardMaterial({
        color: colour, emissive: colour, emissiveIntensity: 0.45, roughness: 0.4, flatShading: true,
      })
    );
    core.userData = { type: "client", client: c };
    pivot.add(core);
    pickables.push(core);

    const orbit = 3.2 + Math.sqrt(hosts.length) * 0.75;
    extent = Math.max(extent, ring + orbit + 2);
    const verts = [];
    hosts.forEach((n, k) => {
      const y = hosts.length === 1 ? 0 : 1 - ((k + 0.5) / hosts.length) * 2;
      const r = Math.sqrt(Math.max(0, 1 - y * y));
      const theta = k * 2.399963229728653; // golden angle
      const x = Math.cos(theta) * r * orbit;
      const z = Math.sin(theta) * r * orbit;
      const hy = y * orbit;
      const sev = severityOf(n);
      const sc = new THREE.Color(SEV[sev]);
      const mesh = new THREE.Mesh(
        hostGeo,
        new THREE.MeshStandardMaterial({
          color: sc, emissive: sc, emissiveIntensity: sev === "clean" ? 0.25 : 0.6, roughness: 0.35,
        })
      );
      const size = 0.32 + 0.3 * Math.min(1, score(n) / 60);
      mesh.scale.setScalar(size);
      mesh.position.set(x, hy, z);
      mesh.userData = { type: "host", node: n, baseScale: size };
      pivot.add(mesh);
      pickables.push(mesh);
      verts.push(0, 0, 0, x, hy, z);
    });
    if (verts.length) {
      const lg = new THREE.BufferGeometry();
      lg.setAttribute("position", new THREE.Float32BufferAttribute(verts, 3));
      pivot.add(
        new THREE.LineSegments(
          lg,
          new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.22 })
        )
      );
    }
  });
  return { group, pickables, spinners, extent };
}
