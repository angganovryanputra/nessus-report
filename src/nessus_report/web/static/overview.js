// 3D Security Command Center. Strict-CSP safe: no inline code, DOM built with textContent only.
import * as THREE from "./vendor/three.module.js";
import { OrbitControls } from "./vendor/OrbitControls.js";
import {
  t, readSeed, normalize, webglSupported, severityLine, requestHref,
  disposeObject, bindMotionToggle, buildTopology,
} from "./telemetry_common.js";

const $ = (id) => document.getElementById(id);
const stage = $("overview-stage");
const host = $("overview-canvas");
const tooltip = $("telemetry-tooltip");
const drawer = $("node-drawer");
const emptyEl = $("overview-empty");
const statusEl = $("overview-status");
const tableBody = document.querySelector("#overview-table tbody");
const fallbackEl = document.querySelector("[data-webgl-fallback]");
const clientSel = document.querySelector("select[name=client_id]");
const statusSel = document.querySelector("select[name=status]");
const resetBtn = $("reset-view");

let data = readSeed("overview-seed");
let scene3d = null; // {rebuild(data), reset(), teardown()} once WebGL is up

// ---- DOM (non-WebGL) parts: KPI strip, fallback table, drawer, filters -------------------------

function setMessage(text, isError) {
  if (!statusEl) return;
  statusEl.textContent = text || "";
  statusEl.classList.toggle("is-error", !!isError);
}

function updateKpis(kpis) {
  document.querySelectorAll("[data-kpi]").forEach((el) => {
    const v = kpis[el.dataset.kpi];
    el.textContent = typeof v === "number" ? String(v) : "0";
  });
}

function cell(text, cls) {
  const td = document.createElement("td");
  td.textContent = text;
  if (cls) td.className = cls;
  return td;
}

function renderTable(nodes) {
  if (!tableBody) return;
  const rows = nodes.map((n) => {
    const tr = document.createElement("tr");
    const host0 = document.createElement("td");
    const strong = document.createElement("strong");
    strong.textContent = n.label || n.ip || "";
    host0.appendChild(strong);
    if (n.ip && n.ip !== n.label) {
      const small = document.createElement("span");
      small.className = "muted small";
      small.textContent = " " + n.ip;
      host0.appendChild(small);
    }
    tr.appendChild(host0);
    tr.appendChild(cell(n.client_name || ""));
    const tk = document.createElement("td");
    const a = document.createElement("a");
    a.href = requestHref(n.request_id);
    a.textContent = n.ticket_no || "";
    tk.appendChild(a);
    tr.appendChild(tk);
    tr.appendChild(cell(String(n.critical || 0), "num"));
    tr.appendChild(cell(String(n.high || 0), "num"));
    tr.appendChild(cell(String(n.medium || 0), "num"));
    return tr;
  });
  if (!rows.length) {
    const tr = document.createElement("tr");
    const td = cell(t("No hosts to visualize yet"), "muted");
    td.colSpan = 6;
    tr.appendChild(td);
    rows.push(tr);
  }
  tableBody.replaceChildren(...rows);
}

function openDrawer(n) {
  if (!drawer) return;
  const set = (key, text) => {
    const el = drawer.querySelector('[data-f="' + key + '"]');
    if (el) el.textContent = text;
  };
  set("label", n.label || n.ip || "");
  set("ip", n.ip || "-");
  set("fqdn", n.label && n.label !== n.ip ? n.label : "-");
  set("os", n.os || "-");
  set("client", n.client_name || "-");
  set("critical", String(n.critical || 0));
  set("high", String(n.high || 0));
  set("medium", String(n.medium || 0));
  const link = drawer.querySelector('a[data-f="link"]');
  if (link) {
    link.href = requestHref(n.request_id);
    link.textContent = t("Open request") + (n.ticket_no ? ": " + n.ticket_no : "");
  }
  drawer.hidden = false;
}

function closeDrawer() {
  if (drawer) drawer.hidden = true;
  if (scene3d) scene3d.clearSelection();
}

if (drawer) {
  const close = drawer.querySelector(".drawer-close");
  if (close) close.addEventListener("click", closeDrawer);
}
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && drawer && !drawer.hidden) closeDrawer();
});

function apply(d) {
  data = normalize(d);
  updateKpis(data.kpis);
  renderTable(data.nodes);
  if (emptyEl) emptyEl.hidden = data.nodes.length > 0;
  closeDrawer();
  if (scene3d) scene3d.rebuild(data);
}

let inflight = null;
async function reload() {
  if (inflight) inflight.abort();
  const ctl = (inflight = new AbortController());
  const p = new URLSearchParams();
  if (clientSel && clientSel.value) p.set("client_id", clientSel.value);
  if (statusSel && statusSel.value) p.set("status", statusSel.value);
  setMessage(t("Loading telemetry..."), false);
  try {
    const r = await fetch("/api/overview?" + p.toString(), {
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      signal: ctl.signal,
    });
    if (!r.ok) throw new Error("HTTP " + r.status);
    const d = await r.json();
    if (!d || !d.kpis || !Array.isArray(d.nodes)) throw new Error("bad payload");
    apply(d);
    setMessage("", false);
  } catch (err) {
    if (err && err.name === "AbortError") return;
    setMessage(t("Could not load telemetry."), true); // keep the previous scene and table
  } finally {
    if (inflight === ctl) inflight = null;
  }
}
[clientSel, statusSel].forEach((el) => el && el.addEventListener("change", reload));

// ---- WebGL scene --------------------------------------------------------------------------------

function showFallback() {
  if (stage) stage.hidden = true;
  if (fallbackEl) fallbackEl.hidden = false;
  document.querySelectorAll("#reset-view, #motion-toggle").forEach((b) => (b.disabled = true));
}

function initScene() {
  if (!host || !webglSupported()) throw new Error("WebGL unavailable");
  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  const canvas = renderer.domElement;
  canvas.style.width = "100%";
  canvas.style.height = "100%";
  canvas.style.display = "block";
  host.appendChild(canvas);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(50, 1, 0.1, 400);
  scene.add(new THREE.AmbientLight(0xffffff, 0.9));
  const sun = new THREE.DirectionalLight(0xffffff, 1.6);
  sun.position.set(10, 20, 14);
  scene.add(sun);
  const glow = new THREE.PointLight(0x38bdf8, 500, 90, 2);
  glow.position.set(0, 6, 0);
  scene.add(glow);
  const grid = new THREE.PolarGridHelper(42, 16, 8, 64, 0x1e4a6e, 0x16273d);
  grid.position.y = -9;
  grid.material.transparent = true;
  grid.material.opacity = 0.45;
  scene.add(grid);

  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  controls.dampingFactor = 0.06;
  controls.minDistance = 8;
  controls.maxDistance = 75;
  controls.autoRotateSpeed = 1.0;

  let topo = null;
  let hovered = null;
  let selected = null;
  let home = { pos: new THREE.Vector3(0, 12, 30) };
  let dirty = true;
  let pointer = null; // {x, y} client coords awaiting a hover raycast
  let down = null;
  let raf = 0;
  let last = performance.now();

  const motion = bindMotionToggle($("motion-toggle"), () => (dirty = true));
  controls.addEventListener("change", () => (dirty = true));

  function reset() {
    camera.position.copy(home.pos);
    controls.target.set(0, 0, 0);
    controls.update();
    dirty = true;
  }

  function resize() {
    const w = host.clientWidth, h = host.clientHeight;
    if (!w || !h) return;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    dirty = true;
  }
  const ro = new ResizeObserver(resize);
  ro.observe(host);
  resize();

  function rebuild(d) {
    if (topo) {
      scene.remove(topo.group);
      disposeObject(topo.group);
    }
    hovered = selected = null;
    hideTooltip();
    topo = buildTopology(d);
    scene.add(topo.group);
    const dist = Math.min(60, Math.max(16, topo.extent * 1.6 + 6));
    home = { pos: new THREE.Vector3(0, dist * 0.42, dist * 0.92) };
    reset();
  }

  function setScale(mesh, factor) {
    mesh.scale.setScalar(mesh.userData.baseScale * factor);
  }
  function clearSelection() {
    if (selected && selected.userData.baseScale) setScale(selected, hovered === selected ? 1.3 : 1);
    selected = null;
    dirty = true;
  }

  // ---- picking ----
  const raycaster = new THREE.Raycaster();
  const ndc = new THREE.Vector2();
  function pick(clientX, clientY) {
    if (!topo) return null;
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return null;
    ndc.set(((clientX - rect.left) / rect.width) * 2 - 1, -((clientY - rect.top) / rect.height) * 2 + 1);
    raycaster.setFromCamera(ndc, camera);
    const hit = raycaster.intersectObjects(topo.pickables, false)[0];
    return hit ? hit.object : null;
  }

  function hideTooltip() {
    if (tooltip) tooltip.hidden = true;
  }
  function showTooltip(mesh, clientX, clientY) {
    if (!tooltip || !stage) return;
    const u = mesh.userData;
    tooltip.replaceChildren();
    const title = document.createElement("strong");
    const body = document.createElement("div");
    if (u.type === "host") {
      title.textContent = u.node.label || u.node.ip || "";
      body.textContent = (u.node.client_name || "") + " \u00b7 " + (u.node.ticket_no || "");
      const sev = document.createElement("div");
      sev.textContent = severityLine(u.node);
      tooltip.append(title, body, sev);
    } else {
      title.textContent = u.client.name || "";
      body.textContent = t("Hosts") + ": " + (u.client.host_count || 0) + " \u00b7 " + t("Requests") + ": " + (u.client.request_count || 0);
      const sev = document.createElement("div");
      sev.textContent = severityLine(u.client);
      tooltip.append(title, body, sev);
    }
    tooltip.hidden = false;
    const r = stage.getBoundingClientRect();
    const x = Math.min(clientX - r.left + 14, r.width - tooltip.offsetWidth - 8);
    const y = Math.min(clientY - r.top + 14, r.height - tooltip.offsetHeight - 8);
    tooltip.style.left = "0px";
    tooltip.style.top = "0px";
    tooltip.style.transform = "translate(" + Math.max(8, x) + "px," + Math.max(8, y) + "px)";
  }

  function updateHover() {
    if (!pointer) return;
    const p = pointer;
    pointer = null;
    const m = pick(p.x, p.y);
    if (m !== hovered) {
      if (hovered && hovered.userData.baseScale && hovered !== selected) setScale(hovered, 1);
      hovered = m;
      if (m && m.userData.baseScale && m !== selected) setScale(m, 1.3);
      canvas.style.cursor = m && m.userData.type === "host" ? "pointer" : "";
      dirty = true;
    }
    if (m) showTooltip(m, p.x, p.y);
    else hideTooltip();
  }

  canvas.addEventListener("pointermove", (e) => {
    if (e.buttons) { hideTooltip(); return; }
    pointer = { x: e.clientX, y: e.clientY };
  });
  canvas.addEventListener("pointerleave", () => {
    pointer = null;
    hideTooltip();
    if (hovered && hovered !== selected && hovered.userData.baseScale) setScale(hovered, 1);
    hovered = null;
    dirty = true;
  });
  canvas.addEventListener("pointerdown", (e) => (down = { x: e.clientX, y: e.clientY }));
  canvas.addEventListener("pointerup", (e) => {
    if (!down) return;
    const moved = Math.hypot(e.clientX - down.x, e.clientY - down.y);
    down = null;
    if (moved > 5) return;
    const m = pick(e.clientX, e.clientY);
    if (m && m.userData.type === "host") {
      clearSelection();
      selected = m;
      setScale(m, 1.6);
      openDrawer(m.userData.node);
      dirty = true;
    }
  });

  // ---- loop: cheap when paused and idle (rAF + a few checks; render only when something changed) ----
  function frame(now) {
    raf = requestAnimationFrame(frame);
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;
    controls.autoRotate = !motion.paused;
    if (!motion.paused && topo) {
      topo.spinners.forEach((g) => (g.rotation.y += dt * 0.12));
      dirty = true;
    }
    if (controls.update(dt)) dirty = true;
    updateHover();
    if (dirty) {
      dirty = false;
      renderer.render(scene, camera);
    }
  }
  raf = requestAnimationFrame(frame);

  function teardown() {
    cancelAnimationFrame(raf);
    ro.disconnect();
    controls.dispose();
    if (topo) disposeObject(topo.group);
    disposeObject(grid);
    renderer.dispose();
    if (canvas.parentNode) canvas.parentNode.removeChild(canvas);
  }

  return { rebuild, reset, teardown, clearSelection };
}

try {
  scene3d = initScene();
  if (resetBtn) resetBtn.addEventListener("click", () => scene3d && scene3d.reset());
} catch (err) {
  showFallback();
}

apply({ ...data }); // sync KPI strip/table/scene with the seed (server markup already matches)

window.addEventListener("pagehide", () => {
  if (inflight) inflight.abort();
  if (scene3d) {
    scene3d.teardown();
    scene3d = null;
  }
});
window.addEventListener("pageshow", (e) => {
  if (e.persisted) window.location.reload(); // bfcache restore: scene was torn down
});
