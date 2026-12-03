import init, { analyze, analyzeOffline } from "./pkg/psa_wasm.js";

const passwordEl = document.getElementById("password");
const showEl = document.getElementById("show");
const hibpEl = document.getElementById("hibp");
const statusEl = document.getElementById("status");
const resultEl = document.getElementById("result");
const loadAlertEl = document.getElementById("load-alert");

let ready = false;
let seq = 0;
let scoreTimer = null;
let hideAlertTimer = null;
let scoring = false;
const recentInputs = [];

const INPUT_WINDOW_MS = 2200;
const INPUT_BURST_THRESHOLD = 8;
const ALERT_HOLD_MS = 2200;

function setStatus(text, state = "") {
  statusEl.textContent = text;
  if (state) statusEl.dataset.state = state;
  else delete statusEl.dataset.state;
}

function fmt(n) {
  if (n == null || Number.isNaN(n)) return "—";
  if (typeof n === "number" && n >= 1e6) return n.toExponential(2);
  if (typeof n === "number") return Number.isInteger(n) ? String(n) : n.toFixed(2);
  return String(n);
}

function showLoadAlert() {
  loadAlertEl.hidden = false;
  clearTimeout(hideAlertTimer);
  hideAlertTimer = setTimeout(() => {
    loadAlertEl.hidden = true;
  }, ALERT_HOLD_MS);
}

function noteInputPressure() {
  const now = Date.now();
  recentInputs.push(now);
  while (recentInputs.length && now - recentInputs[0] > INPUT_WINDOW_MS) {
    recentInputs.shift();
  }

  const burst = recentInputs.length >= INPUT_BURST_THRESHOLD;
  const overlapping = scoring && recentInputs.length >= 3;
  const hibpBusy = hibpEl.checked && scoring && recentInputs.length >= 2;

  if (burst || overlapping || hibpBusy) showLoadAlert();
}

function render(r) {
  const label = r.label ?? "none";
  const reasons = Array.isArray(r.reasons) && r.reasons.length ? r.reasons.join(", ") : "none";
  const breach = r.breach || {};
  const pwned = Boolean(breach.pwned);

  resultEl.hidden = false;
  resultEl.innerHTML = `
    <div><span class="badge" data-label="${label}">${label.replace("_", " ")}</span></div>
    <dl class="metrics">
      <div class="metric"><dt>strength_bits</dt><dd>${fmt(r.strength_bits)}</dd></div>
      <div class="metric"><dt>keyspace_bits</dt><dd>${fmt(r.keyspace_bits)}</dd></div>
      <div class="metric"><dt>guess_number</dt><dd>${fmt(r.guess_number)}</dd></div>
      <div class="metric"><dt>aborted</dt><dd>${r.aborted ? "true" : "false"}</dd></div>
    </dl>
    <p class="breach" data-pwned="${pwned}">
      ${
        pwned
          ? `Found in breaches (${fmt(breach.occurrences)} occurrences, ${breach.source || "hibp"}).`
          : hibpEl.checked
            ? `Not found in HIBP (${breach.source || "hibp_range"}).`
            : "Breach check skipped (offline scoring)."
      }
    </p>
    <p class="reasons"><strong>reasons:</strong> ${reasons}</p>
  `;
}

async function score() {
  if (!ready) return;
  const password = passwordEl.value;
  const my = ++seq;

  if (!password) {
    resultEl.hidden = true;
    setStatus("Type a password to see its strength.");
    return;
  }

  scoring = true;
  try {
    setStatus(hibpEl.checked ? "Checking (includes HIBP)…" : "Scoring locally…");
    let r;
    if (hibpEl.checked) {
      r = await analyze(password, {
        user_agent: "password-security-analyzer-demo/0.1.0",
        skip_breach: false,
        skip_model: false,
      });
    } else {
      r = analyzeOffline(password, false);
    }
    if (my !== seq) {
      showLoadAlert();
      return;
    }
    render(r);
    setStatus(hibpEl.checked ? "Scored with live HIBP." : "Scored offline (no network).");
  } catch (err) {
    if (my !== seq) {
      showLoadAlert();
      return;
    }
    console.error(err);
    resultEl.hidden = true;
    setStatus(err?.message || String(err), "error");
  } finally {
    if (my === seq) scoring = false;
  }
}

function scheduleScore() {
  clearTimeout(scoreTimer);
  if (!ready) return;
  scoreTimer = setTimeout(() => {
    score();
  }, hibpEl.checked ? 400 : 200);
}

showEl.addEventListener("change", () => {
  passwordEl.type = showEl.checked ? "password" : "text";
});
hibpEl.addEventListener("change", () => {
  scheduleScore();
});
passwordEl.addEventListener("input", () => {
  noteInputPressure();
  scheduleScore();
});

try {
  await init();
  ready = true;
  setStatus("Engine ready. Type a password to see its strength.");
  if (passwordEl.value) scheduleScore();
} catch (err) {
  console.error(err);
  setStatus(
    "Failed to load WASM. Build with scripts/build_demo.sh (or deploy on Netlify).",
    "error"
  );
}
