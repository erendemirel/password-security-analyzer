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
const ALERT_HOLD_MS = 8000;

function setStatus(text = "", state = "") {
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

const REASON_TEXT = {
  sequential_run: "Contains a long sequence like abcd or 1234",
  constant_gap: "Characters follow a fixed stepping pattern",
  repeated_chars: "Uses many repeated characters",
  class_run: "Long stretch of only digits or only letters",
  tiled_fragment: "Repeats the same short chunk",
  keyboard_walk: "Looks like adjacent keys on a keyboard",
  low_variety: "Uses too few different characters",
  whitespace_only: "Made only of spaces or whitespace",
  structured_uuid: "Looks like a UUID",
  structured_mac: "Looks like a MAC address",
  structured_ipv4: "Looks like an IP address",
  structured_hex: "Looks like a hex string",
  structured_date: "Looks like a date",
  structured_phone: "Looks like a phone number",
  structured_base64: "Looks like base64 data",
  known_from_training: "Matches a common password from training data",
  empty_password: "Password is empty",
  pwned_password: "Found in known data breaches",
  model_skipped: "Strength model was skipped",
  model_unavailable: "Strength model is unavailable",
};

function reasonText(code) {
  return REASON_TEXT[code] || String(code).replaceAll("_", " ");
}

function formatReasons(reasons, label) {
  if (Array.isArray(reasons) && reasons.length) {
    const items = reasons.map((code) => `<li>${reasonText(code)}</li>`).join("");
    return `<div class="reasons"><p><strong>Notes</strong></p><ul>${items}</ul></div>`;
  }
  // Weak/fair can come from the guess estimate alone — pattern detectors may not fire.
  if (label === "weak" || label === "fair") {
    return `<div class="reasons"><p><strong>Notes</strong></p><ul><li>Estimated as easy to guess (no specific pattern flags)</li></ul></div>`;
  }
  return "";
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
    ${formatReasons(r.reasons, label)}
  `;
}

async function score() {
  if (!ready) return;
  const password = passwordEl.value;
  const my = ++seq;

  if (!password) {
    resultEl.hidden = true;
    setStatus();
    return;
  }

  scoring = true;
  try {
    setStatus(hibpEl.checked ? "Checking HIBP…" : "Scoring…");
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
    setStatus();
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
  setStatus();
  if (passwordEl.value) scheduleScore();
} catch (err) {
  console.error(err);
  setStatus(
    "Failed to load WASM. Build with scripts/build_demo.sh (or deploy on Netlify).",
    "error"
  );
}
