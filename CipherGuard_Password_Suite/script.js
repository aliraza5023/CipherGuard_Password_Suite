// ============================================================================
// PASSWORD STRENGTH ANALYZER - APPLICATION LOGIC
// 100% Client-Side Processing | Zero Network Requests
// ============================================================================

const COMMON_PASSWORDS = new Set([
  "123456", "password", "12345678", "qwerty", "123456789", "12345",
  "1234", "111111", "1234567", "dragon", "123123", "baseball", "abc123",
  "football", "monkey", "letmein", "shadow", "master", "666666", "qwertyuiop",
  "123321", "mustang", "1234567890", "michael", "654321", "superman",
  "1qaz2wsx", "7777777", "121212", "000000", "qazwsx", "123qwe", "killer",
  "trustno1", "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster",
  "soccer", "harley", "batman", "andrew", "tigger", "sunshine", "iloveyou",
  "2000", "charlie", "robert", "thomas", "hockey", "ranger", "daniel",
  "starwars", "klaster", "112233", "george", "computer", "michelle", "jessica",
  "pepper", "1111", "zxcvbn", "555555", "11111111", "131313", "freedom",
  "777777", "pass", "maggie", "159753", "aaaaaa", "ginger", "princess",
  "joshua", "cheese", "amanda", "summer", "love", "ashley", "nicole",
  "chelsea", "biteme", "matthew", "access", "yankees", "987654321", "dallas",
  "austin", "thunder", "taylor", "matrix", "admin", "welcome", "pakistan", "islamabad"
]);

const KEYBOARD_SEQUENCES = [
  "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "0987654321", "abcdefghijklmnopqrstuvwxyz"
];

function normalizeLeet(str) {
  const map = {
    "@": "a", "4": "a", "8": "b", "(": "c", "3": "e", "6": "g",
    "#": "h", "1": "i", "!": "i", "|": "l", "0": "o", "5": "s",
    "$": "s", "7": "t", "+": "t", "2": "z"
  };
  return str
    .toLowerCase()
    .split("")
    .map(ch => map[ch] || ch)
    .join("");
}

function hasSequentialPattern(pw) {
  const lower = pw.toLowerCase();
  if (lower.length < 3) return false;
  for (let i = 0; i <= lower.length - 3; i++) {
    const chunk = lower.slice(i, i + 3);
    for (const seq of KEYBOARD_SEQUENCES) {
      if (seq.includes(chunk) || seq.split("").reverse().join("").includes(chunk)) {
        return true;
      }
    }
  }
  return false;
}

// ============================================================================
// ENTROPY CALCULATION ENGINE
// ============================================================================
function calculateEntropyMetrics(pw) {
  if (!pw) {
    return {
      length: 0,
      poolSize: 0,
      poolLabels: [],
      rawEntropy: 0,
      effectiveEntropy: 0,
      rangeLabel: "No input"
    };
  }

  let poolSize = 0;
  const poolLabels = [];

  if (/[a-z]/.test(pw)) { poolSize += 26; poolLabels.push("Lowercase (26)"); }
  if (/[A-Z]/.test(pw)) { poolSize += 26; poolLabels.push("Uppercase (26)"); }
  if (/[0-9]/.test(pw)) { poolSize += 10; poolLabels.push("Digits (10)"); }
  if (/[^a-zA-Z0-9]/.test(pw)) { poolSize += 33; poolLabels.push("Symbols (33)"); }

  const length = pw.length;
  const rawEntropy = poolSize > 0 ? length * Math.log2(poolSize) : 0;

  let penaltyFactor = 1.0;
  const normalized = normalizeLeet(pw).replace(/[^a-z]/g, "");
  if (COMMON_PASSWORDS.has(pw.toLowerCase()) || COMMON_PASSWORDS.has(normalized)) {
    penaltyFactor *= 0.25;
  }
  if (/(.)\1{2,}/.test(pw)) {
    penaltyFactor *= 0.75;
  }
  if (hasSequentialPattern(pw)) {
    penaltyFactor *= 0.7;
  }
  if (/^(19|20)\d{2}$/.test(pw) || /(19|20)\d{2}/.test(pw)) {
    penaltyFactor *= 0.85;
  }

  const effectiveEntropy = rawEntropy * penaltyFactor;

  let rangeLabel = "Very Weak (< 36 bits)";
  if (effectiveEntropy >= 80) rangeLabel = "Very Strong (80+ bits)";
  else if (effectiveEntropy >= 60) rangeLabel = "Strong (60-79 bits)";
  else if (effectiveEntropy >= 36) rangeLabel = "Moderate (36-59 bits)";

  return {
    length,
    poolSize,
    poolLabels,
    rawEntropy,
    effectiveEntropy,
    rangeLabel
  };
}

// ============================================================================
// PASSWORD STRENGTH ANALYZER
// ============================================================================
function analyzePassword(pw) {
  if (!pw) {
    return {
      score: 0,
      rating: "Awaiting Input",
      ratingClass: "rating-none",
      barColor: "transparent",
      checks: {
        len: false, upper: false, lower: false, num: false, sym: false, pattern: true
      },
      feedback: []
    };
  }

  const checks = {
    len: pw.length >= 12,
    upper: /[A-Z]/.test(pw),
    lower: /[a-z]/.test(pw),
    num: /[0-9]/.test(pw),
    sym: /[^a-zA-Z0-9]/.test(pw),
    pattern: true
  };

  const weaknesses = [];
  const suggestions = [];

  let score = Math.min(40, pw.length * 3);

  let varietyCount = 0;
  if (checks.upper) { score += 12; varietyCount++; }
  else suggestions.push("Add uppercase letters (A-Z) to expand the character search space.");

  if (checks.lower) { score += 12; varietyCount++; }
  else suggestions.push("Include lowercase letters (a-z) for mixed-case complexity.");

  if (checks.num) { score += 12; varietyCount++; }
  else suggestions.push("Insert numeric digits (0-9) in non-predictable positions.");

  if (checks.sym) { score += 14; varietyCount++; }
  else suggestions.push("Add special symbols (!@#$%^&*) to resist dictionary attacks.");

  if (varietyCount >= 3 && pw.length >= 12) score += 10;

  if (pw.length < 8) {
    weaknesses.push("Critically short password (" + pw.length + " characters). Short passwords can be brute-forced rapidly.");
    suggestions.push("Increase length to at least 12-16 characters.");
    score -= 20;
  } else if (pw.length < 12) {
    weaknesses.push("Moderate length (" + pw.length + " characters). Modern GPUs crack passwords under 12 characters faster.");
    suggestions.push("Extend your password to 12 or more characters.");
  }

  const lowerPw = pw.toLowerCase();
  const strippedAlpha = normalizeLeet(pw).replace(/[^a-z]/g, "");

  if (COMMON_PASSWORDS.has(lowerPw) || (strippedAlpha.length >= 4 && COMMON_PASSWORDS.has(strippedAlpha))) {
    checks.pattern = false;
    score -= 45;
    weaknesses.push("Matches or derives from a widely known leaked/dictionary password.");
    suggestions.push("Avoid common words or simple substitutions like '@' for 'a'. Use unrelated random words or a generated password.");
  }

  if (/(.)\1{2,}/.test(pw)) {
    checks.pattern = false;
    score -= 15;
    weaknesses.push("Contains repeated consecutive characters (e.g., 'aaa' or '111'), which add length without unpredictability.");
    suggestions.push("Eliminate repeated character runs.");
  }

  if (hasSequentialPattern(pw)) {
    checks.pattern = false;
    score -= 15;
    weaknesses.push("Contains sequential keyboard or alphanumeric patterns (e.g., '123', 'abc', 'qwerty').");
    suggestions.push("Break up keyboard walks and sequential numbers.");
  }

  if (/(19|20)\d{2}/.test(pw)) {
    checks.pattern = false;
    score -= 10;
    weaknesses.push("Contains a calendar year (19xx/20xx), which attackers prioritize in targeted wordlists.");
    suggestions.push("Replace dates or birth years with random digits.");
  }

  score = Math.max(0, Math.min(100, score));

  let rating = "Weak";
  let ratingClass = "rating-weak";
  let barColor = "#ef4444";

  if (score >= 85 && checks.len && varietyCount >= 3 && checks.pattern) {
    rating = "Very Strong";
    ratingClass = "rating-vstrong";
    barColor = "#06b6d4";
  } else if (score >= 65) {
    rating = "Strong";
    ratingClass = "rating-strong";
    barColor = "#10b981";
  } else if (score >= 40) {
    rating = "Medium";
    ratingClass = "rating-medium";
    barColor = "#f59e0b";
  }

  const feedback = [
    ...weaknesses.map(w => ({ type: "warn", text: "Weakness: " + w })),
    ...suggestions.map(s => ({ type: "tip", text: "Suggestion: " + s }))
  ];

  if (feedback.length === 0) {
    feedback.push({
      type: "good",
      text: "Excellent work! This password combines strong length, character diversity, and no obvious predictable patterns."
    });
  }

  return { score, rating, ratingClass, barColor, checks, feedback };
}

// ============================================================================
// CRACK TIME ESTIMATOR
// ============================================================================
function formatDuration(seconds) {
  if (!isFinite(seconds) || seconds <= 0) return "Instant (< 1 ms)";
  if (seconds < 0.001) return "Instant (< 1 millisecond)";
  if (seconds < 1) return (seconds * 1000).toFixed(1) + " milliseconds";
  if (seconds < 60) return seconds.toFixed(1) + " seconds";

  const minutes = seconds / 60;
  if (minutes < 60) return minutes.toFixed(1) + " minutes";

  const hours = minutes / 60;
  if (hours < 24) return hours.toFixed(1) + " hours";

  const days = hours / 24;
  if (days < 365.25) return days.toFixed(1) + " days";

  const years = days / 365.25;
  if (years < 1000) return years.toFixed(1) + " years";
  if (years < 1e6) return (years / 1000).toFixed(1) + " thousand years";
  if (years < 1e9) return (years / 1e6).toFixed(1) + " million years";
  if (years < 1e12) return (years / 1e9).toFixed(1) + " billion years";
  return (years / 1e12).toExponential(2) + " trillion years";
}

function updateCrackTimeUI(pw) {
  const rate = Number(document.getElementById("attack-model").value);
  const spaceEl = document.getElementById("search-space-val");
  const avgEl = document.getElementById("avg-crack-val");
  const maxEl = document.getElementById("max-crack-val");

  if (!pw) {
    spaceEl.textContent = "0";
    avgEl.textContent = "—";
    maxEl.textContent = "—";
    return;
  }

  const metrics = calculateEntropyMetrics(pw);
  const searchSpace = Math.pow(2, metrics.effectiveEntropy);
  const maxSeconds = searchSpace / rate;
  const avgSeconds = maxSeconds / 2;

  spaceEl.textContent = searchSpace < 1e9
    ? Math.round(searchSpace).toLocaleString()
    : searchSpace.toExponential(2);
  avgEl.textContent = formatDuration(avgSeconds);
  maxEl.textContent = formatDuration(maxSeconds);
}

// ============================================================================
// CRYPTOGRAPHIC PASSWORD GENERATOR
// ============================================================================
function secureIndex(max) {
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  do { window.crypto.getRandomValues(buf); } while (buf[0] >= limit);
  return buf[0] % max;
}

function generateSecurePassword() {
  const length = parseInt(document.getElementById("gen-length").value, 10);
  const useUpper = document.getElementById("opt-upper").checked;
  const useLower = document.getElementById("opt-lower").checked;
  const useNumbers = document.getElementById("opt-numbers").checked;
  const useSymbols = document.getElementById("opt-symbols").checked;
  const excludeAmbiguous = document.getElementById("opt-ambiguous").checked;

  let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  let lower = "abcdefghijklmnopqrstuvwxyz";
  let numbers = "0123456789";
  let symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?";

  if (excludeAmbiguous) {
    upper = upper.replace(/[OI]/g, "");
    lower = lower.replace(/[l]/g, "");
    numbers = numbers.replace(/[01]/g, "");
  }

  const selectedPools = [];
  if (useUpper) selectedPools.push(upper);
  if (useLower) selectedPools.push(lower);
  if (useNumbers) selectedPools.push(numbers);
  if (useSymbols) selectedPools.push(symbols);

  if (selectedPools.length === 0) {
    document.getElementById("opt-lower").checked = true;
    selectedPools.push(lower);
  }

  const allChars = selectedPools.join("");
  const chars = [];

  selectedPools.forEach(pool => {
    if (chars.length < length) chars.push(pool[secureIndex(pool.length)]);
  });
  while (chars.length < length) {
    chars.push(allChars[secureIndex(allChars.length)]);
  }

  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  document.getElementById("generated-output").value = chars.join("");
  document.getElementById("copy-status").textContent = "";
}

// ============================================================================
// PASSWORD MUTATION LAB
// ============================================================================
function runMutationLab(basePw) {
  const tbody = document.getElementById("mutation-tbody");
  if (!basePw) {
    tbody.innerHTML = '<tr><td colspan="5" class="muted center-text">Enter a sample password above to see live mutations and security impact.</td></tr>';
    return;
  }

  const leetMap = { a: "@", e: "3", i: "1", o: "0", s: "$", t: "7" };
  const leetPw = basePw.split("").map(c => leetMap[c.toLowerCase()] || c).join("");
  const titleCasePw = basePw.charAt(0).toUpperCase() + basePw.slice(1);
  const appendDigitsPw = basePw + "123";
  const yearSymbolPw = titleCasePw + "2026!";
  const reversedPw = basePw.split("").reverse().join("");

  const saltChars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
  const rand = new Uint32Array(6);
  window.crypto.getRandomValues(rand);
  const randomSuffix = Array.from(rand, n => saltChars[n % saltChars.length]).join("");
  const strongSaltedPw = basePw + "-" + randomSuffix;

  const mutations = [
    {
      name: "Original Base Password",
      value: basePw,
      note: "Baseline input before any modifications."
    },
    {
      name: "Capitalize First Letter",
      value: titleCasePw,
      note: "Minimal gain: Capitalizing the first character is the #1 rule in cracking dictionaries."
    },
    {
      name: "Predictable Leetspeak (a→@, e→3)",
      value: leetPw,
      note: "False sense of security: Modern cracking tools test standard leet substitutions automatically."
    },
    {
      name: "Append Sequential Digits (123)",
      value: appendDigitsPw,
      note: "Weak improvement: Trailing sequences like '123' are guessed within milliseconds."
    },
    {
      name: "Title Case + Year + Symbol (2026!)",
      value: yearSymbolPw,
      note: "Common human pattern: Satisfies basic complexity policies, but remains predictable."
    },
    {
      name: "Reversed Character Order",
      value: reversedPw,
      note: "Low protection: Wordlist rules include reverse-string transformations."
    },
    {
      name: "High-Entropy Random Salt Extension",
      value: strongSaltedPw,
      note: "Meaningful security gain: Unpredictable random characters sharply increase search space."
    }
  ];

  tbody.innerHTML = mutations.map(m => {
    const analysis = analyzePassword(m.value);
    const entropy = calculateEntropyMetrics(m.value);
    return `
      <tr>
        <td><strong>${escapeHtml(m.name)}</strong></td>
        <td class="mono-cell">${escapeHtml(m.value)}</td>
        <td>${entropy.effectiveEntropy.toFixed(1)} bits</td>
        <td><span class="rating-pill ${analysis.ratingClass}">${analysis.rating}</span></td>
        <td>${escapeHtml(m.note)}</td>
      </tr>
    `;
  }).join("");
}

function escapeHtml(str) {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// ============================================================================
// UI CONTROLLER & EVENT WIRING
// ============================================================================
function updateAllAnalysis(pw) {
  const res = analyzePassword(pw);
  const pill = document.getElementById("strength-pill");
  const bar = document.getElementById("strength-bar");
  const scoreLabel = document.getElementById("score-label");

  pill.textContent = res.rating;
  pill.className = "rating-pill " + res.ratingClass;
  bar.style.width = res.score + "%";
  bar.style.backgroundColor = res.barColor;
  scoreLabel.textContent = `Score: ${res.score} / 100`;

  const setCheck = (id, passed, labelText) => {
    const el = document.getElementById(id);
    el.className = passed ? "pass" : "fail";
    if (labelText) el.textContent = labelText;
  };

  setCheck("crit-len", res.checks.len, `Minimum 12 characters recommended (Current: ${pw.length})`);
  setCheck("crit-upper", res.checks.upper);
  setCheck("crit-lower", res.checks.lower);
  setCheck("crit-num", res.checks.num);
  setCheck("crit-sym", res.checks.sym);
  setCheck("crit-pattern", res.checks.pattern);

  const feedbackBox = document.getElementById("feedback-box");
  if (!pw) {
    feedbackBox.innerHTML = '<p class="muted">Enter a password above to receive detailed vulnerability diagnostics and improvement tips.</p>';
  } else {
    feedbackBox.innerHTML = res.feedback
      .map(item => `<div class="feedback-item ${item.type === "good" ? "good" : ""}">${escapeHtml(item.text)}</div>`)
      .join("");
  }

  updateCrackTimeUI(pw);

  const mutInput = document.getElementById("mutation-input");
  if (mutInput) {
    mutInput.value = pw;
    runMutationLab(pw);
  }

  const cmpA = document.getElementById("cmp-pass-a");
  if (cmpA && document.activeElement !== cmpA) {
    cmpA.value = pw;
  }

  const ent = calculateEntropyMetrics(pw);
  document.getElementById("ent-length").textContent = ent.length;
  document.getElementById("ent-pool").textContent = ent.poolSize;
  document.getElementById("ent-pool-desc").textContent = ent.poolLabels.length ? ent.poolLabels.join(", ") : "No character sets active";
  document.getElementById("ent-raw").textContent = ent.rawEntropy.toFixed(1) + " bits";
  document.getElementById("ent-effective").textContent = ent.effectiveEntropy.toFixed(1) + " bits";
  document.getElementById("ent-range-label").textContent = ent.rangeLabel;
}

function showModule(targetId) {
  document.querySelectorAll(".module-card").forEach(card => {
    card.classList.toggle("hidden", card.id !== targetId);
  });

  document.querySelectorAll(".nav-link[data-tool]").forEach(link => {
    link.classList.toggle("active", link.dataset.tool === targetId);
  });

  const currentPw = document.getElementById("master-password").value;
  if (targetId === "mod-mutation") {
    const mutVal = document.getElementById("mutation-input").value || currentPw;
    document.getElementById("mutation-input").value = mutVal;
    runMutationLab(mutVal);
  } else if (targetId === "mod-entropy") {
    updateAllAnalysis(currentPw);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const masterInput = document.getElementById("master-password");
  const toggleBtn = document.getElementById("toggle-visibility");
  const syncBtn = document.getElementById("sync-all-btn");
  const clearBtn = document.getElementById("clear-btn");

  masterInput.addEventListener("input", () => {
    updateAllAnalysis(masterInput.value);
  });

  toggleBtn.addEventListener("click", () => {
    const isHidden = masterInput.type === "password";
    masterInput.type = isHidden ? "text" : "password";
    toggleBtn.textContent = isHidden ? "Hide" : "Show";
  });

  syncBtn.addEventListener("click", () => {
    const pw = masterInput.value;
    document.getElementById("mutation-input").value = pw;
    document.getElementById("cmp-pass-a").value = pw;
    updateAllAnalysis(pw);
    runMutationLab(pw);
  });

  clearBtn.addEventListener("click", () => {
    masterInput.value = "";
    document.getElementById("mutation-input").value = "";
    document.getElementById("cmp-pass-a").value = "";
    document.getElementById("cmp-pass-b").value = "";
    document.getElementById("compare-result").innerHTML = "";
    updateAllAnalysis("");
    runMutationLab("");
  });

  const lenSlider = document.getElementById("gen-length");
  const lenVal = document.getElementById("gen-length-val");
  lenSlider.addEventListener("input", () => {
    lenVal.textContent = lenSlider.value;
    generateSecurePassword();
  });

  ["opt-upper", "opt-lower", "opt-numbers", "opt-symbols", "opt-ambiguous"].forEach(id => {
    document.getElementById(id).addEventListener("change", generateSecurePassword);
  });

  document.getElementById("generate-btn").addEventListener("click", generateSecurePassword);

  document.getElementById("copy-gen-btn").addEventListener("click", async () => {
    const val = document.getElementById("generated-output").value;
    if (!val) return;
    try {
      await navigator.clipboard.writeText(val);
      document.getElementById("copy-status").textContent = "Copied generated password to clipboard!";
    } catch {
      document.getElementById("generated-output").select();
      document.execCommand("copy");
      document.getElementById("copy-status").textContent = "Copied to clipboard!";
    }
  });

  document.getElementById("use-gen-btn").addEventListener("click", () => {
    const val = document.getElementById("generated-output").value;
    masterInput.value = val;
    masterInput.type = "text";
    toggleBtn.textContent = "Hide";
    document.getElementById("mutation-input").value = val;
    updateAllAnalysis(val);
    runMutationLab(val);
    showModule("mod-analyzer");
  });

  document.getElementById("attack-model").addEventListener("change", () => {
    updateCrackTimeUI(masterInput.value);
  });

  const mutInput = document.getElementById("mutation-input");
  mutInput.addEventListener("input", () => {
    runMutationLab(mutInput.value);
  });

  document.getElementById("mutate-btn").addEventListener("click", () => {
    runMutationLab(mutInput.value);
  });

  document.getElementById("compare-btn").addEventListener("click", () => {
    const a = document.getElementById("cmp-pass-a").value;
    const b = document.getElementById("cmp-pass-b").value;
    const out = document.getElementById("compare-result");

    if (!a || !b) {
      out.innerHTML = '<span class="muted">Enter both Password A and Password B to compare their entropy.</span>';
      return;
    }

    const entA = calculateEntropyMetrics(a);
    const entB = calculateEntropyMetrics(b);
    const diff = Math.abs(entA.effectiveEntropy - entB.effectiveEntropy).toFixed(1);
    const winner = entA.effectiveEntropy > entB.effectiveEntropy
      ? "Password A"
      : entB.effectiveEntropy > entA.effectiveEntropy
        ? "Password B"
        : "Tie";

    out.innerHTML = `
      <div class="feedback-item good">
        <strong>Password A:</strong> ${entA.effectiveEntropy.toFixed(1)} effective bits (Raw: ${entA.rawEntropy.toFixed(1)} bits, L=${entA.length}, N=${entA.poolSize})<br/>
        <strong>Password B:</strong> ${entB.effectiveEntropy.toFixed(1)} effective bits (Raw: ${entB.rawEntropy.toFixed(1)} bits, L=${entB.length}, N=${entB.poolSize})<br/>
        <strong>Result:</strong> ${winner === "Tie" ? "Both passwords have equal effective entropy." : `${winner} is stronger by ${diff} bits of effective entropy.`}
      </div>
    `;
  });

  generateSecurePassword();
});

// ============================================================================
// NAVIGATION, SPLASH SCREEN, SLIDER & HERO QUICK CHECK
// ============================================================================
(function () {
  const HASH_TO_MODULE = {
    "analyzer": "mod-analyzer",
    "generator": "mod-generator",
    "crack-time": "mod-crack",
    "mutation-lab": "mod-mutation",
    "entropy": "mod-entropy"
  };

  function showPage(name) {
    ["home", "tools", "vault", "search", "database", "about"].forEach(p => {
      const el = document.getElementById("view-" + p);
      if (el) el.classList.toggle("hidden", p !== name);
    });
    document.querySelectorAll(".nav-link").forEach(link => {
      link.classList.toggle("active", link.dataset.view === name);
    });
    window.scrollTo(0, 0);
    window.dispatchEvent(new CustomEvent("cg:view", { detail: { view: name } }));
  }
  window.cgShowPage = showPage;

  function openTool(moduleId) {
    showPage("tools");
    showModule(moduleId);
  }

  function handleRoute() {
    const hash = location.hash.replace("#", "");
    if (HASH_TO_MODULE[hash]) {
      openTool(HASH_TO_MODULE[hash]);
    } else if (["vault", "search", "database", "about"].includes(hash)) {
      showPage(hash);
    } else {
      showPage("home");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const splash = document.getElementById("splash");
    const app = document.getElementById("app");
    let splashDone = false;

    function endSplash() {
      if (splashDone) return;
      splashDone = true;
      app.classList.remove("is-hidden");
      splash.classList.add("leave");
      setTimeout(() => splash.remove(), 500);
    }
    const skipFast = document.referrer && (document.referrer.includes("signin.html") || document.referrer.includes("signup.html"));
    setTimeout(endSplash, skipFast ? 650 : 1800);
    document.getElementById("splash-skip").addEventListener("click", endSplash);

    document.querySelectorAll("[data-view]").forEach(link => {
      link.addEventListener("click", e => {
        e.preventDefault();
        const target = link.dataset.view;
        location.hash = target;
        showPage(target);
      });
    });

    document.querySelectorAll("[data-tool]").forEach(el => {
      el.addEventListener("click", e => {
        e.preventDefault();
        const modId = el.dataset.tool;
        const slug = Object.keys(HASH_TO_MODULE).find(k => HASH_TO_MODULE[k] === modId) || "analyzer";
        location.hash = slug;
        openTool(modId);
      });
    });

    window.addEventListener("hashchange", handleRoute);
    handleRoute();

    // Slider
    const track = document.getElementById("slides");
    const count = track.children.length;
    const dotsWrap = document.getElementById("slide-dots");
    let current = 0;
    let timer = null;

    for (let i = 0; i < count; i++) {
      const b = document.createElement("button");
      b.type = "button";
      b.setAttribute("aria-label", "Slide " + (i + 1));
      b.addEventListener("click", () => { goTo(i); restart(); });
      dotsWrap.appendChild(b);
    }

    function goTo(i) {
      current = (i + count) % count;
      track.style.transform = "translateX(-" + current * 100 + "%)";
      [...dotsWrap.children].forEach((d, n) => d.classList.toggle("on", n === current));
    }
    function restart() {
      clearInterval(timer);
      timer = setInterval(() => goTo(current + 1), 5000);
    }
    document.getElementById("slide-prev").addEventListener("click", () => { goTo(current - 1); restart(); });
    document.getElementById("slide-next").addEventListener("click", () => { goTo(current + 1); restart(); });

    const slider = document.getElementById("slider");
    slider.addEventListener("mouseenter", () => clearInterval(timer));
    slider.addEventListener("mouseleave", restart);
    goTo(0);
    restart();

    // Hero quick check
    const heroInput = document.getElementById("hero-input");
    const heroPill = document.getElementById("hero-pill");
    const heroTime = document.getElementById("hero-time");

    heroInput.addEventListener("input", () => {
      const pw = heroInput.value;
      if (!pw) {
        heroPill.className = "rating-pill rating-none";
        heroPill.textContent = "Waiting";
        heroTime.textContent = "Single-GPU offline estimate appears as you type.";
        return;
      }
      const res = analyzePassword(pw);
      const m = calculateEntropyMetrics(pw);
      const avgSeconds = Math.pow(2, m.effectiveEntropy) / 1e9 / 2;
      heroPill.className = "rating-pill " + res.ratingClass;
      heroPill.textContent = res.rating;
      heroTime.innerHTML = "Average crack time: <strong>" + escapeHtml(formatDuration(avgSeconds)) + "</strong>";
    });

    document.getElementById("hero-eye").addEventListener("click", e => {
      const hidden = heroInput.type === "password";
      heroInput.type = hidden ? "text" : "password";
      e.target.textContent = hidden ? "Hide" : "Show";
    });

    document.getElementById("hero-open").addEventListener("click", () => {
      const master = document.getElementById("master-password");
      master.value = heroInput.value;
      updateAllAnalysis(master.value);
      location.hash = "analyzer";
      openTool("mod-analyzer");
    });
  });
})();
