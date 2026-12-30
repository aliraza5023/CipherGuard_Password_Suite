// ============================================================================
// CIPHERGUARD AUTH PAGES CONTROLLER (signin.html & signup.html)
// ============================================================================

(function () {
  function showAlert(msg, kind) {
    const el = document.getElementById("auth-alert");
    if (!el) return;
    el.textContent = msg;
    el.className = "auth-alert " + (kind === "success" ? "is-success" : "is-error");
  }

  function clearAlert() {
    const el = document.getElementById("auth-alert");
    if (!el) return;
    el.className = "auth-alert hidden";
    el.textContent = "";
  }

  function scoreQuickPassword(pw) {
    if (!pw) return { score: 0, label: "waiting for input", color: "transparent" };
    let score = Math.min(40, pw.length * 3);
    if (/[A-Z]/.test(pw)) score += 15;
    if (/[a-z]/.test(pw)) score += 12;
    if (/[0-9]/.test(pw)) score += 15;
    if (/[^a-zA-Z0-9]/.test(pw)) score += 18;
    score = Math.min(100, score);
    if (score >= 85 && pw.length >= 12) return { score, label: `Very Strong (${score}/100)`, color: "#06b6d4" };
    if (score >= 65) return { score, label: `Strong (${score}/100)`, color: "#10b981" };
    if (score >= 40) return { score, label: `Medium (${score}/100)`, color: "#f59e0b" };
    return { score, label: `Weak (${score}/100)`, color: "#ef4444" };
  }

  async function checkDatabaseHealth() {
    const bar = document.getElementById("db-status-bar");
    const text = document.getElementById("db-status-text");
    if (!bar || !text) return;
    try {
      const res = await fetch("/api/health", { credentials: "same-origin" });
      const data = await res.json();
      if (res.ok && data.status === "connected") {
        const pg = data.postgres || {};
        bar.className = "db-status-pill is-online";
        text.textContent = `PostgreSQL connected · ${pg.database || "cipherguard_db"} · ${pg.users_count ?? 0} registered user(s)`;
      } else {
        bar.className = "db-status-pill is-offline";
        text.textContent = "PostgreSQL offline — run setup_db.py and start app.py";
      }
    } catch {
      bar.className = "db-status-pill is-offline";
      text.textContent = "API server unreachable — start run_server.bat (http://127.0.0.1:5000)";
    }
  }

  async function redirectIfAuthenticated() {
    try {
      const res = await fetch("/api/auth/me", { credentials: "same-origin" });
      if (res.ok) {
        location.replace("index.html#home");
      }
    } catch {
      // ignore if offline
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    checkDatabaseHealth();
    redirectIfAuthenticated();

    // Password reveal buttons
    document.querySelectorAll("[data-toggle-pw]").forEach(btn => {
      btn.addEventListener("click", () => {
        const input = document.getElementById(btn.dataset.togglePw);
        if (!input) return;
        const hidden = input.type === "password";
        input.type = hidden ? "text" : "password";
        btn.textContent = hidden ? "Hide" : "Show";
      });
    });

    // Sign-In Form
    const signinForm = document.getElementById("signin-form");
    if (signinForm) {
      const fillDemoBtn = document.getElementById("fill-demo-btn");
      if (fillDemoBtn) {
        fillDemoBtn.addEventListener("click", () => {
          document.getElementById("signin-identifier").value = "CG-1001";
          document.getElementById("signin-password").value = "DemoPass@2026!";
          clearAlert();
        });
      }

      signinForm.addEventListener("submit", async e => {
        e.preventDefault();
        clearAlert();
        const identifier = document.getElementById("signin-identifier").value.trim();
        const password = document.getElementById("signin-password").value;
        const btn = document.getElementById("signin-submit");

        if (!identifier || !password) {
          showAlert("Please enter your Name / ID / Username / Email and password.", "error");
          return;
        }

        btn.disabled = true;
        btn.textContent = "Signing in...";
        try {
          const res = await fetch("/api/auth/signin", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            credentials: "same-origin",
            body: JSON.stringify({ identifier, password })
          });
          const data = await res.json();
          if (!res.ok) {
            showAlert(data.error || "Sign in failed.", "error");
            return;
          }
          if (data.token) localStorage.setItem("cg_token", data.token);
          showAlert(`Welcome back, ${data.user.full_name} (${data.user.user_code})! Opening suite...`, "success");
          setTimeout(() => { location.href = "index.html#home"; }, 450);
        } catch {
          showAlert("Cannot reach the server. Please start run_server.bat and open http://127.0.0.1:5000/signin.html", "error");
        } finally {
          btn.disabled = false;
          btn.textContent = "Sign In & Open Suite";
        }
      });
    }

    // Sign-Up Form
    const signupForm = document.getElementById("signup-form");
    if (signupForm) {
      const pwInput = document.getElementById("signup-password");
      const bar = document.getElementById("signup-meter-bar");
      const lbl = document.getElementById("signup-meter-label");

      pwInput.addEventListener("input", () => {
        const res = scoreQuickPassword(pwInput.value);
        bar.style.width = res.score + "%";
        bar.style.backgroundColor = res.color;
        lbl.textContent = "Strength: " + res.label;
      });

      signupForm.addEventListener("submit", async e => {
        e.preventDefault();
        clearAlert();
        const payload = {
          full_name: document.getElementById("signup-name").value.trim(),
          username: document.getElementById("signup-username").value.trim(),
          email: document.getElementById("signup-email").value.trim(),
          department: document.getElementById("signup-dept").value.trim(),
          password: document.getElementById("signup-password").value,
          confirm_password: document.getElementById("signup-confirm").value
        };
        const btn = document.getElementById("signup-submit");

        if (payload.full_name.length < 2) {
          showAlert("Please enter your full name (at least 2 characters).", "error");
          return;
        }
        if (payload.password.length < 8) {
          showAlert("Password must be at least 8 characters long.", "error");
          return;
        }
        if (payload.password !== payload.confirm_password) {
          showAlert("Passwords do not match.", "error");
          return;
        }

        btn.disabled = true;
        btn.textContent = "Creating account...";
        try {
          const res = await fetch("/api/auth/signup", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            credentials: "same-origin",
            body: JSON.stringify(payload)
          });
          const data = await res.json();
          if (!res.ok) {
            showAlert(data.error || "Sign up failed.", "error");
            return;
          }
          if (data.token) localStorage.setItem("cg_token", data.token);
          showAlert(`Account created! Your ID is ${data.user.user_code}. Entering suite...`, "success");
          setTimeout(() => { location.href = "index.html#home"; }, 650);
        } catch {
          showAlert("Cannot reach the server. Please start run_server.bat and open http://127.0.0.1:5000/signup.html", "error");
        } finally {
          btn.disabled = false;
          btn.textContent = "Create Account & Enter Suite";
        }
      });
    }
  });
})();
