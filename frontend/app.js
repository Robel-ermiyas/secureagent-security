/* SecureAgent Security Edition Frontend Client */

let csrfToken = "";

function showMsg(el, text, isError = false) {
  el.textContent = text;
  el.className = isError ? "alert-box error" : "alert-box";
  el.hidden = false;
}

function initLogin() {
  const form = document.getElementById("login-form");
  if (!form) return;

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = document.getElementById("login-error");
    errBox.hidden = true;

    const payload = {
      user_id: document.getElementById("user-id").value.trim(),
      password: document.getElementById("password").value,
      mfa_code: document.getElementById("mfa-code").value.trim(),
    };

    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (data.mfa_required) {
      document.getElementById("mfa-box").hidden = false;
      showMsg(errBox, data.message, false);
      return;
    }
    if (!res.ok) {
      showMsg(errBox, data.error || "Sign in failed.", true);
      return;
    }
    window.location.href = "/dashboard.html";
  });
}

async function initRegister() {
  const form = document.getElementById("register-form");
  if (!form) return;

  let captchaId = "";
  const capRes = await fetch("/api/captcha");
  const capData = await capRes.json();
  captchaId = capData.captcha_id;
  document.getElementById("captcha-label").textContent = `CAPTCHA: ${capData.question}`;

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("reg-feedback");
    const res = await fetch("/api/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        user_id: document.getElementById("reg-id").value.trim(),
        name: document.getElementById("reg-name").value.trim(),
        email: document.getElementById("reg-email").value.trim(),
        password: document.getElementById("reg-password").value,
        captcha_id: captchaId,
        captcha_answer: document.getElementById("captcha-answer").value.trim(),
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      showMsg(fb, data.error || "Registration failed.", true);
      return;
    }
    showMsg(fb, `Registered! Verification token: ${data.verification_token}`);
    document.getElementById("verify-token").value = data.verification_token;
    document.getElementById("verify-form").hidden = false;
  });

  document.getElementById("verify-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("reg-feedback");
    const res = await fetch("/api/verify-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ verification_token: document.getElementById("verify-token").value.trim() }),
    });
    const data = await res.json();
    showMsg(fb, data.message || data.error, !res.ok);
  });
}

async function initDashboard() {
  const srvList = document.getElementById("services-list");
  if (!srvList) return;

  const meRes = await fetch("/api/me");
  if (!meRes.ok) {
    window.location.href = "/login.html";
    return;
  }
  const meData = await meRes.json();
  csrfToken = meData.csrf_token;
  const user = meData.user;

  document.getElementById("user-badge").textContent = `${user.name} (${user.role}) — ${user.email_masked}`;
  document.getElementById("mfa-status").textContent = user.mfa_enabled ? "Enabled (TOTP)" : "Not Enabled";

  document.getElementById("logout-btn").addEventListener("click", async () => {
    await fetch("/api/logout", { method: "POST", headers: { "X-CSRF-Token": csrfToken } });
    window.location.href = "/login.html";
  });

  const srvRes = await fetch("/api/services");
  const srvData = await srvRes.json();
  const select = document.getElementById("service-select");
  srvData.services.forEach((s) => {
    const card = document.createElement("div");
    card.className = "service-card";
    const h = document.createElement("h4");
    h.textContent = `${s.name} [${s.classification}]`;
    const p = document.createElement("p");
    p.textContent = `${s.description} (Allowed: ${s.allowed_roles.join(", ")})`;
    card.append(h, p);
    srvList.appendChild(card);

    const opt = document.createElement("option");
    opt.value = s.id;
    opt.textContent = `${s.id} — ${s.name}`;
    select.appendChild(opt);
  });

  async function refreshRequests() {
    const res = await fetch("/api/requests");
    const data = await res.json();
    const ul = document.getElementById("requests-list");
    ul.textContent = "";
    data.requests.forEach((r) => {
      const li = document.createElement("li");
      li.textContent = `${r.request_id}: ${r.service_id} (${r.status}) — ${r.user_id}`;
      ul.appendChild(li);
    });
  }
  await refreshRequests();

  document.getElementById("request-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = document.getElementById("request-feedback");
    const res = await fetch("/api/requests", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
      body: JSON.stringify({
        service_id: select.value,
        notes: document.getElementById("request-notes").value,
      }),
    });
    const data = await res.json();
    showMsg(fb, res.ok ? `Submitted ${data.request_id}` : data.error, !res.ok);
    if (res.ok) await refreshRequests();
  });

  document.getElementById("mfa-enroll-btn").addEventListener("click", async () => {
    const res = await fetch("/api/mfa/enroll", { method: "POST", headers: { "X-CSRF-Token": csrfToken } });
    const data = await res.json();
    document.getElementById("mfa-secret").textContent = data.secret;
    document.getElementById("mfa-demo-code").textContent = data.current_totp_demo;
    document.getElementById("mfa-backups").textContent = data.backup_codes.join(", ");
    document.getElementById("mfa-enroll-box").hidden = false;
  });

  document.getElementById("mfa-enable-btn").addEventListener("click", async () => {
    const code = document.getElementById("mfa-verify-input").value.trim();
    const res = await fetch("/api/mfa/enable", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
      body: JSON.stringify({ code }),
    });
    const data = await res.json();
    document.getElementById("mfa-status").textContent = res.ok ? "Enabled (TOTP)" : data.error;
  });

  async function refreshRoleRequests() {
    const res = await fetch("/api/roles/requests");
    const data = await res.json();
    const ul = document.getElementById("role-requests-list");
    ul.textContent = "";
    data.role_requests.forEach((rc) => {
      const li = document.createElement("li");
      li.textContent = `${rc.id}: ${rc.target_user_id} -> ${rc.requested_role} [${rc.status}] `;
      if (user.role === "security_admin" && rc.status === "Pending") {
        const btn = document.createElement("button");
        btn.className = "btn-secondary";
        btn.textContent = "Approve";
        btn.addEventListener("click", async () => {
          const r = await fetch("/api/roles/review", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
            body: JSON.stringify({ id: rc.id, decision: "Approved" }),
          });
          const d = await r.json();
          showMsg(document.getElementById("role-feedback"), r.ok ? `Approved ${rc.id}` : d.error, !r.ok);
          await refreshRoleRequests();
        });
        li.appendChild(btn);
      }
      ul.appendChild(li);
    });
  }
  await refreshRoleRequests();

  document.getElementById("role-request-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await fetch("/api/roles/request", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
      body: JSON.stringify({
        requested_role: document.getElementById("role-select").value,
        reason: document.getElementById("role-reason").value,
      }),
    });
    const data = await res.json();
    showMsg(document.getElementById("role-feedback"), res.ok ? `Created ${data.id}` : data.error, !res.ok);
    await refreshRoleRequests();
  });

  if (user.role === "security_admin") {
    document.getElementById("security-admin-panel").hidden = false;

    async function refreshAdmin() {
      const [aRes, alRes, bRes] = await Promise.all([
        fetch("/api/audit"),
        fetch("/api/alerts"),
        fetch("/api/backups"),
      ]);
      const aData = await aRes.json();
      const alData = await alRes.json();
      const bData = await bRes.json();

      const auditUl = document.getElementById("audit-list");
      auditUl.textContent = "";
      aData.logs.slice(0, 12).forEach((l) => {
        const li = document.createElement("li");
        li.textContent = `#${l.seq} [${l.timestamp}] ${l.actor_id} ${l.event_type} (${l.outcome})`;
        auditUl.appendChild(li);
      });

      const alertsUl = document.getElementById("alerts-list");
      alertsUl.textContent = "";
      alData.alerts.forEach((al) => {
        const li = document.createElement("li");
        li.textContent = `[${al.severity}] ${al.alert_type}: ${al.message}`;
        alertsUl.appendChild(li);
      });

      const bkUl = document.getElementById("backups-list");
      bkUl.textContent = "";
      bData.backups.forEach((bk) => {
        const li = document.createElement("li");
        li.textContent = `${bk.filename} (${bk.encrypted_size_bytes} B) `;
        const btn = document.createElement("button");
        btn.className = "btn-secondary";
        btn.textContent = "Verify & Restore";
        btn.addEventListener("click", async () => {
          const r = await fetch("/api/backups/restore", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
            body: JSON.stringify({ filename: bk.filename }),
          });
          const d = await r.json();
          showMsg(document.getElementById("backup-feedback"), d.message, !r.ok);
        });
        li.appendChild(btn);
        bkUl.appendChild(li);
      });
    }
    await refreshAdmin();

    document.getElementById("verify-chain-btn").addEventListener("click", async () => {
      const res = await fetch("/api/audit/verify");
      const data = await res.json();
      showMsg(
        document.getElementById("chain-status"),
        data.valid ? `CHAIN VALID (${data.total_entries} entries verified)` : `TAMPERING DETECTED at seq ${data.broken_seq}`,
        !data.valid
      );
    });

    document.getElementById("backup-create-btn").addEventListener("click", async () => {
      const res = await fetch("/api/backups/create", { method: "POST", headers: { "X-CSRF-Token": csrfToken } });
      const data = await res.json();
      showMsg(document.getElementById("backup-feedback"), `Created ${data.manifest.filename}`, !res.ok);
      await refreshAdmin();
    });
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initLogin();
  initRegister();
  initDashboard();
});
