const API = 'http://localhost:5000';

// ─── Auth helpers ───────────────────────────────────────────────────────────
function getUser() {
  try { return JSON.parse(localStorage.getItem('bh_user')); } catch { return null; }
}

async function requireAuth() {
  if (!localStorage.getItem('bh_token')) {
    window.location.href = 'login.html';
  }
}

function populateUser() {
  const u = getUser();
  if (!u) return;
  const el = document.getElementById('sidebarUserName');
  const rl = document.getElementById('sidebarUserRole');
  const av = document.getElementById('sidebarAvatar');
  if (el) el.textContent = u.name;
  if (rl) rl.textContent = u.role;
  if (av) av.textContent = u.name[0].toUpperCase();
}
async function logout() {
  const u = getUser();
  const urlObj = new URL(`${API}/api/logout`);
  if (u && u.name) urlObj.searchParams.append('u', u.name);
  await fetch(urlObj.toString(), { method:'POST', credentials:'include' }).catch(()=>{});
  
  localStorage.removeItem('bh_user');
  localStorage.removeItem('bh_token');
  window.location.href = 'login.html';
}

// ─── Format helpers ─────────────────────────────────────────────────────────
function fmtCurrency(v, compact=false) {
  if (compact && v >= 1e6) return '$' + (v/1e6).toFixed(1) + 'M';
  if (compact && v >= 1e3) return '$' + (v/1e3).toFixed(0) + 'K';
  return '$' + v.toLocaleString('en-US', {minimumFractionDigits:0, maximumFractionDigits:0});
}
function fmtNum(v) { return v.toLocaleString('en-US'); }
function fmtPct(v) { return (v > 0 ? '+' : '') + v.toFixed(1) + '%'; }
function changeClass(v) { return v > 0 ? 'up' : v < 0 ? 'down' : 'flat'; }
function changeArrow(v) { return v > 0 ? '▲' : v < 0 ? '▼' : '→'; }

// ─── API wrapper ─────────────────────────────────────────────────────────────
async function apiFetch(url, opts = {}) {
  const u = getUser();
  const urlObj = new URL(`${API}${url}`);
  if (u && u.name) {
    urlObj.searchParams.append('u', u.name);
  }
  const res = await fetch(urlObj.toString(), { credentials: 'include', ...opts });
  return res.json();
}

// ─── Sidebar markup builder ──────────────────────────────────────────────────
function buildSidebar(activePage) {
  const pages = [
    { id: 'upload',     label: 'Upload Data',  href: 'upload.html',     icon: iconUpload() },
    { id: 'dashboard',  label: 'Dashboard',    href: 'dashboard.html',  icon: iconHome()   },
    { id: 'forecast',   label: 'Forecast',     href: 'forecast.html',   icon: iconChart()  },
    { id: 'analytics',  label: 'Analytics',    href: 'analytics.html',  icon: iconBar()    },
    { id: 'data',       label: 'Data Explorer',href: 'data.html',       icon: iconTable()  },
  ];
  const navHtml = pages.map(p => `
    <a href="${p.href}" class="nav-item ${activePage===p.id?'active':''}">
      ${p.icon} ${p.label}
    </a>`).join('');

  return `
    <div class="sidebar-logo">
      <div class="logo-mark">B</div>
      <div class="brand">Business<span>Helper</span><sub>AI Forecasting</sub></div>
    </div>
    <div class="nav-section">
      <div class="nav-section-label">Main</div>
      ${navHtml}
    </div>
    <div class="sidebar-bottom">
      <div class="user-card">
        <div class="avatar" id="sidebarAvatar">A</div>
        <div class="user-info">
          <div class="user-name" id="sidebarUserName">Loading…</div>
          <div class="user-role" id="sidebarUserRole"></div>
        </div>
        <button class="btn-logout" onclick="logout()" title="Logout">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9"/>
          </svg>
        </button>
      </div>
    </div>`;
}

// ─── SVG icons ───────────────────────────────────────────────────────────────
function iconUpload(){ return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>`; }
function iconHome()  { return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 9l9-7 9 7v11a2 2 0 01-2 2H5a2 2 0 01-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>`; }
function iconChart() { return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`; }
function iconBar()   { return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M8 17V13M12 17V9M16 17V11"/></svg>`; }
function iconTable() { return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M3 15h18M9 3v18"/></svg>`; }
