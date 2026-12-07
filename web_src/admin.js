/**
 * TernaryMessanger (TM) Admin Console Controller
 * Polygonal Research & Development Lab Pvt Ltd
 */

let adminToken = localStorage.getItem("tm_admin_token") || null;
let allUsers = [];
let allCountries = [];
let selectedCountry = "ALL";

const adminLoginView = document.getElementById("admin-login-view");
const adminDashboardView = document.getElementById("admin-dashboard-view");
const adminForm = document.getElementById("admin-form");
const adminError = document.getElementById("admin-error");
const btnAdminLogout = document.getElementById("btn-admin-logout");
const btnRefreshAdmin = document.getElementById("btn-refresh-admin");

const statUsers = document.getElementById("stat-users");
const statSockets = document.getElementById("stat-sockets");
const statSent = document.getElementById("stat-sent");
const statDelivered = document.getElementById("stat-delivered");
const statRead = document.getElementById("stat-read");
const statQueued = document.getElementById("stat-queued");
const statBlocked = document.getElementById("stat-blocked");

const countryTotalCount = document.getElementById("country-total-count");
const countryListContainer = document.getElementById("country-list-container");
const selectedCountryPill = document.getElementById("selected-country-pill");
const adminUserSearch = document.getElementById("admin-user-search");
const usersTbody = document.getElementById("admin-users-tbody");

window.addEventListener("DOMContentLoaded", () => {
    if (adminToken) {
        showDashboard();
    } else {
        showLogin();
    }
});

function showLogin() {
    adminLoginView.style.display = "flex";
    adminDashboardView.style.display = "none";
}

function showDashboard() {
    adminLoginView.style.display = "none";
    adminDashboardView.style.display = "block";
    loadAdminData();
}

adminForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    adminError.style.display = "none";

    const username = document.getElementById("admin-user").value.trim();
    const password = document.getElementById("admin-pass").value;

    try {
        const resp = await fetch("/api/admin/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password }),
        });

        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || "Authentication failed");

        adminToken = data.admin_token;
        localStorage.setItem("tm_admin_token", adminToken);
        showDashboard();
    } catch (err) {
        adminError.textContent = err.message;
        adminError.style.display = "block";
    }
});

btnAdminLogout.addEventListener("click", () => {
    localStorage.removeItem("tm_admin_token");
    adminToken = null;
    showLogin();
});

btnRefreshAdmin.addEventListener("click", loadAdminData);
adminUserSearch.addEventListener("input", filterAndRenderUsers);

async function loadAdminData() {
    if (!adminToken) return;

    try {
        // 1. Fetch Top KPI Metrics
        const sResp = await fetch(`/api/admin/stats?token=${adminToken}`);
        if (sResp.status === 401 || sResp.status === 403) {
            localStorage.removeItem("tm_admin_token");
            showLogin();
            return;
        }
        const sData = await sResp.json();
        statUsers.textContent = sData.total_users;
        statSockets.textContent = sData.active_sockets;
        statSent.textContent = sData.total_sent;
        statDelivered.textContent = sData.total_delivered;
        statRead.textContent = sData.total_read;
        statQueued.textContent = sData.queued_messages;
        statBlocked.textContent = sData.blocked_users + sData.suspended_users;

        // 2. Fetch Users & Country Geolocation Directory
        const uResp = await fetch(`/api/admin/users?token=${adminToken}`);
        const uData = await uResp.json();
        allUsers = uData.users || [];
        allCountries = uData.countries || [];

        renderCountrySidebar();
        filterAndRenderUsers();
    } catch (e) {
        console.error("[Admin] Data load error:", e);
    }
}

function renderCountrySidebar() {
    countryListContainer.innerHTML = "";
    countryTotalCount.textContent = `${allCountries.length} countries`;

    // 1. All Countries option
    const allItem = document.createElement("div");
    allItem.className = `country-item ${selectedCountry === 'ALL' ? 'active' : ''}`;
    allItem.onclick = () => selectCountryFilter("ALL", "🌐 All Countries");
    allItem.innerHTML = `
      <span>🌐 All Countries</span>
      <span class="country-badge">${allUsers.length}</span>
    `;
    countryListContainer.appendChild(allItem);

    // 2. List each country
    allCountries.forEach(c => {
        const item = document.createElement("div");
        item.className = `country-item ${selectedCountry === c.country_code ? 'active' : ''}`;
        item.onclick = () => selectCountryFilter(c.country_code, `${c.flag} ${c.country_name}`);
        item.innerHTML = `
          <span>${c.flag} ${escapeHtml(c.country_name)}</span>
          <span class="country-badge">${c.count}</span>
        `;
        countryListContainer.appendChild(item);
    });
}

function selectCountryFilter(code, label) {
    selectedCountry = code;
    selectedCountryPill.textContent = label;
    renderCountrySidebar();
    filterAndRenderUsers();
}

function filterAndRenderUsers() {
    const query = adminUserSearch.value.trim().toLowerCase();
    const cleanQuery = query.startsWith("@") ? query.slice(1) : query;

    let filtered = allUsers;

    // Filter by Country
    if (selectedCountry !== "ALL") {
        filtered = filtered.filter(u => u.country_code === selectedCountry);
    }

    // Filter by Search Query
    if (cleanQuery) {
        filtered = filtered.filter(u =>
            (u.username && u.username.toLowerCase().includes(cleanQuery)) ||
            (u.display_name && u.display_name.toLowerCase().includes(cleanQuery)) ||
            (u.registration_ip && u.registration_ip.toLowerCase().includes(cleanQuery)) ||
            (u.city && u.city.toLowerCase().includes(cleanQuery)) ||
            (u.country_name && u.country_name.toLowerCase().includes(cleanQuery))
        );
    }

    // Always sorted by messages_sent descending
    filtered.sort((a, b) => b.messages_sent - a.messages_sent);

    renderUsersTable(filtered);
}

function renderUsersTable(users) {
    usersTbody.innerHTML = "";
    if (users.length === 0) {
        usersTbody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding: 28px; color: var(--text-muted);">No accounts match the selected country filter or query.</td></tr>`;
        return;
    }

    users.forEach(u => {
        const tr = document.createElement("tr");

        let statusTag = `<span class="tag-status tag-active">Active</span>`;
        if (u.is_blocked) {
            statusTag = `<span class="tag-status tag-blocked">Blocked Forever</span>`;
        } else if (u.is_suspended) {
            statusTag = `<span class="tag-status tag-suspended">Suspended</span>`;
        }

        const onlineDot = u.is_online 
            ? `<span style="color:var(--accent-emerald); font-weight:600;">● Online</span>` 
            : `<span style="color:var(--text-muted)">○ Offline</span>`;

        let actionButtons = "";
        if (u.username !== "admin") {
            if (u.is_suspended || u.is_blocked) {
                actionButtons += `<button class="btn-act" onclick="userAction('${u.username}', 'reactivate')">Reactivate</button>`;
            } else {
                actionButtons += `<button class="btn-act" onclick="userAction('${u.username}', 'suspend')">Suspend</button>`;
                actionButtons += `<button class="btn-act danger" onclick="userAction('${u.username}', 'block')">Block</button>`;
            }
            actionButtons += `<button class="btn-act" title="Clear IP registration binding" onclick="userAction('${u.username}', 'reset_ip')">Reset IP</button>`;
            actionButtons += `<button class="btn-act danger" title="Delete account vault completely" onclick="deleteUser('${u.username}')">Delete</button>`;
        } else {
            actionButtons = `<span style="color:var(--text-muted); font-size: 11px;">Master Admin</span>`;
        }

        const cityPart = u.city ? ` <span style="color:var(--text-muted); font-size:11px;">(${escapeHtml(u.city)})</span>` : "";

        tr.innerHTML = `
          <td><strong>@${escapeHtml(u.username)}</strong></td>
          <td>${escapeHtml(u.display_name)}</td>
          <td><span>${u.flag} ${escapeHtml(u.country_name)}</span>${cityPart}</td>
          <td><code style="font-size:11px; background:rgba(255,255,255,0.06); padding:2px 6px; border-radius:4px;">${escapeHtml(u.registration_ip)}</code></td>
          <td>
            <div style="display: flex; gap: 4px; align-items: center;">
              <span class="msg-metric-tag msg-sent" title="Messages Sent">↑ ${u.messages_sent}</span>
              <span class="msg-metric-tag msg-delivered" title="Delivered">✓✓ ${u.messages_delivered}</span>
              <span class="msg-metric-tag msg-read" title="Read">✓✓ ${u.messages_read}</span>
            </div>
          </td>
          <td>${statusTag}</td>
          <td>${onlineDot}<div style="font-size:10px; color:var(--text-muted); margin-top:2px;">Seen: ${u.last_seen || 'recently'}</div></td>
          <td><div class="action-btn-group">${actionButtons}</div></td>
        `;
        usersTbody.appendChild(tr);
    });
}

window.userAction = async function(username, action) {
    if (!confirm(`Confirm action '${action.toUpperCase()}' for user @${username}?`)) return;

    try {
        const resp = await fetch(`/api/admin/users/${username}/action?token=${adminToken}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ action }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || "Action failed");
        loadAdminData();
    } catch (e) {
        alert("Error: " + e.message);
    }
};

window.deleteUser = async function(username) {
    if (!confirm(`WARNING: Are you sure you want to completely DELETE vault for user @${username}? This action is irreversible.`)) return;
    window.userAction(username, 'delete');
};

function escapeHtml(text) {
    if (!text) return "";
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}
