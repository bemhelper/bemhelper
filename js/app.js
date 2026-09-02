// BEM Helper - Main Application Logic

async function verifyAdminToken(token) {
  if (!token) return false;
  try {
    const res = await fetch('/api/admin-verify?token=' + encodeURIComponent(token));
    return res.ok;
  } catch (e) {
    return false;
  }
}

async function verifyUserToken(token) {
  if (!token) return false;
  try {
    const res = await fetch('/api/verify?token=' + encodeURIComponent(token));
    return res.ok;
  } catch (e) {
    return false;
  }
}

async function logoutAll() {
  const userToken = localStorage.getItem('bem_user_token');
  const adminToken = localStorage.getItem('bem_admin_token');
  if (userToken) {
    try { await fetch('/api/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: userToken }) }); } catch (e) { }
  }
  if (adminToken) {
    try { await fetch('/api/admin-logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: adminToken }) }); } catch (e) { }
  }
  localStorage.removeItem('bem_current_user');
  localStorage.removeItem('bem_user_token');
  localStorage.removeItem('bem_admin_token');
}

async function logoutAdmin(token) {
  if (token) {
    try {
      await fetch('/api/admin-logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token })
      });
    } catch (e) { }
  }
  localStorage.removeItem('bem_admin_token');
}

async function checkAuthState() {
  const navLinks = document.getElementById('navLinks');
  if (!navLinks) return;

  const userToken = localStorage.getItem('bem_user_token');
  const adminToken = localStorage.getItem('bem_admin_token');
  const isUser = await verifyUserToken(userToken);
  const isAdmin = adminToken ? await verifyAdminToken(adminToken) : false;
  const loginBtn = document.getElementById('loginBtn');
  const subscribeBtn = document.getElementById('subscribeBtn');

  if (isUser || isAdmin) {
    const existingDash = navLinks.querySelector('.dash-link');
    if (existingDash) existingDash.remove();

    const subjectsLink = document.createElement('a');
    subjectsLink.href = 'subjects.html';
    subjectsLink.textContent = 'صفحة المواد';
    subjectsLink.className = '';
    navLinks.insertBefore(subjectsLink, loginBtn);

    if (isAdmin) {
      const adminLink = document.createElement('a');
      adminLink.href = 'admin.html';
      adminLink.textContent = 'لوحة التحكم';
      adminLink.className = 'dash-link';
      navLinks.insertBefore(adminLink, loginBtn);
    }

    if (loginBtn) loginBtn.style.display = 'none';
    if (subscribeBtn) subscribeBtn.style.display = 'none';

    const logoutBtn = document.createElement('button');
    logoutBtn.textContent = 'تسجيل الخروج';
    logoutBtn.className = 'btn-outline';
    logoutBtn.onclick = async function() {
      await logoutAll();
      window.location.href = 'index.html';
    };
    navLinks.appendChild(logoutBtn);
  }
}
