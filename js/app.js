// BEM Helper - Main Application Logic

function checkAuthState() {
  const user = JSON.parse(localStorage.getItem('bem_current_user') || 'null');
  const isAdmin = localStorage.getItem('bem_admin_logged') === 'true';
  const loginBtn = document.getElementById('loginBtn');
  const subscribeBtn = document.getElementById('subscribeBtn');
  const navLinks = document.getElementById('navLinks');

  if (!navLinks) return;

  if (user || isAdmin) {
    const existingDash = navLinks.querySelector('.dash-link');
    if (existingDash) existingDash.remove();

    if (isAdmin) {
      const adminLink = document.createElement('a');
      adminLink.href = 'admin.html';
      adminLink.textContent = 'لوحة التحكم';
      adminLink.className = '';
      navLinks.insertBefore(adminLink, loginBtn);

      const subjectsLink = document.createElement('a');
      subjectsLink.href = 'subjects.html';
      subjectsLink.textContent = 'صفحة المواد';
      subjectsLink.className = '';
      navLinks.insertBefore(subjectsLink, loginBtn);
    } else {
      const subjectsLink = document.createElement('a');
      subjectsLink.href = 'subjects.html';
      subjectsLink.textContent = 'صفحة المواد';
      subjectsLink.className = '';
      navLinks.insertBefore(subjectsLink, loginBtn);
    }

    if (loginBtn) loginBtn.style.display = 'none';
    if (subscribeBtn) subscribeBtn.style.display = 'none';

    const logoutBtn = document.createElement('button');
    logoutBtn.textContent = 'تسجيل الخروج';
    logoutBtn.className = 'btn-outline';
    logoutBtn.onclick = function() {
      localStorage.removeItem('bem_current_user');
      localStorage.removeItem('bem_admin_logged');
      window.location.href = 'index.html';
    };
    navLinks.appendChild(logoutBtn);
  }
}
