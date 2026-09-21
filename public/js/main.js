// Global state
let currentUser = null;
// DOM Elements
const loaderOverlay = document.getElementById('loader');
const loginBtn = document.getElementById('loginBtn');
const userMenu = document.getElementById('userMenu');
const userTrigger = document.querySelector('.user-trigger');
const userAvatar = document.getElementById('userAvatar');
const userName = document.getElementById('userName');
const applyModal = document.getElementById('applyModal');
const applyBtn = document.getElementById('applyBtn');
const applyBtnNav = document.getElementById('applyBtnNav');
const applyForm = document.getElementById('applyForm');
const applyQuestions = document.getElementById('applyQuestions');
const closeModalBtns = document.querySelectorAll('[data-close-modal]');
// ===== Initialization =====
document.addEventListener('DOMContentLoaded', async () => {
    await Promise.all([

    ]);
    updateUI();
    
    // Only hide loader on index page; sub-pages hide it themselves
    const path = window.location.pathname;
    const isSubPage = path.includes('/dashboard') || path.includes('/profile') || path.includes('/admin');
    if (!isSubPage) hideLoader();
    initEventListeners();
});

// ===== API Functions =====
async function fetchCurrentUser() {
    try {
        const res = await fetch('/api/me');
        if (res.ok) {
            const data = await res.json();
            if (data.authenticated) {
                currentUser = data;
            } else {
                currentUser = null;
            }
        }
    } catch (err) {
        console.error('Failed to fetch user:', err);
        currentUser = null;
    }
}
// ===== UI Functions =====
function updateUI() {
    // Skip admin link updates on dashboard/profile pages (they handle it themselves)
    const isDashboardPage = window.location.pathname.includes('/dashboard') || 
                            window.location.pathname.includes('/profile') ||
                            window.location.pathname.includes('/admin');
    
    const heroLoginBtn = document.getElementById('heroLoginBtn');
    
    if (currentUser) {
        // User is logged in
        loginBtn?.classList.add('hidden');
        if (userMenu) {
            userMenu.classList.remove('hidden');
            userAvatar.src = currentUser.avatar || '/assets/default-avatar.png';
            userAvatar.alt = currentUser.username;
            userName.textContent = currentUser.username;
        }
        
        // Update hero button to show Dashboard
        if (heroLoginBtn) {
            heroLoginBtn.innerHTML = `
                <svg class="btn-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <rect x="3" y="3" width="7" height="7"/>
                    <rect x="14" y="3" width="7" height="7"/>
                    <rect x="14" y="14" width="7" height="7"/>
                    <rect x="3" y="14" width="7" height="7"/>
                </svg>
                Dashboard
            `;
        }
        
        // Update admin links visibility (only on home page)
        if (!isDashboardPage) {
            const adminLinks = document.querySelectorAll('[data-admin-only]');
            const canSeeAdminPanel = hasAdminPanelAccess(currentUser);
            adminLinks.forEach(link => {
                if (canSeeAdminPanel) {
                    link.classList.remove('hidden');
                    link.style.display = link.tagName === 'A' ? 'flex' : 'block';
                } else {
                    link.classList.add('hidden');
                    link.style.display = 'none';
                }
            });
        }
    } else {
        // User is not logged in
        loginBtn?.classList.remove('hidden');
        userMenu?.classList.add('hidden');
        
        // Update hero button to show Login
        if (heroLoginBtn) {
            heroLoginBtn.innerHTML = `
                <svg class="btn-icon" width="20" height="20" viewBox="0 0 24 24" fill="currentColor">
                    <path d="M20.317 4.37a19.791 19.791 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.736 19.736 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028 14.09 14.09 0 0 0 1.226-1.994.076.076 0 0 0-.041-.106 13.107 13.107 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.299 12.299 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.362 1.225 1.993a.076.076 0 0 0 .084.028 19.839 19.839 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.03z"/>
                </svg>
                Login
            `;
        }
    }
    
    
}



// ===== Event Listeners =====
function initEventListeners() {
    // Login buttons
    loginBtn?.addEventListener('click', () => {
        window.location.href = '/auth/discord';
    });
    
    const heroLoginBtn = document.getElementById('heroLoginBtn');
    heroLoginBtn?.addEventListener('click', () => {
        if (currentUser) {
            window.location.href = '/dashboard';
        } else {
            window.location.href = '/auth/discord';
        }
    });
    
    // Logout button
    const logoutBtn = document.getElementById('logoutBtn');
    logoutBtn?.addEventListener('click', () => {
        window.location.href = '/auth/logout';
    });
    
    // User menu toggle
    userTrigger?.addEventListener('click', (e) => {
        e.stopPropagation();
        userMenu?.classList.toggle('open');
    });
    
    // Close user menu on outside click
    document.addEventListener('click', () => {
        userMenu?.classList.remove('open');
    });
    
    // Apply modal
    applyBtn?.addEventListener('click', async () => {
        if (!currentUser) {
            showNotification('Please login with Discord to apply', 'warning');
            return;
        }
        await loadOpenTemplatesForSelect();
        openModal(applyModal);
    });
    
    applyBtnNav?.addEventListener('click', async () => {
        if (!currentUser) {
            showNotification('Please login with Discord to apply', 'warning');
            return;
        }
        await loadOpenTemplatesForSelect();
        openModal(applyModal);
    });
    
    // Close modal buttons
    closeModalBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const modal = btn.closest('.modal');
            closeModal(modal);
        });
    });
    
    // Close modal on backdrop click
    document.querySelectorAll('.modal-backdrop').forEach(backdrop => {
        backdrop.addEventListener('click', () => {
            const modal = backdrop.closest('.modal');
            closeModal(modal);
        });
    });
    
    // Close modal on Escape key
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            document.querySelectorAll('.modal:not(.hidden)').forEach(closeModal);
        }
    });
    
    // Apply form submission
    applyForm?.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const formData = new FormData(applyForm);
        const answers = [];
        
        for (let [key, value] of formData.entries()) {
            if (key.startsWith('answer_')) {
                answers.push(value);
            }
        }
        
        const submitBtn = applyForm.querySelector('button[type="submit"]');
        const originalText = submitBtn.textContent;
        submitBtn.disabled = true;
        submitBtn.textContent = 'Submitting...';
        
        try {
            const res = await submitApplication({ answers });
            
            if (res.ok) {
                showNotification('Application submitted successfully!', 'success');
                closeModal(applyModal);
                applyForm.reset();
            } else {
                const data = await res.json();
                showNotification(data.error || 'Failed to submit application', 'danger');
            }
        } catch (err) {
            showNotification('An error occurred', 'danger');
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = originalText;
        }
    });
}

function hideLoader() {
    setTimeout(() => {
        loaderOverlay?.classList.add('hidden');
    }, 500);
}

// ===== Export for global use =====
window.app = {
    get currentUser() { return currentUser; },
    hideLoader,

};
window.hideLoader = hideLoader;