document.addEventListener('DOMContentLoaded', () => {
    const authForm = document.getElementById('authForm');
    if (authForm) initAuth();

    const logoutBtn = document.getElementById('logoutBtn');
    if (logoutBtn && document.getElementById('profileSection')) {
        initDashboard();
    }
});

function initAuth() {
    const form = document.getElementById('authForm');
    const emailInput = document.getElementById('email');
    const passwordInput = document.getElementById('password');
    const errorMsg = document.getElementById('errorMsg');
    const submitBtn = document.getElementById('submitBtn');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        errorMsg.style.display = 'none';
        submitBtn.textContent = 'Loading...';
        submitBtn.disabled = true;

        const email = emailInput.value;
        const password = passwordInput.value;

        try {
            const response = await fetch('/api/auth/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email, password })
            });

            const data = await response.json();

            if (response.ok) {
                localStorage.setItem('token', data.access_token);
                localStorage.setItem('email', email);
                localStorage.setItem('profile_id', data.profile_id);
                window.location.href = '/static/dashboard.html';
            } else {
                errorMsg.textContent = data.detail || 'An error occurred';
                errorMsg.style.display = 'block';
            }
        } catch (err) {
            errorMsg.textContent = 'Network error. Is the server running?';
            errorMsg.style.display = 'block';
        } finally {
            submitBtn.textContent = 'Continue';
            submitBtn.disabled = false;
        }
    });
}

async function initDashboard() {
    const token = localStorage.getItem('token');
    if (!token) {
        window.location.href = '/';
        return;
    }

    document.getElementById('userEmail').textContent = localStorage.getItem('email');
    const pidEl = document.getElementById('profileId');
    if (pidEl) pidEl.textContent = localStorage.getItem('profile_id');
    document.getElementById('profileSection').style.display = 'block';

    document.getElementById('logoutBtn').addEventListener('click', () => {
        localStorage.clear();
        window.location.href = '/';
    });

    // Check if admin
    try {
        const userRes = await fetch('/api/admin/users', {
            headers: { 'Authorization': `Bearer ${token}` }
        });
        if (userRes.ok) {
            document.getElementById('adminLink').style.display = 'inline-block';
        }
    } catch(e) {}

    // Dynamic Endpoints
    const host = window.location.hostname;
    const profileId = localStorage.getItem('profile_id');
    
    const dotSpan = document.getElementById('dotEndpoint');
    if (dotSpan) dotSpan.textContent = `${profileId}.${host}`;

    const dohSpan = document.getElementById('dohEndpoint');
    if (dohSpan) dohSpan.textContent = `https://${host}/${profileId}`;

    // Load custom overrides
    await loadOverrides();

    // Overrides Submit
    document.getElementById('overrideForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const domain = document.getElementById('domainInput').value.trim();
        const action = document.getElementById('actionInput').value;
        const profileId = localStorage.getItem('profile_id');

        const res = await fetch(`/profiles/${profileId}/overrides`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${token}`
            },
            body: JSON.stringify({ domain, action })
        });
        if (res.status === 401 || res.status === 403) {
            localStorage.clear();
            window.location.href = '/login';
            return;
        }
        document.getElementById('domainInput').value = '';
        await loadOverrides();
    });

    // Toggles (stubbed for DB integration, currently purely visual or mapped if API existed)
    // Here we can map them to category_bitmask if we fetch the profile first.
    await loadProfile();
}

async function loadProfile() {
    const profileId = localStorage.getItem('profile_id');
    const token = localStorage.getItem('token');
    
    try {
        const res = await fetch(`/profiles/${profileId}`, {
            headers: { 'Authorization': `Bearer ${token}` }
        });
        if (res.status === 401 || res.status === 403) {
            localStorage.clear();
            window.location.href = '/login';
            return;
        }
        if (!res.ok) return;
        const profile = await res.json();
        const bitmask = profile.category_bitmask;

        const toggles = [
            { id: 'catAd', val: 1 },
            { id: 'catPorn', val: 2 },
            { id: 'catMalware', val: 4 },
            { id: 'catGambling', val: 8 },
            { id: 'catSocial', val: 16 },
            { id: 'catShopping', val: 32 },
            { id: 'catOther', val: 64 }
        ];

        toggles.forEach(t => {
            const el = document.getElementById(t.id);
            if (el) {
                el.checked = (bitmask & t.val) !== 0;
                
                // Add event listener to save instantly
                el.addEventListener('change', async () => {
                    let newMask = 0;
                    toggles.forEach(innerT => {
                        const innerEl = document.getElementById(innerT.id);
                        if (innerEl && innerEl.checked) {
                            newMask |= innerT.val;
                        }
                    });

                    const res = await fetch(`/profiles/${profileId}/categories?bitmask=${newMask}`, {
                        method: 'PUT',
                        headers: { 'Authorization': `Bearer ${token}` }
                    });
                    if (res.status === 401 || res.status === 403) {
                        localStorage.clear();
                        window.location.href = '/login';
                    }
                });
            }
        });
    } catch(e) {}
}

async function loadOverrides() {
    const profileId = localStorage.getItem('profile_id');
    const token = localStorage.getItem('token');
    
    try {
        const res = await fetch(`/profiles/${profileId}/overrides`, {
            headers: { 'Authorization': `Bearer ${token}` }
        });
        if (res.status === 401 || res.status === 403) {
            localStorage.clear();
            window.location.href = '/login';
            return;
        }
        const overrides = await res.json();
        
        const ul = document.getElementById('overrideList');
        ul.innerHTML = '';
        
        if (overrides.length === 0) {
            ul.innerHTML = '<li class="list-item" style="color: var(--mute);">No custom rules defined.</li>';
            return;
        }

        overrides.forEach(o => {
            const li = document.createElement('li');
            li.className = 'list-item';
            const actionClass = o.action === 'block' ? 'badge block' : 'badge allow';
            
            li.innerHTML = `
                <div>
                    <span class="${actionClass}">${o.action.toUpperCase()}</span>
                    <span class="mono" style="margin-left: 8px;">${o.domain}</span>
                </div>
                <button class="btn btn-danger" style="width: auto; padding: 4px 12px; font-size: 14px;" onclick="deleteOverride(${o.id})">Remove</button>
            `;
            ul.appendChild(li);
        });
    } catch(e) {}
}

window.deleteOverride = async function(id) {
    const token = localStorage.getItem('token');
    const res = await fetch(`/api/overrides/${id}`, {
        method: 'DELETE',
        headers: { 'Authorization': `Bearer ${token}` }
    });
    if (res.status === 401 || res.status === 403) {
        localStorage.clear();
        window.location.href = '/login';
        return;
    }
    await loadOverrides();
};
