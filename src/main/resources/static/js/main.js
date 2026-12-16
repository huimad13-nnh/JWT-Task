/**
 * Bước 10 (slide) - Render bằng Ajax.
 * - Access token: chỉ lưu trong biến JS (không localStorage) -> giảm rủi ro XSS.
 * - Refresh token: cookie HttpOnly (JS không đọc được), trình duyệt tự gửi tới /auth/**.
 * - Gặp 401 -> tự gọi /auth/refresh 1 lần rồi gọi lại request.
 */
const Auth = (() => {
    let accessToken = null;
    let expiresAt = null;
    let refreshing = null; // tránh gọi refresh song song

    // ---------- tiện ích ----------
    const showAlert = (msg, type = 'danger') => {
        const el = document.getElementById('alert');
        if (!el) return;
        el.className = `alert alert-${type}`;
        el.textContent = msg; // textContent -> chống XSS
    };

    const errorMessage = async (res) => {
        try {
            const body = await res.json();
            if (body.fields) return Object.entries(body.fields).map(([k, v]) => `${k}: ${v}`).join('; ');
            return body.message || res.statusText;
        } catch {
            return res.statusText;
        }
    };

    const setToken = (data) => {
        accessToken = data.token;
        expiresAt = new Date(Date.now() + data.expiresIn);
        const box = document.getElementById('tokenBox');
        if (box) box.value = accessToken;
        const exp = document.getElementById('tokenExp');
        if (exp) exp.textContent = expiresAt.toLocaleString('vi-VN');
    };

    const postJson = (url, body) => fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        credentials: 'same-origin'
    });

    // ---------- refresh ----------
    const refresh = () => {
        if (!refreshing) {
            refreshing = fetch('/auth/refresh', { method: 'POST', credentials: 'same-origin' })
                .then(async (res) => {
                    if (!res.ok) throw new Error(await errorMessage(res));
                    setToken(await res.json());
                })
                .finally(() => { refreshing = null; });
        }
        return refreshing;
    };

    /** fetch có gắn Bearer token, tự refresh khi 401. */
    const api = async (url, options = {}, retry = true) => {
        const opts = { ...options, credentials: 'same-origin', headers: { ...(options.headers || {}) } };
        if (accessToken) opts.headers.Authorization = `Bearer ${accessToken}`;

        const res = await fetch(url, opts);
        if (res.status === 401 && retry) {
            try {
                await refresh();
            } catch {
                window.location.href = '/login';
                throw new Error('Phiên đăng nhập đã hết');
            }
            return api(url, options, false);
        }
        if (!res.ok) throw new Error(await errorMessage(res));
        return res;
    };

    // ---------- trang login ----------
    const initLoginPage = () => {
        document.getElementById('loginForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const f = new FormData(e.target);
            const res = await postJson('/auth/login', { email: f.get('email'), password: f.get('password') });
            if (!res.ok) return showAlert(await errorMessage(res));
            // Access token sẽ mất khi chuyển trang; profile lấy lại qua /auth/refresh (cookie)
            window.location.href = '/profile';
        });

        document.getElementById('signupForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const f = new FormData(e.target);
            const res = await postJson('/auth/signup', Object.fromEntries(f));
            if (!res.ok) return showAlert(await errorMessage(res));
            showAlert('Đăng ký thành công, hãy đăng nhập.', 'success');
            e.target.reset();
        });
    };

    // ---------- trang profile ----------
    const loadProfile = async () => {
        const me = await (await api('/users/me')).json();
        document.getElementById('pId').textContent = me.id;
        document.getElementById('pName').textContent = me.fullName;
        document.getElementById('pEmail').textContent = me.email;
        document.getElementById('pRole').textContent = me.role;
        document.getElementById('pCreated').textContent = me.createdAt ? new Date(me.createdAt).toLocaleString('vi-VN') : '';
        if (me.role === 'ADMIN') await loadAdmin(me.id);
    };

    const loadAdmin = async (myId) => {
        document.getElementById('adminPanel').classList.remove('d-none');
        const users = await (await api('/users')).json();
        const tbody = document.getElementById('userRows');
        tbody.replaceChildren();
        users.forEach((u) => {
            const tr = document.createElement('tr');
            [u.id, u.email, u.role].forEach((v) => {
                const td = document.createElement('td');
                td.textContent = v;
                tr.appendChild(td);
            });
            const td = document.createElement('td');
            if (u.id !== myId) {
                td.append(
                    button('Revoke token', 'btn-outline-danger', () =>
                        api(`/admin/users/${u.id}/revoke-tokens`, { method: 'POST' })
                            .then((r) => r.json())
                            .then((d) => showAlert(`Đã thu hồi ${d.revoked} refresh token của ${u.email}`, 'success'))),
                    button('Khóa', 'btn-outline-secondary ms-1', () =>
                        api(`/admin/users/${u.id}/lock?locked=true`, { method: 'PATCH' })
                            .then(() => showAlert(`Đã khóa ${u.email}`, 'warning'))),
                    button('Mở khóa', 'btn-outline-success ms-1', () =>
                        api(`/admin/users/${u.id}/lock?locked=false`, { method: 'PATCH' })
                            .then(() => showAlert(`Đã mở khóa ${u.email}`, 'success')))
                );
            }
            tr.appendChild(td);
            tbody.appendChild(tr);
        });
    };

    const button = (text, cls, onClick) => {
        const b = document.createElement('button');
        b.className = `btn btn-sm ${cls}`;
        b.textContent = text;
        b.addEventListener('click', () => onClick().catch((e) => showAlert(e.message)));
        return b;
    };

    const logout = async (all) => {
        const url = all ? '/auth/logout-all' : '/auth/logout';
        try {
            await api(url, { method: 'POST' });
        } finally {
            accessToken = null;
            window.location.href = '/login';
        }
    };

    const initProfilePage = async () => {
        document.getElementById('btnLogout').addEventListener('click', () => logout(false));
        document.getElementById('btnLogoutAll').addEventListener('click', () => logout(true));
        document.getElementById('btnRefresh').addEventListener('click', () =>
            refresh().then(() => showAlert('Đã cấp access token mới', 'success'))
                     .catch((e) => showAlert(e.message)));
        try {
            await refresh();          // lấy access token từ refresh cookie
            await loadProfile();
        } catch {
            window.location.href = '/login';
        }
    };

    return { initLoginPage, initProfilePage };
})();
