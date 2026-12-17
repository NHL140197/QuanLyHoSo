(() => {
  'use strict';

  const USERS_KEY = 'qlhs_local_accounts_v1';
  const SESSION_KEY = 'qlhs_local_session_v1';
  const PBKDF2_ROUNDS = 310000;
  const enc = new TextEncoder();
  let failures = 0;
  let lockUntil = 0;

  const styles = `
    #local-auth-screen{position:fixed;inset:0;z-index:99999;display:grid;place-items:center;padding:22px;background:linear-gradient(145deg,#102f38,#175a55 60%,#327d68);font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;color:#1d302c}
    #local-auth-screen[hidden]{display:none}
    #local-auth-screen *{box-sizing:border-box}
    .la-card{width:min(100%,430px);background:#fff;border:1px solid #ffffff75;border-radius:22px;padding:30px;box-shadow:0 28px 80px #081c1d70}
    .la-brand{display:flex;align-items:center;gap:13px;margin-bottom:25px}.la-mark{width:48px;height:48px;border-radius:15px;display:grid;place-items:center;background:#e7f3ed;color:#17614d;font-size:23px;font-weight:800}.la-brand small{display:block;color:#718179;margin-top:3px}
    .la-card h1{font-size:22px;margin:0 0 8px;color:#19352e}.la-hint{margin:0 0 22px;color:#718179;font-size:14px;line-height:1.55}
    .la-field{display:block;margin:14px 0}.la-field span{display:block;font-size:13px;font-weight:650;margin-bottom:6px;color:#33483f}.la-field input{width:100%;border:1px solid #d7e2dc;border-radius:11px;padding:12px 13px;font:inherit;outline:none}.la-field input:focus{border-color:#2f8c71;box-shadow:0 0 0 3px #2f8c7120}
    .la-submit{width:100%;border:0;border-radius:11px;background:#17614d;color:#fff;font:inherit;font-weight:700;padding:13px;cursor:pointer;margin-top:7px}.la-submit:disabled{opacity:.65;cursor:wait}.la-switch{margin-top:14px;width:100%;border:0;background:transparent;color:#17614d;font:inherit;font-weight:650;cursor:pointer;padding:8px}.la-msg{min-height:20px;margin:10px 0 0;font-size:13px;color:#a2372a}.la-msg.ok{color:#17614d}.la-local-note{margin:20px 0 0;padding-top:15px;border-top:1px solid #edf1ee;color:#84918b;font-size:12px;line-height:1.5}
    #local-account-chip{display:flex;align-items:center;gap:8px;margin-top:8px;font-size:12px;color:var(--muted,#718179)}#local-account-chip button{border:1px solid var(--line,#dce5df);border-radius:8px;background:transparent;color:var(--ink,#1f332d);padding:5px 9px;cursor:pointer;font:inherit}
  `;

  const style = document.createElement('style');
  style.textContent = styles;
  document.head.appendChild(style);

  const screen = document.createElement('section');
  screen.id = 'local-auth-screen';
  screen.hidden = true;
  screen.setAttribute('aria-modal', 'true');
  screen.setAttribute('role', 'dialog');
  document.body.appendChild(screen);

  function usersRead() {
    try {
      const value = JSON.parse(localStorage.getItem(USERS_KEY) || '[]');
      return Array.isArray(value) ? value : [];
    } catch { return []; }
  }

  function sessionRead() {
    try { return JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null'); }
    catch { return null; }
  }

  function lockApp(locked) {
    for (const node of document.querySelectorAll('body > header, body > .layout, body > #detail-modal, body > #license-screen')) node.inert = locked;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  }

  function hexToBytes(hex) {
    if (!/^[0-9a-f]{64}$/i.test(hex || '')) return null;
    return new Uint8Array(hex.match(/../g).map(x => parseInt(x, 16)));
  }

  async function derive(password, saltHex) {
    const material = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const salt = new Uint8Array((saltHex.match(/.{2}/g) || []).map(x => parseInt(x, 16)));
    const bits = await crypto.subtle.deriveBits({name:'PBKDF2', salt, iterations:PBKDF2_ROUNDS, hash:'SHA-256'}, material, 256);
    return bytesToHex(new Uint8Array(bits));
  }

  async function hashRecovery(code,saltHex){
    const salt=new Uint8Array((saltHex.match(/.{2}/g)||[]).map(x=>parseInt(x,16)));
    return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256',new Uint8Array([...salt,...enc.encode(code.replace(/[^A-Z0-9]/gi,'').toUpperCase())]))));
  }

  function recoveryCode(){return Array.from(crypto.getRandomValues(new Uint8Array(20)),b=>b.toString(16).padStart(2,'0')).join('').toUpperCase().match(/.{1,5}/g).join('-');}

  function showRecoveryCode(code,user){
    lockApp(true);screen.hidden=false;
    screen.innerHTML=`<div class="la-card"><div class="la-brand"><div class="la-mark">HS</div><div><strong>Quản lý Hồ sơ</strong><small>Mã khôi phục tài khoản</small></div></div><h1>Lưu mã khôi phục</h1><p class="la-hint">Mã này dùng để đặt lại mật khẩu nếu bạn quên. Mã chỉ hiển thị lần này. Hãy lưu ở nơi riêng tư, không gửi kèm dữ liệu hồ sơ.</p><div class="keybox" style="font-size:17px;text-align:center;letter-spacing:1px" id="la-recovery-code"></div><div class="actions"><button type="button" class="secondary" id="la-copy-recovery">Sao chép mã</button></div><button type="button" class="la-submit" id="la-recovery-saved">Tôi đã lưu mã khôi phục</button></div>`;
    screen.querySelector('#la-recovery-code').textContent=code;
    screen.querySelector('#la-copy-recovery').onclick=async()=>{try{await navigator.clipboard.writeText(code)}catch{alert('Không sao chép được. Hãy chọn và chép mã hiển thị.')}};
    screen.querySelector('#la-recovery-saved').onclick=()=>setSession(user);
  }

  function showRecoveryForm(){
    lockApp(true);screen.hidden=false;
    screen.innerHTML=`<div class="la-card"><div class="la-brand"><div class="la-mark">HS</div><div><strong>Quản lý Hồ sơ</strong><small>Tài khoản trên thiết bị này</small></div></div><h1>Khôi phục mật khẩu</h1><p class="la-hint">Nhập tên tài khoản và mã khôi phục đã lưu khi tạo tài khoản.</p><form id="la-recovery-form" autocomplete="off"><label class="la-field"><span>Tài khoản</span><input id="la-recovery-name" autocomplete="username" required /></label><label class="la-field"><span>Mã khôi phục</span><input id="la-recovery-input" autocomplete="off" spellcheck="false" required /></label><label class="la-field"><span>Mật khẩu mới</span><input id="la-recovery-new" type="password" minlength="8" autocomplete="new-password" required /></label><label class="la-field"><span>Nhập lại mật khẩu mới</span><input id="la-recovery-confirm" type="password" minlength="8" autocomplete="new-password" required /></label><button class="la-submit" type="submit">Đặt lại mật khẩu</button><p id="la-message" class="la-msg" role="status"></p><button class="la-switch" id="la-recovery-cancel" type="button">Quay lại đăng nhập</button></form></div>`;
    screen.querySelector('#la-recovery-cancel').onclick=()=>showScreen(false);
    screen.querySelector('#la-recovery-form').addEventListener('submit',async event=>{
      event.preventDefault();const msg=screen.querySelector('#la-message'),button=screen.querySelector('.la-submit');
      const name=screen.querySelector('#la-recovery-name').value.trim(),code=screen.querySelector('#la-recovery-input').value,newPassword=screen.querySelector('#la-recovery-new').value,confirm=screen.querySelector('#la-recovery-confirm').value;
      if(newPassword.length<8){msg.textContent='Mật khẩu mới cần có ít nhất 8 ký tự.';return}if(newPassword!==confirm){msg.textContent='Hai mật khẩu mới chưa khớp.';return}
      button.disabled=true;msg.textContent='Đang xác minh mã…';
      try{const accounts=usersRead(),user=accounts.find(item=>item.name.toLocaleLowerCase()===name.toLocaleLowerCase());if(!user?.recoveryHash||!user?.recoverySalt){msg.textContent='Tài khoản chưa có mã khôi phục. Hãy nhờ quản trị viên hỗ trợ.';return}const actual=await hashRecovery(code,user.recoverySalt),a=hexToBytes(actual),b=hexToBytes(user.recoveryHash);let ok=!!(a&&b);if(ok){let diff=0;for(let i=0;i<a.length;i++)diff|=a[i]^b[i];ok=diff===0}if(!ok){msg.textContent='Tên tài khoản hoặc mã khôi phục không đúng.';return}const salt=crypto.getRandomValues(new Uint8Array(16));user.salt=bytesToHex(salt);user.hash=await derive(newPassword,user.salt);user.passwordChangedAt=new Date().toISOString();const nextCode=recoveryCode(),recoverySalt=crypto.getRandomValues(new Uint8Array(16));user.recoverySalt=bytesToHex(recoverySalt);user.recoveryHash=await hashRecovery(nextCode,user.recoverySalt);localStorage.setItem(USERS_KEY,JSON.stringify(accounts));showRecoveryCode(nextCode,user)}catch(error){console.error('Recovery failed:',error);msg.textContent='Không thể khôi phục tài khoản trên thiết bị này.'}finally{button.disabled=false}
    });
  }

  function setSession(user) {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify({id:user.id, name:user.name, role:user.role, at:Date.now()}));
    setHeaderAccountName(user.name);
    screen.hidden = true;
    lockApp(false);
    document.body.classList.add('local-authenticated');
    addAccountChip(user);
  }

  function setHeaderAccountName(name) {
    window.qlhsCurrentAccountName = name || '';
    const nameEl = document.getElementById('user-name');
    const avatarEl = document.getElementById('user-avatar');
    if (nameEl) nameEl.textContent = name || 'Cán bộ quản lý';
    if (avatarEl) {
      const words = (name || '').trim().split(/\s+/).filter(Boolean);
      avatarEl.textContent = words.length > 1
        ? (words[0][0] + words[words.length - 1][0]).toLocaleUpperCase('vi')
        : (words[0] || 'QL').slice(0, 2).toLocaleUpperCase('vi');
    }
  }

  function addAccountChip(user) {
    const foot = document.querySelector('.side-foot');
    if (!foot || document.getElementById('local-account-chip')) return;
    const chip = document.createElement('div');
    chip.id = 'local-account-chip';
    const name = document.createElement('span');
    name.textContent = `Đăng nhập: ${user.name}`;
    const logout = document.createElement('button');
    logout.type = 'button';
    logout.textContent = 'Đăng xuất';
    logout.addEventListener('click', () => {
      sessionStorage.removeItem(SESSION_KEY);
      setHeaderAccountName('');
      if (typeof window.applySettings === 'function') window.applySettings();
      chip.remove();
      lockApp(true);
      showScreen(false);
    });
    const change = document.createElement('button');
    change.type = 'button';
    change.textContent = 'Đổi mật khẩu';
    change.addEventListener('click', showPasswordChange);
    chip.append(name, change, logout);
    foot.appendChild(chip);
  }

  function showPasswordChange() {
    const session=sessionRead();
    const user=usersRead().find(item=>item.id===session?.id);
    if(!user){showScreen(false);return;}
    lockApp(true);
    screen.hidden=false;
    screen.innerHTML=`<div class="la-card"><div class="la-brand"><div class="la-mark">HS</div><div><strong>Quản lý Hồ sơ</strong><small>Tài khoản trên thiết bị này</small></div></div><h1>Đổi mật khẩu</h1><p class="la-hint">Mật khẩu mới chỉ dùng trên thiết bị này.</p><form id="la-change-form" autocomplete="off"><label class="la-field"><span>Mật khẩu hiện tại</span><input id="la-current" type="password" autocomplete="current-password" required /></label><label class="la-field"><span>Mật khẩu mới</span><input id="la-new" type="password" minlength="8" autocomplete="new-password" required /></label><label class="la-field"><span>Nhập lại mật khẩu mới</span><input id="la-confirm" type="password" minlength="8" autocomplete="new-password" required /></label><button class="la-submit" type="submit">Cập nhật mật khẩu</button><p id="la-message" class="la-msg" role="status"></p><button class="la-switch" id="la-cancel-change" type="button">Hủy</button></form></div>`;
    screen.querySelector('#la-cancel-change').onclick=()=>{screen.hidden=true;lockApp(false);};
    screen.querySelector('#la-change-form').addEventListener('submit',async event=>{
      event.preventDefault();
      const msg=screen.querySelector('#la-message'),button=screen.querySelector('.la-submit');
      const current=screen.querySelector('#la-current').value,next=screen.querySelector('#la-new').value,confirm=screen.querySelector('#la-confirm').value;
      if(next.length<8){msg.textContent='Mật khẩu mới cần có ít nhất 8 ký tự.';return;}
      if(next!==confirm){msg.textContent='Hai mật khẩu mới chưa khớp.';return;}
      button.disabled=true;msg.textContent='Đang cập nhật…';
      try{
        const oldHash=await derive(current,user.salt),a=hexToBytes(oldHash),b=hexToBytes(user.hash);let matches=!!(a&&b);
        if(matches){let diff=0;for(let i=0;i<a.length;i++)diff|=a[i]^b[i];matches=diff===0;}
        if(!matches){msg.textContent='Mật khẩu hiện tại không đúng.';return;}
        const salt=crypto.getRandomValues(new Uint8Array(16)),saltHex=bytesToHex(salt);
        user.salt=saltHex;user.hash=await derive(next,saltHex);user.passwordChangedAt=new Date().toISOString();
        const accounts=usersRead().map(item=>item.id===user.id?user:item);localStorage.setItem(USERS_KEY,JSON.stringify(accounts));setSession(user);
      }catch(error){console.error('Password update failed:',error);msg.textContent='Không thể cập nhật mật khẩu.';}
      finally{button.disabled=false;}
    });
  }

  function showScreen(createMode) {
    lockApp(true);
    const hasUsers = usersRead().length > 0;
    const creating = createMode === true || !hasUsers;
    screen.hidden = false;
    screen.innerHTML = `
      <div class="la-card">
        <div class="la-brand"><div class="la-mark">HS</div><div><strong>Quản lý Hồ sơ</strong><small>Tài khoản trên thiết bị này</small></div></div>
        <h1>${creating ? (hasUsers ? 'Tạo tài khoản cục bộ' : 'Tạo tài khoản quản trị') : 'Đăng nhập'}</h1>
        <p class="la-hint">${creating ? 'Tạo tài khoản đầu tiên để mở ứng dụng. Tài khoản và mật khẩu chỉ lưu trên máy này.' : 'Đăng nhập để tiếp tục quản lý hồ sơ trên thiết bị này.'}</p>
        <form id="local-auth-form" autocomplete="on">
          ${creating ? '<label class="la-field"><span>Tên hiển thị</span><input id="la-name" maxlength="60" autocomplete="name" required /></label>' : '<label class="la-field"><span>Tài khoản</span><input id="la-name" autocomplete="username" required /></label>'}
          <label class="la-field"><span>Mật khẩu</span><input id="la-password" type="password" minlength="8" autocomplete="${creating?'new-password':'current-password'}" required /></label>
          ${creating ? '<label class="la-field"><span>Nhập lại mật khẩu</span><input id="la-confirm" type="password" minlength="8" autocomplete="new-password" required /></label>' : ''}
          <button class="la-submit" type="submit">${creating ? 'Tạo tài khoản và tiếp tục' : 'Đăng nhập'}</button>
          <p id="la-message" class="la-msg" role="status"></p>
          ${hasUsers&&!creating?'<button class="la-switch" id="la-recovery-link" type="button">Quên mật khẩu? Dùng mã khôi phục</button>':''}
        </form>
        <p class="la-local-note">Đăng nhập này hoạt động ngoại tuyến. Mật khẩu được kiểm tra bằng PBKDF2 và không lưu dưới dạng văn bản. Đây là lớp đăng nhập cục bộ; dữ liệu hồ sơ vẫn dùng kho lưu trữ hiện có của ứng dụng.</p>
      </div>`;

    const form = screen.querySelector('#local-auth-form');
    form.addEventListener('submit', async event => {
      event.preventDefault();
      const name = screen.querySelector('#la-name').value.trim();
      const password = screen.querySelector('#la-password').value;
      const message = screen.querySelector('#la-message');
      const button = form.querySelector('button[type="submit"]');
      if (Date.now() < lockUntil) { message.textContent = 'Thử đăng nhập lại sau một lúc.'; return; }
      if (!name || password.length < 8) { message.textContent = 'Mật khẩu cần có ít nhất 8 ký tự.'; return; }
      button.disabled = true;
      message.textContent = 'Đang kiểm tra…';
      try {
        const accounts = usersRead();
        if (creating) {
          const confirm = screen.querySelector('#la-confirm')?.value;
          if (password !== confirm) { message.textContent = 'Hai mật khẩu chưa khớp.'; return; }
          if (accounts.some(u => u.name.toLocaleLowerCase() === name.toLocaleLowerCase())) { message.textContent = 'Tên tài khoản này đã được dùng.'; return; }
          const salt = crypto.getRandomValues(new Uint8Array(16)),recoverySalt=crypto.getRandomValues(new Uint8Array(16)),recovery=recoveryCode();
          const user = {id: crypto.randomUUID(), name, role: accounts.length ? 'user' : 'admin', salt: bytesToHex(salt), hash: await derive(password, bytesToHex(salt)), recoverySalt:bytesToHex(recoverySalt), recoveryHash:await hashRecovery(recovery,bytesToHex(recoverySalt)),createdAt: new Date().toISOString()};
          accounts.push(user);
          localStorage.setItem(USERS_KEY, JSON.stringify(accounts));
          failures = 0;
          showRecoveryCode(recovery,user);
        } else {
          const user = accounts.find(u => u.name.toLocaleLowerCase() === name.toLocaleLowerCase());
          const supplied = user ? await derive(password, user.salt) : '';
          const a = hexToBytes(user?.hash || '');
          const b = hexToBytes(supplied);
          let match = !!(a && b);
          if (match) { let diff = 0; for (let i=0;i<a.length;i++) diff |= a[i]^b[i]; match = diff === 0; }
          if (!match) {
            failures++;
            if (failures >= 5) { lockUntil = Date.now() + 30000; failures = 0; }
            message.textContent = 'Tên tài khoản hoặc mật khẩu không đúng.';
            return;
          }
          failures = 0;
          setSession(user);
        }
      } catch (error) {
        console.error('Local authentication failed:', error);
        message.textContent = 'Không thể lưu tài khoản trên thiết bị này.';
      } finally { button.disabled = false; }
    });
    screen.querySelector('#la-recovery-link')?.addEventListener('click',showRecoveryForm);

  }

  document.addEventListener('click', event => {
    if (event.target?.id !== 'local-add-account-btn') return;
    const session = sessionRead();
    if (session?.role !== 'admin') { alert('Chỉ tài khoản quản trị cục bộ mới có thể tạo tài khoản khác.'); return; }
    showScreen(true);
  });

  const current = sessionRead();
  const existing = usersRead().find(user => current && user.id === current.id);
  if (existing) {
    setHeaderAccountName(existing.name);
    lockApp(false);
    document.body.classList.add('local-authenticated');
    addEventListener('DOMContentLoaded', () => addAccountChip(existing), {once:true});
  } else {
    sessionStorage.removeItem(SESSION_KEY);
    lockApp(true);
    showScreen(false);
  }
})();

