/* AIM Team Former — shared config and helpers (used by index.html and admin.html) */
const TF = (() => {
  // Supabase project "nhdcl-team-former". The publishable key is meant to be public.
  const SB_URL = 'https://xkmcmzqadwbvstrkomfm.supabase.co';
  const SB_KEY = 'sb_publishable_6I3tw_V107xV4FTLdm3WZg_CVOvXBLJ';
  const LOGO_URL = ''; // optional: put your AIM logo next to these files, e.g. 'aim-logo.png'

  const COLORS = ['#e8305f','#1f8fff','#16b36b','#f59a0b','#8b5cf6','#06b6d4','#ef4444','#84cc16','#ec4899','#0ea5e9','#a16207','#14b8a6'];
  const NAMES = ['Red','Blue','Green','Amber','Violet','Cyan','Scarlet','Lime','Pink','Sky','Bronze','Teal'];
  const dir = location.origin + location.pathname.replace(/[^/]*$/, '');

  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
  const store = {
    get(k) { try { return JSON.parse(localStorage.getItem(k)) } catch { return null } },
    set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)) } catch {} },
    del(k) { try { localStorage.removeItem(k) } catch {} }
  };

  async function rpc(fn, args = {}) {
    const r = await fetch(`${SB_URL}/rest/v1/rpc/${fn}`, {
      method: 'POST', headers: { apikey: SB_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify(args)
    });
    if (!r.ok) throw new Error('Connection problem (' + r.status + '). Please try again.');
    return r.json();
  }

  function qrSvg(text, ecc = 'M') {
    const q = qrcode(0, ecc); q.addData(text); q.make();
    const n = q.getModuleCount(); let d = '';
    for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (q.isDark(y, x)) d += `M${x} ${y}h1v1h-1z`;
    return `<svg viewBox="-2 -2 ${n + 4} ${n + 4}" xmlns="http://www.w3.org/2000/svg" shape-rendering="crispEdges"><rect x="-2" y="-2" width="${n + 4}" height="${n + 4}" fill="#fff"/><path d="${d}" fill="#0b0d1a"/></svg>`;
  }

  function show(id) { for (const s of document.querySelectorAll('main > section')) s.classList.toggle('hide', s.id !== id) }
  const isId = s => /^[0-9a-f-]{36}$/i.test(s || '');
  const time = t => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const date = t => new Date(t).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' });

  // tap-twice confirmation for risky buttons (no browser dialogs)
  let armed = '';
  function confirmTwice(btn, key, label) {
    if (armed === key) { armed = ''; return true }
    armed = key; const old = btn.textContent; btn.textContent = label;
    setTimeout(() => { if (armed === key) { armed = ''; btn.textContent = old } }, 3500);
    return false;
  }

  if (LOGO_URL) addEventListener('DOMContentLoaded', () => {
    const img = new Image(); img.src = LOGO_URL; img.alt = 'AIM';
    img.onload = () => document.querySelectorAll('.logoSlot').forEach(s => s.replaceChildren(img.cloneNode()));
  });

  return {
    $, esc, store, rpc, qrSvg, show, isId, time, date, confirmTwice, dir,
    teamColor: n => COLORS[(n - 1) % COLORS.length],
    teamName: n => NAMES[(n - 1) % NAMES.length],
    userUrl: q => dir + (q ? '?' + q : ''),
    adminUrl: q => dir + 'admin.html' + (q ? '?' + q : '')
  };
})();
