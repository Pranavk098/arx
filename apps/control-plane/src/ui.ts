/**
 * Self-contained, zero-CDN dashboard (`GET /`). All CSS/JS is inline and gated by a
 * per-response CSP nonce; no external fonts, scripts or images are referenced, so it works
 * unchanged in an air-gapped deployment. API data is rendered with `textContent` only.
 */

export function dashboardCsp(nonce: string): string {
  return [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "connect-src 'self'",
    "img-src 'self' data:",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
}

export function renderDashboardHtml(nonce: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ARX Stronghold</title>
<style nonce="${nonce}">
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--fg:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--ok:#3fb950;--warn:#d29922;--bad:#f85149}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:14px 20px;border-bottom:1px solid var(--line);background:var(--panel)}
h1{font-size:18px;margin:0;letter-spacing:.02em}
h1 span{color:var(--accent)}
h2{font-size:14px;margin:0 0 10px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
main{display:grid;gap:16px;padding:16px 20px;grid-template-columns:repeat(auto-fit,minmax(380px,1fr))}
section{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px;min-width:0}
section.wide{grid-column:1/-1}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;border:1px solid var(--line);font-size:12px;margin-left:6px}
.badge.role{border-color:var(--accent);color:var(--accent)}
.sev-critical,.sev-high{color:var(--bad)} .sev-medium{color:var(--warn)}
.ok{color:var(--ok)} .bad{color:var(--bad)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{color:var(--muted);font-weight:600}
code{font:12px ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--muted)}
input{background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 8px;font:inherit;min-width:0}
button{background:#21262d;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 10px;font:inherit;cursor:pointer}
button:hover{border-color:var(--accent)}
button.approve{border-color:var(--ok)} button.reject{border-color:var(--bad)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.muted{color:var(--muted)}
#status{min-height:1.5em}
</style>
</head>
<body>
<header>
  <h1><span>ARX</span> Stronghold <small class="muted">· Enterprise Control Plane</small></h1>
  <div class="row">
    <span id="who" class="muted">not signed in</span>
    <input id="token" type="password" placeholder="Session token" autocomplete="off" aria-label="Session token">
    <button id="connect">Connect</button>
  </div>
</header>
<main>
  <section class="wide">
    <h2>Agent &amp; MCP Registry</h2>
    <table><thead><tr><th>Kind</th><th>Slug</th><th>Environment</th><th>Owner</th><th>Policy pack</th><th>Verdict</th><th>IR id</th><th>Pinned</th></tr></thead><tbody id="caps"></tbody></table>
  </section>
  <section>
    <h2>Pending SOC 2 CC8.1 approvals</h2>
    <table><thead><tr><th>Capability</th><th>Requested by</th><th>Patch digest</th><th>Decision</th></tr></thead><tbody id="approvals"></tbody></table>
  </section>
  <section>
    <h2>Fleet drift alerts</h2>
    <table><thead><tr><th>Severity</th><th>Capability</th><th>Kind</th><th>Detail</th></tr></thead><tbody id="drift"></tbody></table>
  </section>
  <section class="wide">
    <h2>Evidence</h2>
    <div class="row">
      <button id="oscal">Export OSCAL 1.1.2</button>
      <button id="audit">Verify audit chain</button>
      <span id="status" class="muted"></span>
    </div>
  </section>
</main>
<script nonce="${nonce}">
(function(){
  'use strict';
  var $ = function(id){ return document.getElementById(id); };
  var token = '';
  try { token = sessionStorage.getItem('arx.token') || ''; } catch (e) {}
  $('token').value = token;

  function status(msg, cls){ var s = $('status'); s.textContent = msg; s.className = cls || 'muted'; }
  function api(method, path, body){
    var init = { method: method, headers: { 'Authorization': 'Bearer ' + token } };
    if (body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
    return fetch(path, init).then(function(r){
      return r.text().then(function(t){
        var data = t ? JSON.parse(t) : null;
        if (!r.ok) throw new Error((data && data.error) || ('HTTP ' + r.status));
        return data;
      });
    });
  }
  function cell(tr, text, cls){ var td = document.createElement('td'); td.textContent = text; if (cls) td.className = cls; tr.appendChild(td); return td; }
  function short(h){ return h ? String(h).slice(0, 12) + '…' : ''; }
  function fill(id, rows, render, empty){
    var tb = $(id); tb.textContent = '';
    if (!rows.length) { var tr = document.createElement('tr'); var td = cell(tr, empty, 'muted'); td.colSpan = 8; tb.appendChild(tr); return; }
    rows.forEach(function(r){ var tr = document.createElement('tr'); render(tr, r); tb.appendChild(tr); });
  }

  function decide(id, decision, input){
    var rationale = input.value.trim();
    if (!rationale) { status('A rationale is required to sign a decision.', 'bad'); input.focus(); return; }
    api('POST', '/api/v1/approvals/' + encodeURIComponent(id) + '/decide', { decision: decision, rationale: rationale })
      .then(function(a){ status('Signed ' + a.status + ' · sha256 ' + short(a.canonicalSha256), 'ok'); load(); })
      .catch(function(e){ status(e.message, 'bad'); });
  }

  function load(){
    api('GET', '/api/v1/me').then(function(me){
      var who = $('who'); who.textContent = me.email;
      var t = document.createElement('span'); t.className = 'badge'; t.textContent = me.tenantName; who.appendChild(t);
      var r = document.createElement('span'); r.className = 'badge role'; r.textContent = me.role; who.appendChild(r);
    }).catch(function(e){ status(e.message, 'bad'); });
    api('GET', '/api/v1/capabilities').then(function(d){
      fill('caps', d.capabilities, function(tr, c){
        cell(tr, c.kind); cell(tr, c.slug); cell(tr, c.environment); cell(tr, c.owner); cell(tr, c.policyPackId);
        cell(tr, c.verdict); cell(tr, short(c.irId)); cell(tr, c.pinned ? 'yes' : '—');
      }, 'No capabilities registered.');
    }).catch(function(){});
    api('GET', '/api/v1/approvals?status=PENDING').then(function(d){
      fill('approvals', d.approvals, function(tr, a){
        cell(tr, a.capabilitySlug + ' (' + a.environment + ')'); cell(tr, a.requestedBy); cell(tr, short(a.patchDigestSha256));
        var td = document.createElement('td'); var row = document.createElement('div'); row.className = 'row';
        var input = document.createElement('input'); input.placeholder = 'Rationale'; input.setAttribute('aria-label', 'Rationale');
        var ok = document.createElement('button'); ok.className = 'approve'; ok.textContent = 'Approve';
        var no = document.createElement('button'); no.className = 'reject'; no.textContent = 'Reject';
        ok.addEventListener('click', function(){ decide(a.id, 'APPROVED', input); });
        no.addEventListener('click', function(){ decide(a.id, 'REJECTED', input); });
        row.appendChild(input); row.appendChild(ok); row.appendChild(no); td.appendChild(row); tr.appendChild(td);
      }, 'No pending change requests.');
    }).catch(function(){});
    api('GET', '/api/v1/drift/events').then(function(d){
      fill('drift', d.events.filter(function(e){ return !e.resolved; }), function(tr, e){
        cell(tr, e.severity, 'sev-' + e.severity); cell(tr, e.capabilitySlug); cell(tr, e.kind); cell(tr, e.detail);
      }, 'No open drift alerts.');
    }).catch(function(){});
  }

  $('connect').addEventListener('click', function(){
    token = $('token').value.trim();
    try { sessionStorage.setItem('arx.token', token); } catch (e) {}
    load();
  });
  $('oscal').addEventListener('click', function(){
    api('GET', '/api/v1/evidence/oscal').then(function(doc){
      var blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
      var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'arx-oscal-assessment-results.json';
      document.body.appendChild(a); a.click(); a.remove();
      status('OSCAL ' + doc['assessment-results'].metadata['oscal-version'] + ' assessment-results exported.', 'ok');
    }).catch(function(e){ status(e.message, 'bad'); });
  });
  $('audit').addEventListener('click', function(){
    api('GET', '/api/v1/audit/verify').then(function(v){
      status(v.ok ? 'Audit chain intact · ' + v.entries + ' entries · head ' + short(v.headHash) : 'Audit chain BROKEN at seq ' + v.brokenAtSeq + ': ' + v.reason, v.ok ? 'ok' : 'bad');
    }).catch(function(e){ status(e.message, 'bad'); });
  });
  if (token) load();
})();
</script>
</body>
</html>
`;
}
