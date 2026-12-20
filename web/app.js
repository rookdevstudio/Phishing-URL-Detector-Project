"use strict";
const $ = s => document.querySelector(s);
const $$ = s => document.querySelectorAll(s);
const examples = ["https://www.example.org/", "http://example.org@192.0.2.10/verify/login", "http://www.example.org/help"];
const esc = x => String(x).replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;");
const pct = x => (100*x).toFixed(2)+"%";
const shortPct = x => x > .999 ? ">99.9%" : x < .001 ? "<0.1%" : (100*x).toFixed(1)+"%";
const risk = r => r.reputation==="Listed" || r.label === "PHISHING" ? "high" : r.verdict === "Review advised" ? "medium" : "low";
const fact = (label,value) => '<div class="fact"><span>'+esc(label)+'</span><strong>'+esc(value)+'</strong></div>';
const icon = '<svg><use href="#download"/></svg>';
function table(head,rows) {
  const tr = (row,tag) => "<tr>"+row.map(cell=>"<"+tag+">"+esc(cell)+"</"+tag+">").join("")+"</tr>";
  return '<div class="table"><table><thead>'+tr(head,"th")+"</thead><tbody>"+rows.map(row=>tr(row,"td")).join("")+"</tbody></table></div>";
}
function notice(text="") {
  $("#notice").hidden = !text;
  $("#notice").textContent = text;
}
async function api(path, body) {
  const response = await fetch(path, body ? {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(body)} : {});
  const result = await response.json();
  if (!response.ok) throw Error(result.error);
  return result;
}
function download(name,rows) {
  // Only controlled fields and validated, ASCII-normalized hostnames are exported.
  const csv = rows.map(row=>row.map(x=>'"'+String(x).replaceAll('"','""')+'"').join(",")).join("\r\n");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([csv],{type:"text/csv;charset=utf-8"}));
  a.download = name+".csv";
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}
for (const btn of $$("nav button")) btn.onclick = () => {
  notice();
  for (const page of $$("section")) page.hidden = page.id !== btn.dataset.page;
  for (const b of $$("nav button")) b.removeAttribute("aria-current");
  btn.setAttribute("aria-current","page");
};
function displayResult(r) {
  const p = r.phishing_probability;
  const kind = risk(r);
  const advice = {low:"Check the host before sharing personal information.",medium:"Verify the address with a trusted source first.",high:"Avoid this link. Use the official app or a known address."};
  const flags = r.red_flags;
  const tamil = {low:"ஆபத்து குறைவாகத் தெரிகிறது. தனிப்பட்ட தகவலைப் பகிரும் முன் இணையதள முகவரியைச் சரிபார்க்கவும்.",medium:"இந்த முகவரியை மீண்டும் சரிபார்க்கவும். சந்தேகம் இருந்தால் அதிகாரப்பூர்வ செயலியைப் பயன்படுத்தவும்.",high:"இந்த இணைப்பைத் திறக்க வேண்டாம். கடவுச்சொல் அல்லது OTP கொடுக்க வேண்டாம்."};
  $("#save-scan").hidden = false;
  lastScan = {stamp:r.feed_updated, example:$("#result-title").textContent==="Example analysis"};
  const factors = Object.keys(r.features);
  const impact = Object.keys(r.effects).length > 0;
  if (impact) factors.sort((a,b)=>Math.abs(r.effects[b])-Math.abs(r.effects[a]));
  const fields = factors.map(k=>[k.replaceAll("_"," "),r.features[k],...(impact?[r.effects[k]]:[])]);
  $("#analysis").innerHTML = `
    <div class="grid ${kind}">
      <article class="card">
        <div class="risk">
          <div class="dial">
            <svg viewBox="0 0 120 120" class="gauge" aria-hidden="true">
              <circle cx="60" cy="60" r="52" stroke="var(--tint)"/>
              <circle cx="60" cy="60" r="52" stroke-linecap="round" pathLength="100" stroke-dasharray="${p*100} 100"/>
            </svg><strong>${esc(shortPct(p))}</strong>
          </div>
          <div><small>Model risk score</small><h3>${esc(r.verdict)}</h3><p>${advice[kind]}</p></div>
        </div>
        <div class="sub">${fact("Destination host",r.host)}${fact("Protocol",r.scheme+(r.port?" · Port "+r.port:""))}
        ${fact("Threat list",r.reputation)}
        ${r.feed_updated?fact("List downloaded",new Date(r.feed_updated*1000).toLocaleString()):""}</div>
      </article>
      <article class="card">
        <div class="line"><h3 class="signals"><svg><use href="#pulse"/></svg>URL signals</h3><span class="flag">${flags.length} flag${flags.length===1?"":"s"}</span></div>
        ${flags.length ? "<ul>"+flags.map(f=>"<li>"+esc(f)+"</li>").join("")+"</ul>" : '<div class="clear"><b>✓</b>No rule-based warnings</div>'}
        <p class="sub">The model and warning rules work separately. Neither can verify the page or its redirects.</p>
        <p lang="ta" class="tamil">${tamil[kind]}</p>
      </article>
    </div>
    ${r.decision_path.length?`<details><summary><svg><use href="#stack"/></svg>Why this score? · Decision tree</summary><p>The classifier followed these comparisons to a group of training examples. The score is their smoothed phishing fraction. Similar hosts can receive the same score.</p>${table(["Host feature","Observed","Branch","Threshold"],r.decision_path.map(([k,...v])=>[k.replaceAll("_"," "),...v]))}</details>`:""}
    <details id="features"><summary><svg><use href="#report"/></svg>Explore ${fields.length} model features</summary>
      <p>The model labels scores of 50% and above as phishing. Below 50%, any warning or a score of at least 25% triggers a review. Scores are uncalibrated.</p>
      ${impact?"<p>Each contribution is a standardized feature multiplied by its coefficient. Positive values raise the log-odds of phishing. The intercept is separate.</p>":""}
      ${table(["Feature","Value",...(impact?["Contribution (log-odds)"]:[])],fields)}
    </details>
    <details><summary><svg><use href="#link"/></svg>URL structure · ${Object.keys(r.url_features).length} values</summary>
      <p>These values describe the full URL. Rule checks use them separately from the UCI hostname model.</p>
      ${table(["URL property","Value"],Object.entries(r.url_features).map(([k,v])=>[k.replaceAll("_"," "),v]))}
    </details>`;
}
let lastScan = null, revision = 0;
$("#save-scan").onclick = ()=>window.print();
function clearScan() {
  revision++;
  lastScan = null;
  $("#save-scan").hidden = true;
  notice();
  $("#analysis").replaceChildren();
  $("#result-title").textContent = "Ready to scan";
}
$("#url").oninput = clearScan;
async function scan(example=false) {
  clearScan();
  const request = revision;
  $("#result-title").textContent = "Analyzing…";
  try {
    const [r] = await api("/scan",{urls:[$("#url").value]});
    if (request !== revision) return;
    if (r.error) throw Error(r.error);
    $("#result-title").textContent = example ? "Example analysis" : "Scan results";
    displayResult(r);
  } catch (e) {
    if (request === revision) {
      $("#result-title").textContent = "Check the address";
      $("#analysis").textContent = e.message;
    }
  }
}
$("#scanner").onsubmit = e=>{ e.preventDefault(); scan(); };
for (const b of $$("[data-example]")) b.onclick = ()=>{
  $("#url").value = examples[b.dataset.example];
  scan(true);
};
const area = $("#batch-urls");
const message = $("#message");
const panel = $("#message-content");
let batchStamp = null;
function countLinks() {
  const n = area.value.split(/\r?\n/).filter(s=>s.trim()).length;
  $("#batch-count").textContent = n+" / 100";
}
$("#message-toggle").onclick = ()=>{
  panel.hidden = !panel.hidden;
  $("#message-toggle").textContent = panel.hidden ? "Paste message" : "Hide message";
  $("#message-toggle").setAttribute("aria-expanded",String(!panel.hidden));
  if (!panel.hidden) message.focus();
};
$("#message-example").onclick = ()=>{message.value="Your account needs attention. Check "+examples[1]+" or read ("+examples[0]+").";};
$("#clear-message").onclick = ()=>{message.value="";notice();};
$("#extract").onclick = ()=>{
  try {
    const urls = PhishingUrlDetectorProjectTools.extract(message.value);
    if(!urls.length) return notice("No explicit web links found. Try https:// or www. addresses.");
    const combined = [...new Set([...area.value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean),...urls])];
    if(combined.length>100) return notice("The combined list exceeds 100 links. Shorten the list first.");
    area.value = combined.join("\n");
    clearBatch();
    message.value="";
    $("#message-toggle").onclick();
    $("#summary").textContent=urls.length+" unique message links found. Select Analyze batch.";
    area.focus();
  } catch(e){notice(e.message);}
};
let batchVersion = 0;
function clearBatch() {
  batchVersion++;
  batchStamp=null;
  $("#batch-controls").hidden=true;
  countLinks();
  notice();
  $("#summary").textContent = "Batch results";
  $("#rows").replaceChildren();
}
area.oninput = clearBatch;
$("#samples").onclick = ()=>{area.value = examples.join("\n"); clearBatch();};
$("#file").onchange = async e=>{
  const file = e.target.files[0];
  if (!file) return;
  e.target.value = "";
  clearBatch();
  const version = batchVersion;
  try {
    if (file.size > 1000000) throw Error("Use a CSV smaller than 1 MB.");
    const urls = await api("/import",{csv:await file.text()});
    if (version === batchVersion) {area.value = urls.join("\n");countLinks();}
  } catch (err) { if (version === batchVersion) notice(err.message); }
};
$("#batch-form").onsubmit = async e=>{
  e.preventDefault();
  clearBatch();
  const version = batchVersion;
  const urls = area.value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean);
  if (!urls.length || urls.length > 100) return notice("Enter 1 to 100 non-empty URLs.");
  $("#summary").textContent = "Analyzing…";
  try {
    const results = await api("/scan",{urls});
    if (version !== batchVersion) return;
    const head = ["Row","Host","Verdict","ML score","Threat list","Warnings"];
    const rows = results.map((r,i)=>r.error?[i+1,"—","Invalid","—","—",r.error]:
      [i+1,r.host,r.verdict,shortPct(r.phishing_probability),r.reputation,r.red_flags.join(" | ") || "None"]);
    const count = kind=>results.filter(r=>r.verdict===kind).length;
    $("#summary").textContent = results.length+" results";
    $("#rows").innerHTML = `<div class="card"><div class="line"><h3>${count("Threat listed")} listed · ${count("Likely phishing")} likely phishing · ${count("Review advised")} to review · ${count("Lower risk")} lower risk · ${results.filter(r=>r.error).length} invalid</h3><button id="export">${icon}Export CSV</button></div><div class="table"></div></div>`;
    batchStamp = results[0].feed_updated;
    $("#batch-controls").hidden = false;
    $("#batch-freshness").textContent = batchStamp ? "List downloaded "+new Date(batchStamp*1000).toLocaleString() : "Model and rules only";
    const selector = $("#filter");
    selector.value = "All results";
    const render = ()=>{
      const visible = rows.filter(row=>selector.value==="All results" || row[2]===selector.value);
      $("#summary").textContent = visible.length+" of "+rows.length+" results";
      $("#rows .table").innerHTML = visible.length ? table(head,visible) : "No results in this category.";
      $("#export").disabled = !visible.length;
      $("#export").onclick = ()=>download("Phishing-URL-Detector-Project-V1-batch",[head,...visible]);
    };
    selector.onchange=render;
    render();
  } catch(err) {
    if (version===batchVersion) {clearBatch();notice(err.message);}
  }
};
function report(r) {
  const a = r.audit, m = r.metrics, cm = r.matrix;
  const uci = r.source==="UCI PhiUSIIL";
  const label = uci ? "UCI PhiUSIIL" : r.synthetic ? "Synthetic demo data" : "Custom dataset";
  for (const t of $$(".dataset")) t.textContent = label;
  $("#model").textContent = r.name+" · "+r.feature_names.length+(uci?" host features · ":" URL features · ")+label;
  const head = ["Model","Accuracy","Precision","Recall","F1","ROC AUC"];
  const row = (name,x)=>[name,pct(x.accuracy),pct(x.precision),pct(x.recall),pct(x.f1),pct(x.roc_auc)];
  const scores = r.comparison.map(x=>row(x.model,x));
  const splits = Object.entries(r.splits).map(([s,v])=>[s,v.rows,v.hosts,v.rows-v.phishing,v.phishing]);
  const outcomes = ["Likely phishing","Review advised","Lower risk"];
  const auditRows = r.triage ? Object.entries(r.triage).map(([name,counts])=>[name,...outcomes.map(key=>counts[key]||0)]) : [];
  $("#report-body").innerHTML = `
    <h3>${esc(r.name)} · Held-out test</h3>
    <p>${label} · ${esc(r.dataset)} · Seed ${r.seed}. ${uci?"Hosted by UCI, Prasad & Chandra (2024). Model only. Rule warnings and the threat list are excluded.":r.synthetic?"Generated examples follow simple patterns. These results cannot establish real-world accuracy.":"Verify the source and label definitions before using these results."}</p>
    <div class="stats">${[["Accuracy",m.accuracy],["Precision",m.precision],["Recall",m.recall],["F1 score",m.f1]].map(([k,v])=>'<div class="card stat"><svg><use href="#pulse"/></svg><small>'+k+'</small><strong>'+pct(v)+'</strong></div>').join("")}</div>
    <div class="grid">
      <article class="card"><h3>Dataset audit</h3>
      ${fact("Source rows",a.total)}${fact("Repeated rows",a.duplicates)}${fact("Conflicting URLs",a.conflicts)}${fact("Invalid / unknown label",a.invalid+" / "+a.unknown)}${fact("Sampled out",a.sampled_out)}${fact("Rows used",a.used)}${fact("Numeric phishing label",r.numeric_phishing_label)}
      </article>
      <article class="card"><h3>Confusion matrix · Test</h3>
      ${table(["Actual ↓ / Predicted →","Legitimate","Phishing"],[["Legitimate",...cm[0]],["Phishing",...cm[1]]])}
      <p>${cm[1][0]} phishing URLs missed · ${cm[0][1]} false alarms<br>ROC AUC ${pct(m.roc_auc)} · Threshold 50%</p></article>
    </div>
    <div class="card"><div class="line"><h3>Model comparison · Validation</h3><button id="metrics-export">${icon}Export CSV</button></div>${table(head,scores)}
    <p>Ranked by F1, then ROC AUC, then training order. The winner is refitted on training and validation rows before testing.</p></div>
    <div class="card"><h3>Host groups</h3>${table(["Split","URLs","Hosts","Legitimate","Phishing"],splits)}
    <p>Each normalized hostname stays in one split. A leading www. is ignored. Other subdomains can fall in different splits.</p>
    ${uci?"<p>All legitimate examples in this release use HTTPS and www. To reduce bias the model uses normalized hosts. Performance on new sites can differ.</p>":""}</div>`;
  if (auditRows.length) {
    $("#report-body").insertAdjacentHTML("beforeend",`<article class="card"><h3>Offline results · Model and warning rules</h3>
    ${table(["Actual class",...outcomes],auditRows)}
    <p>Review requests are separate from phishing detections. A lower-risk result can still be a phishing link. The downloaded list was excluded from this replay.</p></article>`);
  }
  $("#metrics-export").onclick = ()=>download("Phishing-URL-Detector-Project-V1-evaluation",[["Stage",...head],...scores.map(v=>["Validation",...v]),["Test",...row(r.name,m)]]);
}
$("#print").onclick = ()=>window.print();
api("/report").then(report).catch(()=>notice("Cannot read the report. Restart the local app."));
$("#url").value = examples[0];
$("#url").onfocus = e => e.target.select();
scan(true);

const feedButton = $("#feed-toggle");
feedButton.onclick = ()=>{
  const panel = $("#feed-panel");
  panel.hidden = !panel.hidden;
  feedButton.setAttribute("aria-expanded",String(!panel.hidden));
};
let feedTimer, nextMirror=0;
function setFeed(status,info){
  $("#feed-label").textContent=status;
  $("#feed-info").textContent=info;
}
async function feedStatus(manual=false) {
  clearTimeout(feedTimer);
  $("#refresh").disabled = true;
  try {
    let f = await api(manual?"/refresh":"/feed",manual?{}:null);
    if (!f.offline && !f.refreshing && f.message.startsWith("Primary update failed") && Date.now()>=nextMirror) {
      nextMirror=Date.now()+15*60000;
      setFeed("Trying mirror","Checking the GitHub mirror. Scanning is available.");
      try {f=await PhishingUrlDetectorProjectTools.sync();}
      catch {f.message="Both updates failed. Using available local checks.";}
    }
    if(batchStamp!==null && f.updated!==batchStamp)
      $("#batch-freshness").textContent="Threat list changed. Run the batch again for updated results.";
    if(f.published) $("#feed-detail").textContent = (f.offline?"Offline mode · ":"")+f.source+" · Published "+new Date(f.published*1000).toLocaleString()+" · Expires after 7 days.";
    const status = f.refreshing ? "Updating list" : f.count ? (f.stale || f.offline || f.message?"Cached list":"List ready") : "Local only";
    $("#feed-label").textContent = status;
    feedButton.classList.toggle("inactive",!f.count || f.stale);
    $("#feed-info").textContent = (f.count?f.count.toLocaleString()+" domains · Downloaded "+new Date(f.updated*1000).toLocaleString():"No domain list active.")+" "+(f.offline?"Offline mode.":f.message);
    $("#refresh").hidden = f.offline;
    $("#refresh").disabled = f.refreshing || f.retry_after>0;
    $("#refresh").textContent = f.refreshing ? "Updating…" : f.retry_after>0 ? "Retry in "+f.retry_after+"s" : "Update list";
    if (lastScan && lastScan.stamp !== f.updated && !$("#single").hidden) scan(lastScan.example);
    feedTimer = setTimeout(()=>feedStatus(),f.refreshing||f.retry_after>0?1500:60000);
  } catch {
    $("#feed-label").textContent = "Unavailable";
    $("#feed-info").textContent = "Cannot reach the local app. Check that the terminal is open.";
    $("#refresh").disabled = false;
    feedTimer = setTimeout(()=>feedStatus(),30000);
  }
}
$("#refresh").onclick = ()=>{nextMirror=0;feedStatus(true);};
feedStatus();
