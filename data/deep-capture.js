/* Five user-delimited physical events. Never controls Learn, TX, slots or thresholds. */
(() => {
  "use strict";
  const api = "/api/deep-analyzer/press/";
  const utf8 = text => new TextEncoder().encode(text);
  // SHA-256 also works on the device's plain HTTP AP (SubtleCrypto needs HTTPS).
  function sha256(input) {
    const k = [], initial = [];
    for (let n = 2; k.length < 64; n++) {
      let prime = true;
      for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break; }
      if (prime) { if (initial.length < 8) initial.push((Math.sqrt(n) * 4294967296) | 0); k.push((Math.cbrt(n) * 4294967296) | 0); }
    }
    const bytes = new Uint8Array(Math.ceil((input.length + 9) / 64) * 64);
    bytes.set(input); bytes[input.length] = 128;
    const view = new DataView(bytes.buffer);
    view.setUint32(bytes.length - 8, Math.floor(input.length / 536870912));
    view.setUint32(bytes.length - 4, (input.length * 8) >>> 0);
    const h = initial.slice(), w = new Int32Array(64);
    const rot = (x, n) => (x >>> n) | (x << (32 - n));
    for (let offset = 0; offset < bytes.length; offset += 64) {
      for (let i = 0; i < 16; i++) w[i] = view.getInt32(offset + i * 4);
      for (let i = 16; i < 64; i++) {
        const a = w[i - 15], b = w[i - 2];
        w[i] = (w[i - 16] + (rot(a, 7) ^ rot(a, 18) ^ (a >>> 3)) + w[i - 7] + (rot(b, 17) ^ rot(b, 19) ^ (b >>> 10))) | 0;
      }
      let [a,b,c,d,e,f,g,j] = h;
      for (let i = 0; i < 64; i++) {
        const t = (j + (rot(e,6) ^ rot(e,11) ^ rot(e,25)) + ((e & f) ^ (~e & g)) + k[i] + w[i]) | 0;
        const u = ((rot(a,2) ^ rot(a,13) ^ rot(a,22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        j=g; g=f; f=e; e=(d+t)|0; d=c; c=b; b=a; a=(t+u)|0;
      }
      [a,b,c,d,e,f,g,j].forEach((v,i) => { h[i]=(h[i]+v)|0; });
    }
    return h.map(n => (n >>> 0).toString(16).padStart(8,"0")).join("");
  }
  const same = (a,b) => a.boot_id === b.boot_id && a.session_id === b.session_id && a.revision === b.revision;
  function validatePacket(meta, packet, state, press) {
    if (packet.session_id !== state.session_id || packet.revision !== state.revision ||
        packet.press !== press.index || packet.packet !== meta.index || packet.pulse_count !== meta.pulse_count ||
        !Array.isArray(packet.raw) || packet.raw.length !== meta.pulse_count || packet.raw.length > 2048 ||
        packet.raw.some(v => !Number.isInteger(v) || v < -32768 || v > 32767)) throw Error("RAW packet changed or is invalid; no export published.");
    return { ...meta, raw: packet.raw };
  }
  function envelope(payload) {
    const payloadJson = JSON.stringify(payload);
    if (utf8(payloadJson).length > 2 * 1024 * 1024) throw Error("Diagnostic export exceeds 2 MiB.");
    return { format: "SIGVERN-DIAGNOSTIC-RAW-1", integrity: { algorithm: "SHA-256", scope: "UTF-8 payload_json bytes", sha256: sha256(utf8(payloadJson)) }, payload_json: payloadJson };
  }
  function verifySgr(bytes) {
    if (bytes.length < 64 || bytes.length > 196608 ||
        [83,71,82,69,86,73,68,0].some((v,i) => bytes[i] !== v)) throw Error("Invalid SGR header.");
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (v.getUint32(8,true)!==1 || v.getUint32(12,true)!==64 || v.getUint32(16,true)!==bytes.length-64 ||
        v.getUint32(20,true)||v.getUint32(24,true)||v.getUint32(28,true)) throw Error("Invalid SGR framing.");
    const input = new Uint8Array(bytes.length - 32); input.set(bytes.subarray(0,32)); input.set(bytes.subarray(64),32);
    const digest = Array.from(bytes.subarray(32,64),v=>v.toString(16).padStart(2,"0")).join("");
    if (sha256(input)!==digest) throw Error("SGR integrity failed; no file published.");
  }
  if (typeof module !== "undefined") module.exports = { sha256, same, envelope, validatePacket, verifySgr };
  if (typeof document === "undefined") return;
  const el = id => document.getElementById(id);
  let state = null, busy = false, analysis = null;
  const message = text => { el("deepMessage").textContent = text; };
  const wait = ms => new Promise(resolve => setTimeout(resolve,ms));
  async function request(path, options) {
    const controller = new AbortController(), timer = setTimeout(()=>controller.abort(),10000);
    try {
      const response = await fetch(api+path, { cache:"no-store", ...options, signal:controller.signal });
      const body = await response.json();
      if (!response.ok) throw Error(body.message || body.error || `HTTP ${response.status}`);
      return body;
    } finally { clearTimeout(timer); }
  }
  function render(s) {
    state=s;
    if(analysis && !same(analysis,s))analysis=null;
    el("deepAnalyze").disabled=busy||s.state!=="captured_five"||!!analysis||!s.recognition?.embedded_3b21;
    el("deepAnalysisCancel").disabled=busy||!analysis;
    el("deepSession").textContent=`Session ${s.session_id} · ${s.state} · ${s.approved_presses}/5 reviewed · ${s.archived_attempts} archived attempts`;
    el("deepPrompt").textContent=s.prompt;
    el("deepLive").textContent=s.state==="capturing"?`ARMED — press once, release, then Finish. Retained captures: ${s.live_packet_count}.`:"";
    el("deepQuality").textContent=s.qualified_evidence?"Qualified Evidence available":"Diagnostic collection — approval does not prove RF completeness or identity";
    const host=el("deepSteps"); host.replaceChildren();
    for(let step=0;step<5;step++) {
      const card=document.createElement("article");card.className="card";
      const title=document.createElement("h3");title.textContent=`Press ${step+1} of 5`;card.append(title);
      const attempts=(s.presses||[]).filter(p=>p.step===step).sort((a,b)=>a.attempt-b.attempt);
      if(!attempts.length){const p=document.createElement("p");p.textContent="Waiting — a separate physical press is required.";card.append(p);}
      for(const attempt of attempts) {
        const p=document.createElement("p");p.textContent=`Attempt ${attempt.attempt}: ${attempt.archived?"archived / retry requested":attempt.approved?"reviewed and retained":"awaiting review"} · ${attempt.qualified_evidence?"Qualified Evidence":"Diagnostic RAW"} · ${attempt.packet_count} captures · ${attempt.pulse_count} pulses`;card.append(p);
        const issues=document.createElement("p");issues.textContent=`Issues: ${(attempt.issues||[]).map(i=>i.code).join(", ")||"none reported"}; lost packets ${attempt.storage_lost_packets}, unsafe details ${attempt.unsafe_details}, busy drops ${attempt.busy_drops}, KNOWN skipped ${attempt.skipped_known}`;card.append(issues);
        for(const packet of attempt.packets||[]) {
          const details=document.createElement("details"),summary=document.createElement("summary"),raw=document.createElement("pre");
          summary.textContent=`Capture ${packet.index+1}: ${packet.pulse_count} pulses · ${packet.duration_us} µs · ${packet.rssi_dbm} dBm · radio ${packet.radio} / ${packet.frequency_mhz} MHz · V2 ${packet.decision} · baseValid ${packet.base_valid} · complete ${packet.complete} · ${packet.finalize_reason} / ${packet.rejection_reason} · flags ${packet.quality_flags}`;
          raw.className="raw-preview";raw.textContent="Open to load the exact retained RAW array.";details.append(summary,raw);
          details.addEventListener("toggle",async()=>{if(!details.open||details.dataset.loaded)return;try{const query=new URLSearchParams({...tokens(s),press:attempt.index,packet:packet.index});const data=await request("packet?"+query);validatePacket(packet,data,s,attempt);raw.textContent=JSON.stringify(data.raw);details.dataset.loaded="yes";}catch(e){raw.textContent=e.message;}});
          card.append(details);
        }
      }
      host.append(card);
    }
    const enabled={ start:["inactive","cancelled"].includes(s.state),arm:s.state==="await_press",finish:s.state==="capturing",accept:s.state==="review"&&(s.presses||[]).some(p=>!p.archived&&p.index===s.approved_presses&&p.approvable),retry:s.state==="review"&&s.archived_attempts<s.max_archived_attempts,cancel:!["inactive","cancelled"].includes(s.state) };
    document.querySelectorAll("[data-deep-command]").forEach(b=>{b.disabled=busy||!enabled[b.dataset.deepCommand];});
    el("deepDownload").disabled=busy||!["review","await_press","captured_five","stale"].includes(s.state);
    el("deepEvidence").disabled=busy||!s.qualified_evidence;
  }
  const tokens = s => ({ session_id:s.session_id, revision:s.revision, boot_id:s.boot_id });
  function renderAnalysis(report) {
    const host=el("deepAnalysisResults");host.replaceChildren();
    el("deepRecognition").textContent=`Analysis ${report.state}: ${report.verdict||"pending"}. ${report.input_packets||0} captures / ${report.input_pulses||0} pulses. Work ${report.work_units||0}. ${report.error||""} Supported five-press evidence: ${report.supported_five_press?"yes":"no"}.`;
    const line=text=>{const p=document.createElement("p");p.textContent=text;host.append(p);};
    for(const c of report.clusters||[])line(`Timing class ${c.id}: ${c.sign<0?"negative":"positive"} ${c.seed_center_us.toFixed(1)} us, ${c.kind}; observed ${c.observed_bounds_us.join("–")} us, ${c.support} pulses; physical presses ${[1,2,3,4,5].filter(p=>c.press_mask&(1<<(p-1))).join(", ")||"none"}.`);
    for(const [index,m] of (report.motifs||[]).entries()) {
      line(`Common partial motif ${index+1}: ${m.length} pulses; ${m.qualified_structure?"structural support":"insufficient structural support"}; ${m.occurrences.length} occurrences. Stable timing positions: ${m.length-m.variable_timing_offsets.length}; variable timing offsets: ${m.variable_timing_offsets.join(", ")||"none"}. These are timing positions, not decoded bits.`);
      const detail=document.createElement("details"),title=document.createElement("summary"),sequence=document.createElement("pre");title.textContent="Motif timing class sequence";sequence.className="raw-preview";sequence.textContent=JSON.stringify(m.labels||[]);detail.append(title,sequence);host.append(detail);
      for(const o of m.occurrences)line(`Press ${o.press+1}, capture ${o.packet+1}: [${o.begin}, ${o.end}).`);
      for(const o of m.internal_repetitions)line(`Internal repeat: press ${o.press+1}, capture ${o.packet+1}, starts ${o.left} and ${o.right}, length ${o.length}.`);
      if(m.internal_repetitions_truncated)line(`Repeat detail display capped; total pairs ${m.internal_repetitions_total}.`);
    }
    for(const r of report.repeated_sections||[])line(`Repeated observed section: press ${r.press+1}, capture ${r.packet+1}, starts ${r.left} and ${r.right}, ${r.length} pulses. Gap boundaries are hypotheses; completeness is not proven.`);
    for(const p of report.packets||[])line(`Press ${p.press+1}, capture ${p.packet+1}: baseValid ${p.base_valid}, complete ${p.complete}, flags ${p.quality_flags}. ${(p.regions||[]).map(r=>`${r.kind} [${r.begin},${r.end})`).join("; ")}${p.regions_truncated?"; region list capped":""}.`);
    for(const text of report.limitations||[])line(text);
  }
  async function refresh() {
    const s=await request("status?lang=en");
    if(s.state==="captured_five"&&s.recognition?.embedded_3b21) {
      const report=await request("analysis/current?"+new URLSearchParams({...tokens(s),details:"1"}));
      analysis=report.state==="not_run"?null:report;
      if(analysis){if(!same(analysis,s))throw Error("Analysis belongs to another collection.");renderAnalysis(analysis);}
      else {el("deepRecognition").textContent="Not run. Select Analyze five presses when ready.";el("deepAnalysisResults").replaceChildren();}
    } else {analysis=null;el("deepAnalysisResults").replaceChildren();el("deepRecognition").textContent="Not run for this collection. Five reviewed presses are required.";}
    render(s);return s;
  }
  async function exclusive(fn) {
    if(busy)return;busy=true;if(state)render(state);
    try{await fn();}catch(e){message(`${e.message} No automatic retry. Refresh the status before another action.`);}
    finally{busy=false;try{await refresh();}catch(e){message(e.message);}}
  }
  document.querySelectorAll("[data-deep-command]").forEach(button=>button.addEventListener("click",()=>exclusive(async()=>{
    const command=button.dataset.deepCommand, observed=state, latest=await request("status?lang=en");
    if(!same(observed,latest)) {render(latest);throw Error("Session changed; review the current state first.");}
    if(command==="cancel"&&!confirm("Discard this entire RAM session, including archived attempts? Download it first. This cannot be undone."))return;
    if(command==="arm"&&!confirm(`Ready for press ${latest.current_press} of 5? Press the SAME button once only after ARMED appears, release it, then click Finish.`))return;
    if(command==="retry"&&!confirm("Keep this attempt in the archive and prepare a separate new physical attempt? No press is armed automatically."))return;
    const body=new URLSearchParams({...tokens(latest),lang:"en"});
    await request(command,{method:"POST",body});
    message(command==="accept"?"Review recorded. RF qualification is evaluated separately.":command==="arm"?"ARM requested. Wait for ARMED before pressing once.":"Command completed.");
  })));
  function save(name,bytes,type) {
    const url=URL.createObjectURL(new Blob([bytes],{type})),link=document.createElement("a");
    link.href=url;link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
  }
  el("deepRefresh").addEventListener("click",()=>exclusive(refresh));
  el("deepAnalyze").addEventListener("click",()=>exclusive(async()=>{
    const latest=await request("status?lang=en");
    if(!same(state,latest)||latest.state!=="captured_five")throw Error("Collection changed; refresh before analysis.");
    analysis=await request("analysis/start",{method:"POST",body:new URLSearchParams(tokens(latest))});
    renderAnalysis(analysis);message("Analysis requested once. RF reception has priority; no automatic restart.");
  }));
  el("deepAnalysisCancel").addEventListener("click",()=>exclusive(async()=>{
    if(!analysis||!same(analysis,state))throw Error("Analysis changed.");
    await request("analysis/cancel",{method:"POST",body:new URLSearchParams({...tokens(analysis),analysis_id:analysis.analysis_id})});analysis=null;
    message("Analysis released. Original captures remain unchanged.");
  }));
  el("deepDownload").addEventListener("click",()=>exclusive(async()=>{
    const pinned=await request("status?lang=en");
    if(!["review","await_press","captured_five","stale"].includes(pinned.state))throw Error("Finish capture before downloading.");
    if(pinned.presses.length>10)throw Error("Attempt cap exceeded.");
    const attempts=[];
    for(const press of pinned.presses) {
      if(press.packets.length>16)throw Error("Packet cap exceeded.");
      const packets=[];
      for(const meta of press.packets) {
        const query=new URLSearchParams({...tokens(pinned),press:press.index,packet:meta.index});
        packets.push(validatePacket(meta,await request("packet?"+query),pinned,press));
      }
      attempts.push({...press,packets});
    }
    if(!same(pinned,await request("status?lang=en")))throw Error("Session changed during download; partial output discarded.");
    let recognition=null;
    if(pinned.recognition?.embedded_3b21 && pinned.state==="captured_five") {
      const result=await request("analysis/current?"+new URLSearchParams({...tokens(pinned),details:"1"}));
      if(["complete","incomplete"].includes(result.state)) {
        if(!same(result,pinned))throw Error("Analysis changed; no export published.");
        recognition=result;
      } else if(result.state!=="not_run")throw Error("Analysis is still running. Wait or explicitly release it before export.");
    }
    if(!same(pinned,await request("status?lang=en")))throw Error("Collection changed; no export published.");
    const payload={...pinned,presses:attempts,format_version:1,firmware:pinned.firmware_version||"unavailable",physical_origin:"user_delimited_arm_finish_review; not transmitter identity",qualified_sgr_evidence:false,replay_authorized:false,downloaded_utc:new Date().toISOString(),...(recognition?{structural_analysis:recognition}:{})};
    save(`sigvern-diagnostic-${pinned.session_id}-${pinned.revision}.json`,JSON.stringify(envelope(payload),null,2),"application/json");
    message("Diagnostic RAW bundle downloaded with SHA-256, all retained attempts and original quality metadata. Keep it before ending this RAM session.");
  }));
  el("deepEvidence").addEventListener("click",()=>exclusive(async()=>{
    const pinned=await request("status?lang=en"), token=el("deepExportToken").value;
    if(!pinned.qualified_evidence||!pinned.evidence_key||!/^[0-9a-f]{64}$/.test(token))throw Error("Qualified session and private 64-character export token required.");
    async function exchange(operation,extra={}) {
      await request("evidence",{method:"POST",body:new URLSearchParams({...tokens(pinned),token,operation,...extra})});
      for(let i=0;i<200;i++) {
        await wait(100);
        const r=await request("evidence",{method:"POST",body:new URLSearchParams({...tokens(pinned),token,operation:"TAKE"})});
        if(r.pending)continue;
        if(r.error!==0)throw Error(`Export manager error ${r.error}; no automatic START retry.`);
        if(r.boot!==pinned.evidence_key.boot||r.session!==pinned.evidence_key.session||r.evidence_revision!==pinned.evidence_key.revision)throw Error("EvidenceKey changed.");
        return r;
      }
      throw Error("Export response timed out; inspect status before another START.");
    }
    let r=await exchange("STATUS");const generation=r.generation;
    if(r.snapshot_state!==2||generation==="0"||r.state!==0)throw Error("Snapshot must be READY and export manager IDLE. Existing export was preserved.");
    await exchange("START",{generation}); // exactly once; never retry on timeout
    let ready=false;
    for(let i=0;i<1200;i++) {
      await wait(100);r=await exchange("STATUS");
      if(r.generation!==generation)throw Error("Storage generation changed.");
      if(r.state===2){ready=true;break;}
      if(r.state!==1)throw Error("Export preparation failed.");
      message("Preparing SGR-EVIDENCE using the cooperative firmware exporter…");
    }
    if(!ready||!r.file_bytes||r.file_bytes>196608)throw Error("Export not ready or size exceeds cap.");
    const bytes=new Uint8Array(r.file_bytes);
    for(let offset=0;offset<bytes.length;offset+=128) {
      const count=Math.min(128,bytes.length-offset),part=await exchange("READ",{generation,offset,bytes:count});
      if(part.state!==2||part.generation!==generation||part.file_bytes!==bytes.length||part.bytes!==count||part.hex.length!==count*2)throw Error("Export changed during read.");
      for(let i=0;i<count;i++)bytes[offset+i]=parseInt(part.hex.slice(i*2,i*2+2),16);
    }
    if(!same(pinned,await request("status?lang=en")))throw Error("Session changed.");
    verifySgr(bytes);save(`sigvern-evidence-${pinned.session_id}.sgr`,bytes,"application/octet-stream");
    message("SGR-EVIDENCE v1 downloaded and integrity checked. No replay authorization is implied.");
  }));
  async function poll() {
    if(!busy&&el("page-deep")?.classList.contains("active")) {
      try {const active=document.activeElement;const opened=el("deepSteps").querySelector("details[open]");if(!opened||state?.state==="capturing"||state?.state==="copying")await refresh();else if(active===el("deepRefresh"))await refresh();}
      catch(e){message(`Status unavailable: ${e.message}`);}
    }
    setTimeout(poll,1000);
  }
  poll();
})();
