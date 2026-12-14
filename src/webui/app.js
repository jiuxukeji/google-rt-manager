const $=s=>document.querySelector(s);
const $$=s=>Array.from(document.querySelectorAll(s));
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=x;return e;};

let TT=null;
const STATE={
  accounts:[],
  deleted:[],
  proxy:null,
  filter:'ALL',
  sessions:[],
  platform:null,
  plFilter:'ALL',
  family:null,
};
let AG_CRED_QUEUE=[];
let AG_BATCH_LAUNCHING=false;
const AG_AUTOFILL_BUSY={};
const AG_CAPTCHA_NOTIFIED={};
const AG_DONE_NOTIFIED={};
const AG_VAL_TRACKED={};
let POLL_TIMER=null, POLL_BUSY=false;

function toast(msg,kind='info'){
  const t=$('#toast');
  t.textContent=msg;
  t.className='on'+(kind&&kind!=='info'?' '+kind:'');
  clearTimeout(TT);
  TT=setTimeout(()=>t.classList.remove('on'),kind==='err'?6500:3400);
}

async function api(url,opts){
  const r=await fetch(url,Object.assign({credentials:'same-origin'},opts||{}));
  const data=await r.json().catch(()=>({}));
  if(!r.ok){
    const err=new Error(data.error||data.detail||('HTTP '+r.status));
    err.data=data;
    err.status=r.status;
    throw err;
  }
  return data;
}
const jpost=(u,b)=>api(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});
const jreq=(u,m,b)=>api(u,{method:m,headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});

function fmtTime(iso){
  if(!iso)return '-';
  const d=new Date(iso);if(isNaN(d))return String(iso);
  const p=n=>String(n).padStart(2,'0');
  return p(d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes());
}
function fmtCountdown(sec){
  const s=Math.max(0,Math.floor(Number(sec||0)));
  return String(Math.floor(s/60)).padStart(2,'0')+':'+String(s%60).padStart(2,'0');
}
function fmtRemainMin(mins){
  if(mins==null||isNaN(Number(mins)))return '';
  const m=Math.max(0,Math.round(Number(mins)));
  if(m<60)return m+' 分钟';
  const h=Math.floor(m/60), r=m%60;
  return h+'h '+(r?r+'m':'0m')+' ('+m+'m)';
}
function escHtml(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function copyText(txt,msg){
  if(navigator.clipboard){navigator.clipboard.writeText(txt).then(()=>toast(msg||'已复制','ok')).catch(()=>toast('复制失败','err'));}
  else{toast('请手动复制','info');}
}

function openModal(sel){const m=$(sel);if(m)m.classList.add('open');}
function closeModal(sel){const m=$(sel);if(m)m.classList.remove('open');}
function showResultModal(title,html){
  $('#resultTitle').textContent=title;
  $('#resultBody').innerHTML=html;
  openModal('#resultModal');
}

function renderVerificationResult(d){
  if(!d||!d.ok){
    return '<div class="err-txt">'+(d&&d.error?escHtml(d.error):'验证失败')+'</div>';
  }
  const results=d.results||[];
  const okList=results.filter(x=>x.ok), badList=results.filter(x=>!x.ok);
  const ts=d.at?fmtTime(d.at):fmtTime(new Date().toISOString());
  const secs=Math.round((d.duration_ms||0)/1000);
  let h='<div class="result-summary">'+
    '<div class="rs"><b>'+(d.tested||results.length)+'</b><span>测试模型</span></div>'+
    '<div class="rs"><b style="color:#4ade80">'+(d.usable!=null?d.usable:okList.length)+'</b><span>成功</span></div>'+
    '<div class="rs"><b style="color:#f87171">'+(badList.length)+'</b><span>失败</span></div>'+
    '<div class="rs"><b>'+secs+'s</b><span>耗时</span></div>'+
    (d.account_tier?'<div class="rs"><b style="font-size:13px;color:#38bdf8">'+escHtml(d.account_tier)+(d.onboarded?' (已自动初始化)':'')+'</b><span>账号档位</span></div>':'')+
    '<div class="rs"><b style="font-size:13px">'+escHtml(ts)+'</b><span>验证时间</span></div>'+
    '</div>';
  if(d.fast_mode){
    h+='<div class="hint" style="margin:0 0 8px;color:#7dd3fc">⚡ 极速探活模式（测通核心模型即通过）；如需全量测 29 模型，请在账号库点击「验模型」。</div>';
  }
  if(d.precondition_detail){
    h+='<div class="err-txt" style="margin:0 0 10px;padding:8px 10px;background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.3);border-radius:6px;line-height:1.55">⚠ Google 前置诊断：'+escHtml(d.precondition_detail);
    if(d.validation_url&&/^https:\/\//i.test(d.validation_url)){
      h+=' <a href="'+escHtml(d.validation_url)+'" target="_blank" rel="noopener noreferrer" style="color:#7dd3fc;text-decoration:underline;margin-left:6px">打开 Google 验证页 ↗</a>';
    }
    h+='</div>';
  }
  if(okList.length){
    h+='<div class="hint" style="margin:6px 0 4px">✓ 可用模型（'+okList.length+'）</div><div class="model-grid">';
    for(const m of okList) h+='<div class="model-item"><span class="m-name">'+escHtml(m.model)+'</span><span class="m-ok">OK</span></div>';
    h+='</div>';
  }
  if(badList.length){
    h+='<div class="hint" style="margin:10px 0 4px">✗ 不可用模型（'+badList.length+'）</div><div class="model-grid">';
    for(const m of badList) h+='<div class="model-item"><span class="m-name">'+escHtml(m.model)+'</span><span class="m-bad" title="'+escHtml(m.error||'')+'">HTTP '+escHtml(String(m.code||'-'))+'</span></div>';
    h+='</div>';
    const errs=badList.filter(x=>x.error);
    if(errs.length){
      h+='<details style="margin-top:8px"><summary class="hint">错误信息明细</summary><div class="mono" style="margin-top:6px">';
      for(const m of errs) h+=escHtml(m.model)+': '+escHtml(m.error)+'\n';
      h+='</div></details>';
    }
  }
  return h;
}

const PAGE_META={
  authlab:['多线程授权台','开源免费无限提取 RT · ∞ 无限制自动并发窗口 · 支持直接接入 HTTP/SOCKS5/住宅 IP 登录 · 极速登录直跳 RT 提取'],
  platform:['台子号池补号','直接给 RT 一键上号 · 5h 跑完自动冷却回池 · 周额度/禁用/封号秒级切换下一个 RT 顶上'],
  family:['母子家庭组额度','1 母号 + 5 一次性子号 · 实时统计母号还可跑多少额度 · 额度重置/周刷新自动提醒验证全 29 模型'],
  oauth:['本地账号库','Windows DPAPI 本地加密存储 · 集中管理所有提取的 RT 账号、出口 IP 与批量验活'],
  proxy:['代理 IP 池（直连/住宅）','支持直接接入自定义 HTTP/SOCKS5/账密 IP 池与 Webshare 美国住宅池 · 透明转发零弹窗 · 出口 IP 全局去重'],
  verify:['RT 验活与导入','粘贴任意 refresh_token 本机直连验证或手动导入本地加密库'],
};
function switchTab(id){
  $$('.nav button').forEach(b=>b.classList.toggle('active',b.dataset.tab===id));
  $$('.view').forEach(v=>v.classList.toggle('active',v.id==='tab-'+id));
  const m=PAGE_META[id];
  if(m){
    if($('#pageTitle'))$('#pageTitle').textContent=m[0];
    if($('#pageSub'))$('#pageSub').textContent=m[1];
  }
  if(id==='platform')loadPlatformState().catch(()=>{});
  if(id==='family')loadFamilyOverview().catch(()=>{});
  if(id==='proxy')loadProxyConfig().catch(()=>{});
  if(id==='oauth')loadLocalDashboard().catch(()=>{});
}
function quickOpenAuthTab(){
  if(!$('#tab-authlab').classList.contains('active')){
    switchTab('authlab');
  }else{
    startAgRealLogin();
  }
}

// ---------- Verify Mode & Batch Queue (In-Memory Only) ----------
const VERIFY_MODE_KEY='kp_local_verify_mode_v3';
function getAgVerifyMode(){
  const v=($('#agVerifyMode')?.value)||localStorage.getItem(VERIFY_MODE_KEY)||'smart';
  return (v==='smart'||v==='fast'||v==='skip'||v==='full')?v:'smart';
}
function saveAgVerifyMode(){
  try{localStorage.setItem(VERIFY_MODE_KEY,getAgVerifyMode());}catch(e){}
}
function initAgVerifyMode(){
  const sel=$('#agVerifyMode');if(!sel)return;
  const saved=localStorage.getItem(VERIFY_MODE_KEY);
  sel.value=(saved==='smart'||saved==='fast'||saved==='skip'||saved==='full')?saved:'smart';
}

function looksLikeProxyToken(tok){
  const s=String(tok||'').trim();
  if(!s)return false;
  if(/^(https?|socks5h?):\/\/.+:\d{1,5}$/i.test(s))return true;
  if(/^[^@\s]+@[\w.-]+:\d{1,5}$/.test(s))return true;
  if(/^(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}(?::[^\s]+:[^\s]+)?$/.test(s))return true;
  if(/^[a-z0-9-]+(?:\.[a-z0-9-]+)+:\d{1,5}(?::[^\s]+:[^\s]+)?$/i.test(s))return true;
  return false;
}

function parseSingleCredLine(line){
  const raw=String(line||'').trim();
  if(!raw||raw.startsWith('#')||raw.startsWith('//'))return null;
  let parts=[];
  if(raw.includes('----')) parts=raw.split(/\s*----\s*/);
  else if(raw.includes('\t')) parts=raw.split(/\t+/);
  else if(raw.includes('|')) parts=raw.split(/\s*\|\s*/);
  else if(raw.includes(',')) parts=raw.split(/\s*,\s*/);
  else if(raw.includes(';')) parts=raw.split(/\s*;\s*/);
  else if(/\s+/.test(raw)) parts=raw.split(/\s+/);
  else if(raw.includes(':')){
    const otpIdx=raw.toLowerCase().indexOf('otpauth://');
    if(otpIdx>0){parts=raw.slice(0,otpIdx).replace(/:+$/,'').split(':');parts.push(raw.slice(otpIdx));}
    else parts=raw.split(':');
  }else parts=[raw];
  parts=parts.map(x=>x.trim()).filter(Boolean);
  const emailIdx=parts.findIndex(p=>p.includes('@')&&!p.toLowerCase().startsWith('otpauth://')&&!looksLikeProxyToken(p));
  if(emailIdx<0)return null;
  const email=parts[emailIdx];
  const rest=parts.slice(emailIdx+1);
  const password=rest[0]||'';
  let totp='', proxy='';
  for(const cand of rest.slice(1)){
    if(!proxy&&looksLikeProxyToken(cand)){proxy=cand;continue;}
    const om=cand.match(/[?&]secret=([A-Z2-7=]+)/i);
    if(om){totp=om[1].toUpperCase();continue;}
    if(cand.includes('@'))continue;
    const cl=cand.replace(/[\s-]+/g,'').toUpperCase();
    if(!totp&&cl.length>=12&&cl.length<=64&&/^[A-Z2-7=]+$/.test(cl)){totp=cl;}
  }
  return {email,password,totp,proxy,rawLine:raw};
}
function syncCredQueueFromInput(){
  const ta=$('#agCredBatch');
  AG_CRED_QUEUE=[];
  for(const ln of String(ta?ta.value:'').split(/\r?\n/)){
    const p=parseSingleCredLine(ln);
    if(p)AG_CRED_QUEUE.push(p);
  }
  const with2fa=AG_CRED_QUEUE.filter(x=>x.totp).length;
  const withPx=AG_CRED_QUEUE.filter(x=>x.proxy).length;
  const extra=[];
  if(with2fa)extra.push(with2fa+' 条 2FA');
  if(withPx)extra.push(withPx+' 条专属 IP');
  if($('#agQueueSummary'))$('#agQueueSummary').textContent='待分配 '+AG_CRED_QUEUE.length+' 条'+(extra.length?('（含 '+extra.join(' · ')+'）'):'');
  const bf=$('#btnBatchFill');
  const maxC=Number($('#agMaxConc')?.value??0);
  if(bf&&!AG_BATCH_LAUNCHING){
    if(maxC===0){
      bf.textContent=AG_CRED_QUEUE.length?('🚀 一键全部自动并发开窗（共 '+AG_CRED_QUEUE.length+' 个）'):'🚀 一键全部自动并发开窗（∞ 无限制）';
    }else{
      bf.textContent=AG_CRED_QUEUE.length?('🚀 一键填满 '+maxC+' 窗口（余 '+AG_CRED_QUEUE.length+'）'):('🚀 一键填满 '+maxC+' 窗口');
    }
  }
}

async function changeMaxConcurrency(){
  const sel=$('#agMaxConc');if(!sel)return;
  const n=Number(sel.value??0);
  try{
    const d=await jpost('/api/local/settings/concurrency',{max_concurrent:n});
    if(d.ok){
      toast(d.max_concurrent===0?'已切换为「∞ 无限制自动并发窗口」模式':'已设置并发上限为 '+d.max_concurrent+' 个窗口','ok');
      syncCredQueueFromInput();
      await pollSessions();
    }
  }catch(e){toast(e.message,'err');}
}
function popNextCredFromQueue(){
  const ta=$('#agCredBatch');
  if(!ta||!ta.value.trim())return null;
  const lines=ta.value.split(/\r?\n/);
  let popped=null;
  const rem=[];
  for(const ln of lines){
    if(!popped){
      const p=parseSingleCredLine(ln);
      if(p){popped=p;continue;}
    }
    rem.push(ln);
  }
  ta.value=rem.join('\n').replace(/^\n+/,'');
  syncCredQueueFromInput();
  return popped;
}
function pushBackCredToQueue(cred){
  if(!cred||!cred.rawLine)return;
  const ta=$('#agCredBatch');if(!ta)return;
  ta.value=cred.rawLine+(ta.value.trim()?('\n'+ta.value):'');
  syncCredQueueFromInput();
}
function clearCredQueue(){
  const ta=$('#agCredBatch');if(ta)ta.value='';
  syncCredQueueFromInput();
}

function updateSlotBtns(active,maxConc){
  const a=Number(active||0), m=Number(maxConc??0);
  const unlimited=(m===0);
  const label=unlimited?('+ 开启授权窗口 ('+a+'/∞)'):('+ 开启授权窗口 ('+a+'/'+m+')');
  for(const b of [$('#btnAgLogin'),$('#btnQuickAuth')]){
    if(!b)continue;
    b.textContent=label;
    b.disabled=(!unlimited&&a>=m);
  }
  if($('#cntAuthSlots'))$('#cntAuthSlots').textContent=unlimited?(a+'/∞'):(a+'/'+m);
  if($('#sbSlots'))$('#sbSlots').textContent=unlimited?('并发工位: '+a+' / ∞ 无限制'):('并发工位: '+a+' / '+m);
}

async function testDirectProxyNow(){
  const raw=($('#agDirectProxy')?.value||'').trim();
  const hint=$('#agDirectProxyHint');
  if(!raw){toast('请先填写直连代理 IP（如 ip:port 或 socks5://user:pass@ip:port）','err');return;}
  const b=$('#btnTestDirectProxy');b.disabled=true;b.textContent='测速中…';
  if(hint){hint.style.color='#94a3b8';hint.textContent='正在通过本机透明转发测试出口 IP…';}
  try{
    const d=await jpost('/api/local/proxy/test-direct',{proxy:raw});
    if(!d.ok)throw new Error(d.error||'代理不可达');
    const px=d.proxy||{};
    const msg='✓ 连通 '+px.exit_ip+' ('+(px.country_code||'DIRECT')+(px.region?(' · '+px.region):'')+') '+d.latency_ms+'ms';
    if(hint){hint.style.color='#4ade80';hint.textContent=msg;}
    toast(msg,'ok');
  }catch(e){
    if(hint){hint.style.color='#f87171';hint.textContent='✗ '+e.message;}
    toast(e.message,'err');
  }
  b.disabled=false;b.textContent='测试连通';
}

// ---------- Local Session Start & Polling (Open Source Unlimited v1.0.1) ----------
async function startAgRealLogin(opts){
  const silentBatch=Boolean(opts&&opts.silentBatch);
  const note=$('#agNote').value.trim();
  const tierTag=$('#agTier').value.trim();
  const autoOpen=$('#agAutoOpen')?$('#agAutoOpen').checked:true;
  const guidedFlow=$('#agGuidedFlow')?$('#agGuidedFlow').checked:true;
  const autoPilot=$('#agAutoPilot')?$('#agAutoPilot').checked:true;
  const useProxy=$('#agUseProxy')?$('#agUseProxy').checked:true;
  const keepBrowserOpen=$('#agKeepBrowser')?$('#agKeepBrowser').checked:true;
  const autoOpenVal=$('#agAutoOpenVal')?$('#agAutoOpenVal').checked:true;
  const verifyMode=getAgVerifyMode();
  const flowMode=(guidedFlow&&autoOpen)?'guided':'direct';
  const cred=(opts&&opts.cred)||popNextCredFromQueue()||null;
  const directProxy=(cred&&cred.proxy)||($('#agDirectProxy')?.value||'').trim();
  const btn=$('#btnAgLogin');btn.disabled=true;btn.textContent=directProxy?'接入直连 IP 启动中…':'分配代理 IP 与启动中…';
  try{
    const res=await jpost('/api/local/sessions/start',{
      note,
      tier_tag:tierTag,
      auto_open:autoOpen,
      auto_pilot:autoPilot,
      keep_browser_open:keepBrowserOpen,
      auto_open_validation:autoOpenVal,
      flow_mode:flowMode,
      verify_mode:verifyMode,
      use_proxy:useProxy,
      direct_proxy:directProxy,
      account_email:cred?(cred.email||''):'',
      account_password:cred?(cred.password||''):'',
      account_totp:cred?(cred.totp||''):'',
    });
    if(!res.ok)throw new Error(res.error||'启动授权窗口失败');
    ensurePoller();
    await pollSessions();
    if(res.proxy_ip){
      loadProxyConfig().catch(()=>{});
    }
    if(!silentBatch){
      const ipTxt=res.proxy_ip?(' · 🌐 '+res.proxy_ip+(res.proxy_region?(' ('+res.proxy_region+')'):'')):'';
      toast('窗口 #'+(res.session.slot+1)+' 已启动（'+(cred?(cred.email+' · '):'')+(autoPilot?'智能托管中':'手动模式')+ipTxt+'）','ok');
    }
    return true;
  }catch(e){
    if(cred)pushBackCredToQueue(cred);
    toast(e.message,'err');
    await pollSessions().catch(()=>{});
    return false;
  }
}

async function launchBatchFillSlots(){
  if(AG_BATCH_LAUNCHING)return;
  syncCredQueueFromInput();
  if(!AG_CRED_QUEUE.length){
    toast('请先粘贴至少 1 条账号（格式：邮箱----密码----2FA----可选代理IP）','err');
    const ta=$('#agCredBatch');if(ta)ta.focus();
    return;
  }
  AG_BATCH_LAUNCHING=true;
  const bf=$('#btnBatchFill');
  if(bf){bf.disabled=true;bf.textContent='正在自动并发分配 IP 并拉起窗口…';}
  try{
    const st=await api('/sessions');
    const maxC=Number(st.max_concurrent??0);
    const active=Number(st.active_count||0);
    let count=AG_CRED_QUEUE.length;
    if(maxC>0){
      const freeSlots=Math.max(0,maxC-active);
      if(freeSlots<=0){
        toast('当前限流上限 '+maxC+' 个窗口已满，请切为「∞ 无限制自动并发」或等待释放','err');
        return;
      }
      count=Math.min(freeSlots,AG_CRED_QUEUE.length);
    }
    let okCount=0;
    for(let i=0;i<count;i++){
      if(bf)bf.textContent='自动并发拉起中 ('+(i+1)+'/'+count+')…';
      const ok=await startAgRealLogin({silentBatch:true});
      if(!ok)break;
      okCount++;
      if(i<count-1)await new Promise(r=>setTimeout(r,260));
    }
    if(okCount>0)toast('已自动并发拉起 '+okCount+' 个独立隔离窗口（独立代理 IP + 智能托管）','ok');
  }finally{
    AG_BATCH_LAUNCHING=false;
    if(bf)bf.disabled=false;
    syncCredQueueFromInput();
  }
}

function ensurePoller(){
  if(POLL_TIMER)return;
  POLL_TIMER=setInterval(()=>{pollSessions().catch(()=>{});},1000);
}

async function pollSessions(){
  if(POLL_BUSY)return;
  POLL_BUSY=true;
  try{
    const data=await api('/sessions');
    const list=data.sessions||[];
    STATE.sessions=list;
    const active=Number(data.active_count||0);
    const maxConc=Number(data.max_concurrent??0);
    updateSlotBtns(active,maxConc);
    if($('#agSlotSummary'))$('#agSlotSummary').textContent=maxConc===0?('运行中 '+active+' 个窗口 · ∞ 无限制自动并发（默认不自动关闭谷歌浏览器 · 支持随时重新打开）'):('运行中 '+active+' / '+maxConc+'（默认不自动关闭谷歌浏览器 · 支持随时重新打开）');
    const wrap=$('#agSessionsWrap');
    if(wrap)wrap.style.display=list.length?'block':'none';
    renderSessions(list);

    let needDashRefresh=false;
    let watchingCount=0;
    for(const s of list){
      if(s.validation_watching)watchingCount++;
      if(s.validation_url)AG_VAL_TRACKED[s.session_id]=true;
      else if(AG_VAL_TRACKED[s.session_id]&&!s.validation_watching){
        delete AG_VAL_TRACKED[s.session_id];
        needDashRefresh=true;
        if(s.result_text)toast('🔓 窗口 #'+(s.slot+1)+'：'+s.result_text,'ok');
      }
      if((s.stage==='done'||s.stage==='error')&&!AG_DONE_NOTIFIED[s.session_id]){
        AG_DONE_NOTIFIED[s.session_id]=true;
        needDashRefresh=true;
        if(s.stage==='done'&&s.result_text)toast('窗口 #'+(s.slot+1)+' 完成：'+s.result_text,'ok');
        else if(s.stage==='error'&&s.error)toast('窗口 #'+(s.slot+1)+' 异常：'+s.error,'err');
      }
    }
    if(needDashRefresh){
      loadLocalDashboard().catch(()=>{});
      loadProxyConfig().catch(()=>{});
    }
    if(active>0||watchingCount>0)ensurePoller();
    else if(POLL_TIMER){clearInterval(POLL_TIMER);POLL_TIMER=null;}
  }finally{
    POLL_BUSY=false;
  }
}

function renderSessions(list){
  const grid=$('#agSessionsGrid');if(!grid)return;
  grid.innerHTML='';
  const stageText={
    prepared:'准备中',
    login_google:'① 登录谷歌账号',
    login_done:'✓ 登录完成',
    waiting:'② 等待授权提取 RT',
    code_received:'已捕获回调码',
    extracting:'本机提取 RT/AT…',
    verifying:'探活 / 验模型中…',
    done:'✓ RT 已提取入库',
    timeout:'⏱ 超时已回收',
    cancelled:'已取消并清理',
    error:'✗ 授权/验证异常',
  };
  for(const s of list.slice(0,40)){
    const isPaused=Boolean(s.active&&s.paused_for_captcha);
    const card=el('div','sess-card '+(isPaused?'active paused':(s.active?'active':s.stage)));
    const hd=el('div','sess-hd');
    const titleExtra=s.note?(' · '+s.note):(s.account_email?(' · '+s.account_email.split('@')[0]):'');
    hd.appendChild(el('b',null,'窗口 #'+(s.slot+1)+' · :'+s.port+titleExtra));
    const stCls=isPaused?'warn':((s.stage==='done'||s.stage==='login_done')?'valid':(s.stage==='timeout'||s.stage==='error'?'revoked':'acc'));
    const stBadge=el('span','b '+stCls,isPaused?'⚠ 待手动验证':(stageText[s.stage]||s.stage));
    if(isPaused){stBadge.style.background='rgba(245,158,11,.2)';stBadge.style.color='#fde68a';stBadge.style.borderColor='rgba(245,158,11,.5)';}
    hd.appendChild(stBadge);
    card.appendChild(hd);

    if(isPaused){
      if(!AG_CAPTCHA_NOTIFIED[s.session_id]){
        AG_CAPTCHA_NOTIFIED[s.session_id]=true;
        toast('窗口 #'+(s.slot+1)+' 遇到'+(s.pause_reason||'验证码')+'，已暂停输入，请到浏览器手动完成验证！','err');
      }
      card.appendChild(el('div','captcha-alert','⚠ 检测到'+(s.pause_reason||'验证码 / 人工核验')+'，已自动暂停！请直接在浏览器中手动完成验证，完成后将自动继续下一步。'));
    }else{
      delete AG_CAPTCHA_NOTIFIED[s.session_id];
    }

    if(s.flow_mode==='guided'){
      const ms=el('div','mini-steps');
      const step1Cls=s.stage==='login_google'?'on':((s.stage==='login_done'||s.stage==='waiting'||s.stage==='code_received'||s.stage==='extracting'||s.stage==='verifying'||s.stage==='done')?'done':'');
      const step2Cls=(s.stage==='waiting'||s.stage==='code_received'||s.stage==='extracting'||s.stage==='verifying')?'on':(s.stage==='done'?'done':'');
      const s1Lbl=step1Cls==='done'?'✓ 1. 登录完成':'1. 登录谷歌';
      const s2Lbl=step2Cls==='done'?'✓ 2. 授权提取 RT':'2. 授权提取 RT';
      ms.appendChild(el('div','mstep'+(step1Cls?' '+step1Cls:''),s1Lbl));
      ms.appendChild(el('div','mstep'+(step2Cls?' '+step2Cls:''),s2Lbl));
      card.appendChild(ms);
    }

    if(s.account_email||s.has_password||s.has_totp){
      const cb=el('div','cred-bar');
      const cm=el('div','cred-meta');
      const emEl=el('span','cred-email',s.account_email||'(已绑定本地凭据)');
      if(s.account_email){emEl.title='点击复制邮箱';emEl.onclick=()=>copyText(s.account_email,'邮箱已复制');}
      cm.appendChild(emEl);
      if(s.totp_code){
        const fmtCode=s.totp_code.length===6?(s.totp_code.slice(0,3)+' '+s.totp_code.slice(3)):s.totp_code;
        const tp=el('span','totp-pill'+(Number(s.totp_remaining||0)<=5?' exp':''),'2FA '+fmtCode+' · '+(s.totp_remaining||0)+'s');
        tp.title='点击复制当前 6 位动态验证码';
        tp.onclick=()=>copyText(s.totp_code,'2FA 验证码已复制');
        cm.appendChild(tp);
      }
      cb.appendChild(cm);
      if(s.active&&s.auto_open&&(s.stage==='login_google'||s.stage==='login_done'||s.stage==='waiting')){
        const af=el('div','actions');
        const busy=AG_AUTOFILL_BUSY[s.session_id]||'';
        if(s.account_email&&s.has_password&&s.stage==='login_google'){
          const b=el('button','sm gold',busy==='auto_login'?'自动登录中…':'⚡ 一键自动登录');
          b.disabled=Boolean(busy);b.onclick=()=>autoFillHelper(s.session_id,'auto_login');af.appendChild(b);
        }
        if(s.account_email){const b=el('button','sm soft',busy==='email'?'填充中…':'填邮箱');b.disabled=Boolean(busy);b.onclick=()=>autoFillHelper(s.session_id,'email');af.appendChild(b);}
        if(s.has_password){const b=el('button','sm soft',busy==='password'?'填充中…':'填密码');b.disabled=Boolean(busy);b.onclick=()=>autoFillHelper(s.session_id,'password');af.appendChild(b);}
        if(s.has_totp){const b=el('button','sm primary',busy==='totp'?'填充中…':'填 2FA');b.disabled=Boolean(busy);b.onclick=()=>autoFillHelper(s.session_id,'totp');af.appendChild(b);}
        if(af.childNodes.length)cb.appendChild(af);
      }
      card.appendChild(cb);
    }

    const row2=el('div','actions');row2.style.justifyContent='space-between';
    if(s.active){
      const tCls=s.remaining_sec<=60?'sess-timer warn':'sess-timer';
      row2.appendChild(el('span',tCls,'⏱ 剩余 '+fmtCountdown(s.remaining_sec)));
      if(s.auto_pilot)row2.appendChild(el('span','autopilot-pill',isPaused?'⏸ 等你完成验证':'🤖 智能托管中'));
    }else if(s.stage==='timeout'){
      row2.appendChild(el('span','sess-timer crit',s.browser_open?'已超 5 分钟等待期 · 浏览器与登录态已保留':'已超 5 分钟 · 进程与缓存已回收'));
    }else if(s.result_text){
      row2.appendChild(el('span','hint',s.result_text));
    }
    if(!s.active&&s.validation_watching){
      row2.appendChild(el('span','b cooldown','🔓 监听验证完成自动激活中…'));
    }else if(!s.active&&s.browser_open){
      row2.appendChild(el('span','b valid','🌐 浏览器保持打开'));
    }
    card.appendChild(row2);

    if(s.proxy_ip){
      const pxLine=el('div','actions');
      const flag=(s.proxy_country==='US')?'🇺🇸 ':'🌐 ';
      pxLine.appendChild(el('span','ip-badge',flag+s.proxy_ip+(s.proxy_region?(' · '+s.proxy_region):'')+(s.proxy_slot?(' ('+s.proxy_slot+')'):'')));
      card.appendChild(pxLine);
    }
    if(s.active&&s.current_url){
      card.appendChild(el('div','sess-url','🌐 '+s.current_url));
    }
    if(s.active&&s.step_hint&&!isPaused){
      const sh=el('div','hint',s.step_hint);
      sh.style.color=s.stage==='login_done'?'#4ade80':'var(--soft)';
      card.appendChild(sh);
    }
    if(s.warning)card.appendChild(el('div','warn-note','⚠ '+s.warning));
    if(s.error)card.appendChild(el('div','err-txt',s.error));

    if(s.login_detected||s.stage==='login_done'||s.stage==='waiting'||s.stage==='code_received'||s.stage==='extracting'||s.stage==='verifying'||s.stage==='done'||Boolean(s.saved_account_id)){
      const rb=el('div','role-bar'+(s.account_role==='parent'?' is-parent':(s.account_role==='child'?' is-child':'')));
      const rTxt=s.account_role==='parent'?'👑 母账号 · 🔒 已锁定防误删':(s.account_role==='child'?'🧩 子账号':'账号类型（登录后可设）：未标记');
      const rLbl=el('span',null,rTxt);
      rLbl.style.color=s.account_role==='parent'?'#fde68a':(s.account_role==='child'?'#7dd3fc':'var(--soft)');
      rLbl.style.fontWeight=s.account_role?'600':'400';
      rb.appendChild(rLbl);
      const rActs=el('div','actions');
      const bp=el('button','sm '+(s.account_role==='parent'?'gold':'soft'),s.account_role==='parent'?'✓ 母账号(锁定)':'👑 设为母账号');
      bp.disabled=s.account_role==='parent';
      bp.onclick=()=>setSessionAccountRole(s,'parent');
      rActs.appendChild(bp);
      const bc=el('button','sm '+(s.account_role==='child'?'primary':'soft'),s.account_role==='child'?'✓ 子账号':'🧩 设为子账号');
      bc.disabled=s.account_role==='child';
      bc.onclick=()=>setSessionAccountRole(s,'child');
      rActs.appendChild(bc);
      rb.appendChild(rActs);
      card.appendChild(rb);
    }

    if(s.active){
      const ops=el('div','actions');
      if(s.stage==='login_google'){
        const b1=el('button','sm primary','下一步：跳转提取 RT →');b1.onclick=()=>advanceStep(s.session_id,'oauth');ops.appendChild(b1);
      }else if(s.stage==='login_done'){
        const b1=el('button','sm gold','✓ 登录完成 · 下一步：跳转提取 RT →');b1.onclick=()=>advanceStep(s.session_id,'oauth');ops.appendChild(b1);
      }else if(s.stage==='waiting'&&s.auth_url){
        const b1=el('button','sm primary','复制授权链接');b1.onclick=()=>copyText(s.auth_url,'授权链接已复制');ops.appendChild(b1);
      }
      const bRe=el('button','sm soft','🌐 重新打开浏览器');
      bRe.title='若谷歌浏览器被最小化或误关，点击前置或用原登录态重新打开';
      bRe.onclick=()=>reopenSession(s.session_id,'browser');
      ops.appendChild(bRe);
      if(s.auto_open&&(s.stage==='login_google'||s.stage==='login_done'||s.stage==='waiting')){
        const ap=el('button','sm '+(s.auto_pilot?'':'primary'),s.auto_pilot?'暂停托管':'恢复托管');
        ap.onclick=()=>toggleAutoPilot(s.session_id,!s.auto_pilot);ops.appendChild(ap);
      }
      const cc=el('button','sm danger','关闭并清理');cc.onclick=()=>cancelSession(s.session_id);ops.appendChild(cc);
      card.appendChild(ops);
    }else{
      const ops=el('div','actions');
      if(s.validation_url){
        const bVal=el('button','sm gold',s.validation_watching?'🔓 重新打开最新验证页 →':'🔓 获取最新链接并在原浏览器验证 →');
        bVal.title='实时向 Google 获取全新未过期的验证链接，在当前隔离谷歌浏览器中打开并在完成后自动激活复检';
        bVal.onclick=()=>openSessionValidation(s.session_id);
        ops.appendChild(bVal);
      }
      const bOpen=el('button','sm primary','🌐 重新打开浏览器');
      bOpen.title='前置当前保留的谷歌浏览器，或使用原账号登录缓存与代理重新打开';
      bOpen.onclick=()=>reopenSession(s.session_id,'browser');
      ops.appendChild(bOpen);

      const bReauth=el('button','sm gold','🔄 重新授权提取 RT');
      bReauth.title='保留原谷歌浏览器登录态与代理，重新开启本地授权回调并提取 RT/验模型';
      bReauth.onclick=()=>reopenSession(s.session_id,'reauth');
      ops.appendChild(bReauth);

      if(s.browser_open){
        const bClose=el('button','sm danger','关闭浏览器');
        bClose.title='仅在你手动点击时关闭该谷歌浏览器窗口并清理临时缓存';
        bClose.onclick=()=>cancelSession(s.session_id);
        ops.appendChild(bClose);
      }
      card.appendChild(ops);
    }
    grid.appendChild(card);
  }
}

async function setSessionAccountRole(s,role){
  const isLockedParent=s.account_role==='parent'&&Boolean(s.saved_account_id)&&role!=='parent';
  if(isLockedParent){
    const savedAcct=STATE.accounts.find(x=>x.id===s.saved_account_id);
    const targetEmail=(savedAcct&&savedAcct.email)||s.account_email||'母账号';
    openParentConfirmModal({
      title:'🔒 解锁母账号并修改为子账号 — 二次确认',
      desc:'该账号已入库并标记为「👑 母账号（已锁定防误删）」。将其修改为子账号后将解除锁定保护！',
      email:targetEmail,
      checkLabel:'第 1 步确认：我确认要解除该母账号的锁定保护并改为子账号',
      btnLabel:'确认解锁并改为子账号',
      onConfirm:async()=>{
        await jpost('/session/role',{session_id:s.session_id,account_role:role,confirm_unlock:true});
        toast('已解锁并改为子账号','ok');
        await pollSessions();
        await loadLocalDashboard();
      },
    });
    return;
  }
  try{
    await jpost('/session/role',{session_id:s.session_id,account_role:role,confirm_unlock:false});
    toast(role==='parent'?'已设为「👑 母账号」并将自动锁定防误删':'已设为「🧩 子账号」','ok');
    await pollSessions();
    if(s.saved_account_id)await loadLocalDashboard();
  }catch(e){toast('设置角色失败：'+e.message,'err');}
}

async function openSessionValidation(sessionId){
  try{
    const d=await jpost('/session/open-validation',{session_id:sessionId});
    ensurePoller();
    toast(d.message||'已在原隔离浏览器打开最新 Google 验证页','ok');
    await pollSessions();
    await loadLocalDashboard().catch(()=>{});
  }catch(e){toast('打开验证页失败：'+e.message,'err');}
}

async function unlockAccountValidation(a){
  toast('正在向 Google 获取 '+a.email+' 的最新未过期验证链接…','info');
  const d=await jpost('/api/local/accounts/'+a.id+'/unlock-validation',{});
  toast(d.message||'已在独立隔离浏览器打开最新 Google 验证页','ok');
  if(d.already_unlocked){
    await loadLocalDashboard();
    return;
  }
  ensurePoller();
  await pollSessions();
}

async function reopenSession(sessionId,mode){
  try{
    const d=await jpost('/session/reopen',{session_id:sessionId,mode:mode||'browser'});
    if(mode==='reauth'){
      delete AG_DONE_NOTIFIED[sessionId];
      ensurePoller();
    }
    toast(d.message||(mode==='reauth'?'已重新开启授权并在原浏览器打开':'已重新打开谷歌浏览器'),'ok');
    await pollSessions();
  }catch(e){toast('重新打开失败：'+e.message,'err');}
}

async function autoFillHelper(sessionId,field){
  if(AG_AUTOFILL_BUSY[sessionId])return;
  AG_AUTOFILL_BUSY[sessionId]=field;
  pollSessions().catch(()=>{});
  try{
    const r=await jpost('/session/autofill',{session_id:sessionId,field,press_enter:true});
    toast(r.message||'已自动填充','ok');
  }catch(e){toast('自动填充失败：'+e.message,'err');}
  finally{delete AG_AUTOFILL_BUSY[sessionId];pollSessions().catch(()=>{});}
}
async function toggleAutoPilot(sessionId,enabled){
  try{
    await jpost('/session/autopilot',{session_id:sessionId,enabled:Boolean(enabled)});
    toast(enabled?'已恢复智能托管':'已切换为手动模式','info');
    await pollSessions();
  }catch(e){toast(e.message,'err');}
}
async function advanceStep(sessionId,target){
  try{
    await jpost('/session/step',{session_id:sessionId,target});
    toast(target==='oauth'?'已在隔离浏览器打开 RT 提取授权页':'已在隔离浏览器打开谷歌登录页','ok');
    await pollSessions();
  }catch(e){toast(e.message,'err');}
}
async function cancelSession(sessionId){
  try{
    await jpost('/session/cancel',{session_id:sessionId});
    toast('已取消窗口并清理进程与缓存','info');
    await pollSessions();
  }catch(e){toast(e.message,'err');}
}

// ---------- Local Account Pool ----------
function setOAuthFilter(v){
  STATE.filter=v;
  $$('#oauthChips .chip').forEach(c=>c.classList.toggle('active',c.dataset.v===v));
  renderAccounts();
}
async function loadLocalDashboard(){
  const d=await api('/api/local/dashboard');
  STATE.accounts=d.accounts||[];
  STATE.deleted=d.deleted||[];
  STATE.proxy=d.proxy||null;
  if(d.hostname&&$('#localHostName'))$('#localHostName').textContent=d.hostname;
  if(d.chain_proxy!==undefined){
    const ch=d.chain_proxy?('自动链式代理 '+d.chain_proxy):'直连模式';
    if($('#sbChain'))$('#sbChain').textContent='网络路由: '+ch;
    if($('#kProxyChain'))$('#kProxyChain').textContent='本机路由：'+ch;
  }
  if($('#cntOAuth'))$('#cntOAuth').textContent=String(STATE.accounts.length);
  if($('#kOAuth'))$('#kOAuth').textContent=String(STATE.accounts.length);
  const vOk=STATE.accounts.filter(x=>x.status==='valid').length;
  const pCnt=STATE.accounts.filter(x=>x.account_role==='parent'||x.locked).length;
  const hiddenCCnt=STATE.accounts.filter(x=>!(x.account_role==='parent'||x.locked)&&Boolean(x.parent_account_id)).length;
  const unassCnt=STATE.accounts.filter(x=>!(x.account_role==='parent'||x.locked)&&!x.parent_account_id).length;
  const valCnt=STATE.accounts.filter(x=>x.last_health&&x.last_health.liveness_status==='validation_required').length;
  if($('#kOAuthSub'))$('#kOAuthSub').textContent=pCnt+' 👑母号 · '+hiddenCCnt+' 已隐藏子号 · '+unassCnt+' 未分配 · '+vOk+' 有效'+(valCnt>0?(' · '+valCnt+' 🔓需验证'):'');
  const verified=STATE.accounts.filter(x=>x.last_verification);
  if($('#kVerify')){
    if(verified.length){
      const sum=verified.reduce((a,x)=>a+(x.last_verification.usable||0),0);
      const tot=verified.reduce((a,x)=>a+(x.last_verification.tested||0),0);
      $('#kVerify').textContent=sum+'/'+tot;
    }else $('#kVerify').textContent='未验证';
  }
  if(d.platform_stats&&$('#cntPlatformActive')){
    $('#cntPlatformActive').textContent=(d.platform_stats.active||0)+'/'+(d.platform_stats.target_active_slots||3);
  }
  if(d.family_summary&&$('#cntFamilyBadge')){
    const fs=d.family_summary;
    if(fs.unread_alerts>0){
      $('#cntFamilyBadge').textContent='🔔'+fs.unread_alerts;
    }else{
      $('#cntFamilyBadge').textContent=String(fs.total_parents||0);
    }
  }
  if(STATE.proxy)renderProxySummary(STATE.proxy);
  if(d.oauth_client)renderOAuthClientStatus(d.oauth_client);
  STATE.supplier=d.supplier||null;
  renderSupplierBar(STATE.supplier);
  renderAccounts();
  if(STATE.accounts.some(x=>x.supplier_listing&&x.supplier_listing.status==='listing')){
    clearTimeout(window.__supPollTmr);
    window.__supPollTmr=setTimeout(()=>loadLocalDashboard(),2500);
  }
}

function renderOAuthClientStatus(oc){
  const b=$('#oauthClientBadge');
  const det=$('#oauthClientDetails');
  if(!oc)return;
  if(oc.client_id&&$('#agOAuthCid')&&!$('#agOAuthCid').value)$('#agOAuthCid').value=oc.client_id;
  if(b){
    if(oc.configured){
      b.className='b valid';
      b.textContent='✓ 已配置 ('+(oc.source==='env'?'环境变量':'DPAPI加密')+' · '+oc.client_secret_preview+')';
    }else{
      b.className='b warn';
      b.textContent='⚠ 需填写 Client ID/Secret';
    }
  }
  if(det&&!oc.configured)det.open=true;
}

async function saveOAuthClientConfig(){
  const cid=($('#agOAuthCid')?.value||'').trim();
  const csec=($('#agOAuthSec')?.value||'').trim();
  const b=$('#btnSaveOAuthClient');b.disabled=true;b.textContent='保存中…';
  try{
    const d=await jpost('/api/local/settings/oauth-client',{client_id:cid,client_secret:csec});
    if(!d.ok)throw new Error(d.error||'保存失败');
    if($('#agOAuthSec'))$('#agOAuthSec').value='';
    renderOAuthClientStatus(d.oauth_client);
    const det=$('#oauthClientDetails');if(det)det.open=false;
    toast('OAuth 客户端配置已通过 DPAPI 加密保存','ok');
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='保存配置';
}

const EXPANDED_PARENTS=new Set();

function toggleParentChildrenDrawer(parentId){
  if(EXPANDED_PARENTS.has(parentId))EXPANDED_PARENTS.delete(parentId);
  else EXPANDED_PARENTS.add(parentId);
  renderAccounts();
}

function renderAccounts(){
  const tiers=new Set(), dates=new Set();
  for(const a of STATE.accounts){
    if(a.tier_tag)tiers.add(a.tier_tag);
    if(a.created_at)dates.add(String(a.created_at).slice(0,10));
  }
  const fT=$('#fTier'), fD=$('#fDate');
  if(fT&&fD){
    const kT=fT.value, kD=fD.value;
    fT.innerHTML='<option value="">会员全部</option>';
    [...tiers].sort().forEach(t=>{const o=el('option',null,t);o.value=t;fT.appendChild(o);});
    fT.value=[...tiers].includes(kT)?kT:'';
    fD.innerHTML='<option value="">日期全部</option>';
    [...dates].sort().reverse().forEach(dt=>{const o=el('option',null,dt);o.value=dt;fD.appendChild(o);});
    fD.value=[...dates].includes(kD)?kD:'';
  }
  const q=($('#qOAuth')?.value||'').trim().toLowerCase();
  const ft=fT?.value||'', fd=fD?.value||'';

  const isParentAcct=a=>(a.account_role==='parent'||Boolean(a.locked));
  const matchesFilters=(a)=>{
    if(ft&&(a.tier_tag||'')!==ft)return false;
    if(fd&&String(a.created_at||'').slice(0,10)!==fd)return false;
    if(q&&!`${a.email} ${a.proxy_ip||''} ${a.note||''} ${a.tier_tag||''} ${a.account_role||''} ${a.parent_email||''}`.toLowerCase().includes(q))return false;
    return true;
  };

  const childrenByParent=new Map();
  for(const a of STATE.accounts){
    if(!isParentAcct(a)&&a.parent_account_id){
      if(!childrenByParent.has(a.parent_account_id))childrenByParent.set(a.parent_account_id,[]);
      childrenByParent.get(a.parent_account_id).push(a);
    }
  }

  const rowsToRender=[];
  const hierarchicalMode=(STATE.filter==='ALL'||STATE.filter==='parent');
  if(hierarchicalMode){
    const parents=[];
    const unassigned=[];
    for(const a of STATE.accounts){
      if(isParentAcct(a)){
        const kids=childrenByParent.get(a.id)||[];
        const matchedKids=q||ft||fd?kids.filter(matchesFilters):kids;
        if(matchesFilters(a)||matchedKids.length>0){
          parents.push({account:a,kids,matchedKids});
        }
      }else if(STATE.filter==='ALL'&&!a.parent_account_id){
        if(matchesFilters(a))unassigned.push(a);
      }
    }
    for(const p of parents){
      rowsToRender.push({account:p.account,isNestedChild:false,kids:p.kids});
      const autoExpandForSearch=Boolean((q||ft||fd)&&p.matchedKids.length>0&&!matchesFilters(p.account));
      if(EXPANDED_PARENTS.has(p.account.id)||autoExpandForSearch){
        const showKids=(q||ft||fd)&&!matchesFilters(p.account)?p.matchedKids:p.kids;
        for(const kid of showKids){
          rowsToRender.push({account:kid,isNestedChild:true,kids:[]});
        }
      }
    }
    for(const u of unassigned){
      rowsToRender.push({account:u,isNestedChild:false,kids:[]});
    }
  }else{
    for(const a of STATE.accounts){
      if(STATE.filter==='unassigned'&&(isParentAcct(a)||Boolean(a.parent_account_id)))continue;
      if(STATE.filter==='child'&&(a.account_role!=='child'&&!a.parent_account_id))continue;
      if(STATE.filter==='need_val'&&!(a.last_health&&a.last_health.liveness_status==='validation_required'))continue;
      if(STATE.filter==='valid'&&a.status!=='valid')continue;
      if(STATE.filter==='bad'&&a.status==='valid')continue;
      if(!matchesFilters(a))continue;
      rowsToRender.push({account:a,isNestedChild:false,kids:childrenByParent.get(a.id)||[]});
    }
  }

  const box=$('#oauthContainer');box.innerHTML='';
  if(!rowsToRender.length){
    box.appendChild(el('div','empty',STATE.accounts.length?'没有匹配的账号（提示：已收纳隐藏的子账号可点击母账号的「📂 子账号」展开或用搜索框查找）':'本地账号库暂无账号，切换到左侧「多线程授权台」即可开始提取'));
  }else{
    const wrap=el('div','tbl-wrap');
    const tbl=el('table');
    tbl.innerHTML='<thead><tr><th>邮箱 / 角色 / 备注</th><th>四维存活</th><th>5H 额度 & 刷新倒计时</th><th>Claude / Gemini</th><th>出口 IP</th><th>RT 预览</th><th>模型</th><th style="text-align:right">操作</th></tr></thead>';
    const tb=el('tbody');
    const stMap={valid:'RT 有效',revoked:'已失效',error:'异常',disabled:'已停用'};
    const liveCls={alive:'valid',banned:'revoked',kicked_from_family:'revoked',revoked:'revoked',validation_required:'cooldown',exhausted_5h:'cooldown',exhausted_weekly:'revoked',network_error:''};
    for(const item of rowsToRender){
      const a=item.account;
      const isParent=isParentAcct(a);
      const isNested=item.isNestedChild;
      const kids=item.kids||[];
      const tr=el('tr',isParent?'row-parent':(isNested?'row-child-nested':''));
      const tdEm=el('td');
      const roleBadges=isParent
        ?'<span class="b parent">👑 母账号</span><span class="b lock">🔒 已锁定</span>'
        :(a.account_role==='child'?'<span class="b child">🧩 子账号</span>':'<span class="b" style="opacity:.75">未分配</span>');
      const branchHtml=isNested?'<span class="tree-branch">└─</span>':'';
      const parentRefHtml=(!isNested&&a.parent_account_id&&a.parent_email)
        ?'<span class="b parent" style="font-size:10.5px;padding:1px 6px" title="当前已收纳隐藏在该母账号下">归属: '+escHtml(a.parent_email)+'</span>'
        :'';
      const noteHtml=a.note
        ?'<span class="hint" style="cursor:pointer;text-decoration:underline dotted" data-edit-note="1" title="点击修改备注">📝 '+escHtml(a.note)+'</span>'
        :'<span class="hint" style="cursor:pointer;opacity:.65" data-edit-note="1" title="点击添加备注">未备注</span>';
      let supBadgeHtml='';
      if(!isParent&&(a.account_role==='child'||a.supplier_listing)){
        const sl=a.supplier_listing;
        if(sl&&sl.status==='listed'){
          const tip='已上架至 '+(sl.platform||'web.agentdata.vip')+(sl.remote_account_id?' · ID: '+sl.remote_account_id:'')+(sl.remote_tier_id?' · 档位: '+sl.remote_tier_id:'')+(sl.remote_status?' · 状态: '+sl.remote_status:'')+(sl.warnings&&sl.warnings.length?' · 提示: '+sl.warnings.join('; '):'');
          supBadgeHtml='<span class="b valid" title="'+escHtml(tip)+'">🚀 已上架'+(sl.remote_tier_id?(' · '+escHtml(sl.remote_tier_id.replace('g1-','').replace('-tier',''))):'')+'</span>';
        }else if(sl&&sl.status==='listing'){
          supBadgeHtml='<span class="b cooldown">⏳ 自动上架中…</span>';
        }else if(sl&&sl.status==='failed'){
          supBadgeHtml='<span class="b revoked" title="'+escHtml(sl.last_error||'上架失败')+'">⚠ 上架失败</span>';
        }else if(a.account_role==='child'){
          supBadgeHtml='<span class="b" style="opacity:.65">未上架</span>';
        }
      }
      tdEm.innerHTML='<div>'+branchHtml+escHtml(a.email)+'</div><div class="actions" style="margin-top:3px">'+
        roleBadges+
        supBadgeHtml+
        parentRefHtml+
        '<span class="b '+(a.tier_tag?'valid':'')+'" style="cursor:pointer" data-edit-tier="1">'+escHtml(a.tier_tag||'未标档位')+'</span>'+
        noteHtml+'</div>';
      const tierEl=tdEm.querySelector('[data-edit-tier]');
      if(tierEl)tierEl.onclick=()=>editAccountField(a,'tier_tag','会员标签（pro / ultra5x / ultra20x）');
      const noteEl=tdEm.querySelector('[data-edit-note]');
      if(noteEl)noteEl.onclick=()=>editAccountField(a,'note','账号备注（留空即清除备注）');
      if(isParent&&hierarchicalMode){
        const actRow=tdEm.querySelector('.actions');
        const isOpen=EXPANDED_PARENTS.has(a.id);
        const drw=el('button','drawer-toggle'+(isOpen?' open':''), (isOpen?'📂 已展开 ':'📁 已隐藏 ')+kids.length+' 个子号 '+(isOpen?'▾':'▸'));
        drw.title=kids.length?'点击展开或隐藏收纳在该母账号下的全部子账号':'当前未拉入子账号，可点击右侧「➕ 拉入子号」收纳';
        drw.onclick=(ev)=>{ev.stopPropagation();if(kids.length===0){openAssignChildModal(a);}else{toggleParentChildrenDrawer(a.id);}};
        if(actRow)actRow.appendChild(drw);
      }
      tr.appendChild(tdEm);

      const h=a.last_health;
      const tdLive=el('td');
      if(h&&h.liveness_status){
        const lb=el('span','b '+(liveCls[h.liveness_status]||''),h.liveness_label||h.liveness_status);
        if(h.liveness_detail)lb.title=h.liveness_detail;
        tdLive.appendChild(lb);
        if(h.liveness_status==='validation_required'){
          const ub=el('button','sm gold','🔓 隔离解锁');
          ub.style.marginLeft='5px';ub.style.padding='2px 7px';ub.style.fontSize='11px';
          ub.title='实时刷新未过期验证链接，在原隔离谷歌浏览器打开并自动检测激活';
          ub.onclick=async()=>{ub.disabled=true;try{await unlockAccountValidation(a);}catch(e){toast(e.message,'err');}ub.disabled=false;};
          tdLive.appendChild(ub);
        }else if(h.validation_url&&/^https:\/\//i.test(h.validation_url)){
          const lk=el('a','hint',' 去验证↗');lk.href=h.validation_url;lk.target='_blank';lk.rel='noopener noreferrer';lk.style.color='#7dd3fc';
          tdLive.appendChild(lk);
        }
        if(h.is_paid_family_active===false&&!h.paid_tier){
          const ftNote=el('div','hint','未绑付费/家庭组 (白号更易触发验证锁)');
          ftNote.style.fontSize='10.5px';ftNote.style.marginTop='2px';
          tdLive.appendChild(ftNote);
        }
      }else{
        tdLive.appendChild(el('span','b '+a.status,stMap[a.status]||a.status));
      }
      tr.appendChild(tdLive);

      const td5h=el('td','mono');
      if(h&&(h.quota_5h_pct!=null||h.quota_5h_remain_min!=null)){
        const pct=h.quota_5h_pct!=null?Number(h.quota_5h_pct).toFixed(0)+'%':'-';
        const cd=h.quota_5h_remain_min!=null?('⏱ 剩 '+fmtRemainMin(h.quota_5h_remain_min)):'';
        td5h.innerHTML='<div><b>'+escHtml(pct)+'</b> '+(h.quota_weekly_pct!=null?('<span class="hint">周 '+Number(h.quota_weekly_pct).toFixed(0)+'%</span>'):'')+'</div>'+
          (cd?'<div class="hint" style="color:'+(h.quota_5h_remain_min<=15?'#fbbf24':'#7dd3fc')+'">'+escHtml(cd)+'</div>':'');
      }else td5h.textContent='-';
      tr.appendChild(td5h);

      const tdGrp=el('td','mono');
      if(h&&(h.claude_pct!=null||h.gemini_pro_pct!=null||h.gemini_flash_pct!=null)){
        const bits=[];
        if(h.claude_pct!=null)bits.push('C:'+Math.round(h.claude_pct)+'%');
        if(h.gemini_pro_pct!=null)bits.push('G:'+Math.round(h.gemini_pro_pct)+'%');
        if(h.gemini_flash_pct!=null)bits.push('F:'+Math.round(h.gemini_flash_pct)+'%');
        tdGrp.textContent=bits.join(' · ');
      }else tdGrp.textContent='-';
      tr.appendChild(tdGrp);

      const tdIp=el('td','mono');
      if(a.proxy_ip){
        const b=el('span','ip-badge','🌐 '+a.proxy_ip);
        b.style.cursor='pointer';
        b.title=(a.proxy_region?(a.proxy_region+' · '):'')+'点击提取该 IP 完整代理格式（可复制给别人用）';
        b.onclick=()=>inspectAccountProxyFormat(a);
        tdIp.appendChild(b);
      }else tdIp.textContent='-';
      tr.appendChild(tdIp);

      tr.appendChild(el('td','mono',a.rt_preview));

      const tdMv=el('td','mono');
      if(a.last_verification){
        const mv=a.last_verification;
        const mBtn=el('span','b '+(mv.usable>0?'valid':'revoked'),mv.usable+'/'+mv.tested);
        mBtn.style.cursor='pointer';mBtn.title='点击查看验证历史';mBtn.onclick=()=>showHistory(a);
        tdMv.appendChild(mBtn);
      }else tdMv.textContent='-';
      tr.appendChild(tdMv);

      const tdOp=el('td');tdOp.style.textAlign='right';
      const ops=el('div','actions');ops.style.justifyContent='flex-end';
      const mk=(l,fn,cls,ttl)=>{const b=el('button','sm'+(cls?' '+cls:''),l);if(ttl)b.title=ttl;b.onclick=async()=>{b.disabled=true;try{await fn();}catch(e){toast(e.message,'err');}b.disabled=false;};return b;};
      ops.appendChild(mk('🌐 打开谷歌',()=>openAccountGoogleWindow(a,'account'),'primary','直接打开该账号专属隔离谷歌窗口（独立代理与缓存；登录一次后永久记住登录态）'));
      if(isParent){
        ops.appendChild(mk('➕ 拉入子号',()=>openAssignChildModal(a),'gold','从还没备注的未分配账号中挑选设为子账号并收纳隐藏到该母号下方'));
        ops.appendChild(mk('🔒 转子号',()=>changeAccountRole(a,'child'),'soft'));
      }else if(a.parent_account_id){
        const sl=a.supplier_listing;
        const supLbl=(sl&&sl.status==='failed')?'🔄 重试上架':((sl&&sl.status==='listed')?'🔄 同步上架':'🚀 上架');
        ops.appendChild(mk(supLbl,()=>listSingleAccountToSupplier(a),(sl&&sl.status==='failed')?'gold':'soft','调用跑付平台 API 上架/刷新该子账号'));
        ops.appendChild(mk('📤 移出',()=>detachChildFromParent(a),'soft','从母账号下方移出，重新显示回主账号列表'));
      }else{
        if(a.account_role==='child'){
          const sl=a.supplier_listing;
          const supLbl=(sl&&sl.status==='failed')?'🔄 重试上架':((sl&&sl.status==='listed')?'🔄 同步上架':'🚀 上架');
          ops.appendChild(mk(supLbl,()=>listSingleAccountToSupplier(a),(sl&&sl.status==='failed')?'gold':'soft','调用跑付平台 API 上架/刷新该子账号'));
        }
        ops.appendChild(mk('👑 设母号',()=>changeAccountRole(a,'parent'),'gold'));
        if(a.account_role!=='child'){
          ops.appendChild(mk('🧩 设子号',()=>changeAccountRole(a,'child'),'soft'));
        }
      }
      ops.appendChild(mk('体检',()=>healthCheckOne(a),'soft'));
      ops.appendChild(mk('RT/AT',()=>revealToken(a),'gold'));
      ops.appendChild(mk('验29模型',()=>verifyModels(a),'soft'));
      ops.appendChild(mk(isParent?'🔒 移除母号':'移除',()=>deleteAccount(a),'danger'));
      tdOp.appendChild(ops);tr.appendChild(tdOp);
      tb.appendChild(tr);
    }
    tbl.appendChild(tb);wrap.appendChild(tbl);box.appendChild(wrap);
  }

  if(STATE.deleted.length){
    const dh=el('div','card');dh.style.marginTop='12px';
    dh.innerHTML='<div class="card-hd"><h2 style="font-size:12.5px">已移除账号归档（RT 与本地进程已彻底清除）<span class="subtag">'+STATE.deleted.length+' 条</span></h2></div>';
    for(const a of STATE.deleted.slice(0,20)){
      const wasParent=a.account_role==='parent'||Boolean(a.locked);
      const row=el('div','actions');row.style.cssText='justify-content:space-between;padding:6px 0;border-top:1px solid var(--line)';
      row.appendChild(el('span','hint',(wasParent?'👑 [原母账号] ':'')+a.email+(a.proxy_ip?(' · 🇺🇸 '+a.proxy_ip):'')+' · 移除于 '+fmtTime(a.deleted_at)));
      const pb=el('button','sm danger',wasParent?'🔒 二次确认清除':'彻底清除记录');
      pb.onclick=()=>purgeArchivedAccount(a);
      row.appendChild(pb);
      dh.appendChild(row);
    }
    box.appendChild(dh);
  }
}

const AC_SELECTED_IDS=new Set();

function openAssignChildModal(parentAcct){
  AC_SELECTED_IDS.clear();
  if($('#acParentId'))$('#acParentId').value=parentAcct.id;
  if($('#acTitle'))$('#acTitle').textContent='👑 母账号拉入并隐藏子账号 · '+parentAcct.email;
  const curKids=STATE.accounts.filter(x=>x.parent_account_id===parentAcct.id).length;
  if($('#acParentInfo'))$('#acParentInfo').textContent='目标母账号：'+parentAcct.email+'（当前已收纳隐藏 '+curKids+' 个子账号）。请勾选要设为子账号并隐藏归属到该母号下的账号：';
  if($('#acSearch'))$('#acSearch').value='';
  if($('#acOnlyUnnoted'))$('#acOnlyUnnoted').checked=true;
  if($('#acSelectAll'))$('#acSelectAll').checked=false;
  renderAssignChildCandidates();
  openModal('#assignChildModal');
}

function getAssignChildCandidates(){
  const pid=$('#acParentId')?.value||'';
  const onlyUnnoted=$('#acOnlyUnnoted')?$('#acOnlyUnnoted').checked:true;
  const q=($('#acSearch')?.value||'').trim().toLowerCase();
  return STATE.accounts.filter(a=>{
    if(a.id===pid)return false;
    if(a.account_role==='parent'||a.locked)return false;
    if(a.parent_account_id)return false;
    if(onlyUnnoted&&String(a.note||'').trim()!=='')return false;
    if(q&&!`${a.email} ${a.proxy_ip||''} ${a.note||''} ${a.tier_tag||''}`.toLowerCase().includes(q))return false;
    return true;
  });
}

function syncAssignChildSubmitBtn(){
  const btn=$('#btnAcSubmit');
  if(!btn)return;
  const n=AC_SELECTED_IDS.size;
  btn.textContent='✓ 设为子账号并收纳隐藏（已选 '+n+' 个）';
  btn.disabled=(n===0);
}

function toggleSelectAllAssignCandidates(checked){
  const list=getAssignChildCandidates();
  for(const a of list){
    if(checked)AC_SELECTED_IDS.add(a.id);
    else AC_SELECTED_IDS.delete(a.id);
  }
  renderAssignChildCandidates();
}

function renderAssignChildCandidates(){
  const box=$('#acList');
  if(!box)return;
  const list=getAssignChildCandidates();
  const visibleIds=new Set(list.map(x=>x.id));
  for(const id of [...AC_SELECTED_IDS]){if(!visibleIds.has(id))AC_SELECTED_IDS.delete(id);}
  box.innerHTML='';
  if(!list.length){
    const onlyUnnoted=$('#acOnlyUnnoted')?$('#acOnlyUnnoted').checked:true;
    box.innerHTML='<div class="hint" style="padding:18px;text-align:center">'+(onlyUnnoted
      ?'当前没有「还没备注的未分配账号」（如果目标账号已经写过备注，可取消勾选上方「仅显示还没备注的未分配账号」）'
      :'当前没有可拉入的未分配账号（所有非母账号都已归属到对应母号下）')+'</div>';
    if($('#acSelectAll'))$('#acSelectAll').checked=false;
    syncAssignChildSubmitBtn();
    return;
  }
  for(const a of list){
    const checked=AC_SELECTED_IDS.has(a.id);
    const row=el('label','assign-item'+(checked?' checked':''));
    const left=el('div','actions');left.style.gap='8px';
    const cb=el('input');cb.type='checkbox';cb.checked=checked;
    cb.onchange=()=>{
      if(cb.checked)AC_SELECTED_IDS.add(a.id);
      else AC_SELECTED_IDS.delete(a.id);
      row.classList.toggle('checked',cb.checked);
      if($('#acSelectAll'))$('#acSelectAll').checked=(list.length>0&&list.every(x=>AC_SELECTED_IDS.has(x.id)));
      syncAssignChildSubmitBtn();
    };
    const info=el('div');
    const roleTag=a.account_role==='child'?'<span class="b child">🧩 子账号</span>':'<span class="b" style="opacity:.75">未分配</span>';
    const noteTag=a.note?('<span class="hint">📝 '+escHtml(a.note)+'</span>'):'<span class="b valid" style="font-size:10px;padding:1px 5px">未备注</span>';
    info.innerHTML='<div class="mono" style="font-size:12.5px">'+escHtml(a.email)+'</div>'+
      '<div class="actions" style="margin-top:3px">'+roleTag+noteTag+
      (a.tier_tag?('<span class="b">'+escHtml(a.tier_tag)+'</span>'):'')+
      (a.proxy_ip?('<span class="ip-badge">🌐 '+escHtml(a.proxy_ip)+'</span>'):'')+'</div>';
    left.appendChild(cb);left.appendChild(info);
    const right=el('span','mono hint',a.rt_preview||'');
    row.appendChild(left);row.appendChild(right);
    box.appendChild(row);
  }
  if($('#acSelectAll'))$('#acSelectAll').checked=(list.length>0&&list.every(x=>AC_SELECTED_IDS.has(x.id)));
  syncAssignChildSubmitBtn();
}

async function submitAssignChildrenToParent(){
  const pid=$('#acParentId')?.value||'';
  const ids=[...AC_SELECTED_IDS];
  if(!pid||!ids.length)return;
  const onlyUnnoted=$('#acOnlyUnnoted')?$('#acOnlyUnnoted').checked:false;
  const btn=$('#btnAcSubmit');
  btn.disabled=true;btn.textContent='收纳隐藏中…';
  try{
    const d=await jpost('/api/local/accounts/'+pid+'/assign-children',{child_ids:ids,only_unnoted:onlyUnnoted});
    if(!d.ok)throw new Error(d.error||'拉入失败');
    closeModal('#assignChildModal');
    const autoTxt=d.auto_listing?(' · 🚀 已触发自动上架 '+d.listing_count+' 个子号到跑付平台！'):'';
    toast('✓ 已将 '+(d.count||ids.length)+' 个账号设为子账号并收纳隐藏到该母账号下'+autoTxt,'ok');
    await loadLocalDashboard();
  }catch(e){
    toast(e.message,'err');
    syncAssignChildSubmitBtn();
  }
}

async function detachChildFromParent(a){
  if(!confirm('将子账号「'+a.email+'」从母账号下方移出，重新显示回主账号列表？'))return;
  await jpost('/api/local/accounts/'+a.id+'/detach-parent',{clear_role:false});
  toast('已将 '+a.email+' 移出母号归属并重新显示在主列表','ok');
  await loadLocalDashboard();
}

async function openAccountGoogleWindow(a,target){
  const d=await jpost('/api/local/accounts/'+a.id+'/open-browser',{target:target||'account'});
  if(!d.ok)throw new Error(d.error||'打开隔离谷歌窗口失败');
  toast(d.message||('已打开 '+a.email+' 的专属隔离谷歌窗口'),'ok');
  await pollSessions();
}

function openShareIPTab(){
  switchTab('proxy');
  setTimeout(()=>{
    const elCard=$('#btnExtractShareIPs');
    if(elCard)elCard.scrollIntoView({behavior:'smooth',block:'center'});
  },80);
}

let SHARE_IP_ITEMS=[];
let SHARE_IP_FMT='colon';

function formatExportedProxyLine(it,fmt){
  if(!it)return '';
  switch(fmt){
    case 'http': return it.format_http||it.format_socks5||it.format_colon||'';
    case 'socks5': return it.format_socks5||it.format_http||it.format_colon||'';
    case 'userhost': return it.format_user_host||it.format_colon||'';
    case 'meta': return it.format_line_meta||it.format_colon||'';
    default: return it.format_colon||'';
  }
}

function setShareIPFormat(fmt){
  SHARE_IP_FMT=fmt||'colon';
  document.querySelectorAll('#extIpFmtChips .chip').forEach(c=>c.classList.toggle('active',c.dataset.fmt===SHARE_IP_FMT));
  renderExtractedIPs();
}

function clearExtractedIPs(){
  SHARE_IP_ITEMS=[];
  if($('#extIpResultWrap'))$('#extIpResultWrap').style.display='none';
  if($('#extIpOutputText'))$('#extIpOutputText').value='';
  if($('#extIpDetailList'))$('#extIpDetailList').innerHTML='';
}

function renderExtractedIPs(){
  const wrap=$('#extIpResultWrap');
  const ta=$('#extIpOutputText');
  const detail=$('#extIpDetailList');
  if(!wrap||!ta||!detail)return;
  if(!SHARE_IP_ITEMS.length){wrap.style.display='none';return;}
  wrap.style.display='block';
  const lines=SHARE_IP_ITEMS.map(it=>formatExportedProxyLine(it,SHARE_IP_FMT)).filter(Boolean);
  ta.value=lines.join('\n');
  ta.rows=Math.min(10,Math.max(2,lines.length+1));
  detail.innerHTML='';
  for(const it of SHARE_IP_ITEMS){
    const row=el('div','actions');
    row.style.cssText='justify-content:space-between;padding:6px 8px;border:1px solid var(--line);border-radius:7px;margin-top:6px;background:#0c1424;flex-wrap:wrap';
    const left=el('div','mono');left.style.fontSize='11.5px';
    const curVal=formatExportedProxyLine(it,SHARE_IP_FMT);
    left.innerHTML='<span class="ip-badge">'+(it.country_code==='US'?'🇺🇸 ':'🌐 ')+escHtml(it.exit_ip||it.host)+'</span> '+
      '<span style="color:#e2e8f0">'+escHtml(curVal)+'</span>'+
      '<div class="hint" style="margin-top:3px">'+escHtml([it.region||it.country_code,it.org,it.slot?('槽位 '+it.slot):'',it.latency_ms?(it.latency_ms+'ms'):''].filter(Boolean).join(' · '))+'</div>';
    const right=el('div','actions');
    const cpCur=el('button','sm gold','复制当前格式');
    cpCur.onclick=()=>copyText(curVal,'已复制代理 IP');
    const cpAll=el('button','sm soft','全部格式');
    cpAll.onclick=()=>showProxyFormatModal('代理 IP 全部格式 · '+(it.exit_ip||it.host),it);
    right.appendChild(cpCur);right.appendChild(cpAll);
    row.appendChild(left);row.appendChild(right);
    detail.appendChild(row);
  }
}

function copyAllExtractedIPs(){
  const txt=($('#extIpOutputText')?.value||'').trim();
  if(!txt){toast('请先提取可用 IP','err');return;}
  copyText(txt,'已复制 '+SHARE_IP_ITEMS.length+' 条代理 IP（可直接发给别人使用）');
}

async function extractShareableIPs(){
  const cnt=Math.min(20,Math.max(1,parseInt($('#extIpCount')?.value||'1',10)||1));
  const recip=($('#extIpRecipient')?.value||'').trim();
  const recordDedup=$('#extIpRecordDedup')?$('#extIpRecordDedup').checked:true;
  const b=$('#btnExtractShareIPs');
  if(b){b.disabled=true;b.textContent='正在探活并提取 '+cnt+' 条可用 IP…';}
  try{
    const d=await jpost('/api/local/proxy/extract',{count:cnt,record_usage:recordDedup,recipient:recip});
    if(!d.ok)throw new Error(d.error||'提取失败');
    SHARE_IP_ITEMS=d.items||[];
    renderExtractedIPs();
    const warn=(d.errors&&d.errors.length)?('（部分失败：'+d.errors[0]+'）'):'';
    toast('✓ 成功提取 '+SHARE_IP_ITEMS.length+' 条实时可用去重 IP！直接点复制即可发给别人使用'+warn,'ok');
    await loadProxyConfig();
  }catch(e){toast(e.message,'err');}
  if(b){b.disabled=false;b.textContent='⚡ 立即提取可用 IP';}
}

function showProxyFormatModal(title,it){
  if(!it)return;
  const rows=[
    {lbl:'通用冒号格式（host:port:user:pass · 指纹浏览器/AdsPower/比特最常用）',val:it.format_colon,id:'pfColon'},
    {lbl:'HTTP 代理 URL（http://user:pass@host:port · 插件/代码通用）',val:it.format_http,id:'pfHttp'},
    {lbl:'SOCKS5 代理 URL（socks5://user:pass@host:port · agy.bykey.ai / 小火箭）',val:it.format_socks5,id:'pfSocks5'},
    {lbl:'账密简写格式（user:pass@host:port）',val:it.format_user_host,id:'pfUserHost'},
  ].filter(r=>r.val);
  let html='<div class="hint" style="margin-bottom:10px">真实出口 IP：<b class="mono" style="color:#7dd3fc">'+escHtml(it.exit_ip||it.host)+'</b>'+
    (it.region?(' · '+escHtml(it.region)):'')+(it.org?(' · '+escHtml(it.org)):'')+(it.slot?(' · 槽位 '+escHtml(it.slot)):'')+
    '</div>';
  for(const r of rows){
    html+='<div class="field" style="margin-bottom:8px"><label>'+escHtml(r.lbl)+'</label>'+
      '<div class="actions"><input id="'+r.id+'" class="mono" readonly value="'+escHtml(r.val)+'" style="flex:1">'+
      '<button class="sm gold" data-cp-id="'+r.id+'">复制</button></div></div>';
  }
  showResultModal(title,html);
  rows.forEach(r=>{
    const btn=document.querySelector('[data-cp-id="'+r.id+'"]');
    if(btn)btn.onclick=()=>copyText(r.val,'已复制：'+r.lbl.split('（')[0]);
  });
}

async function inspectAccountProxyFormat(a){
  try{
    const d=await jpost('/api/local/proxy/resolve-record',{account_id:a.id,exit_ip:a.proxy_ip||''});
    if(!d.ok)throw new Error(d.error||'无法还原该账号代理格式');
    showProxyFormatModal('账号专属 IP 代理格式 · '+a.email,d.item);
  }catch(e){
    toast(e.message,'err');
  }
}

async function resolveLedgerProxyFormat(r){
  try{
    const d=await jpost('/api/local/proxy/resolve-record',{exit_ip:r.exit_ip||'',proxy_slot:r.proxy_slot||''});
    if(!d.ok)throw new Error(d.error||'无法还原该 IP 代理格式');
    showProxyFormatModal('代理 IP 外发格式 · '+(r.exit_ip||r.proxy_slot),d.item);
  }catch(e){
    toast(e.message,'err');
  }
}

async function editAccountField(a,field,title){
  const nv=prompt('修改「'+a.email+'」'+title+'：',a[field]||'');
  if(nv===null)return;
  await jreq('/api/local/accounts/'+a.id,'PUT',{[field]:nv.trim()});
  toast('已更新','ok');await loadLocalDashboard();
}
async function refreshOne(a){
  const r=await jpost('/api/local/accounts/'+a.id+'/refresh',{});
  toast(a.email+' RT 有效（AT '+r.expires_in+'s）','ok');
  await loadLocalDashboard();
}
async function revealToken(a){
  const d=await jpost('/api/local/accounts/'+a.id+'/token',{});
  if(!d.ok)throw new Error(d.error||'换发失败');
  const html='<div class="hint" style="margin-bottom:8px">账号：<b>'+escHtml(a.email)+'</b>'+(a.proxy_ip?(' · 🇺🇸 '+escHtml(a.proxy_ip)):'')+'</div>'+
    '<div class="field"><label>Refresh Token (RT)</label><input id="modalRtVal" class="mono" readonly value="'+escHtml(d.refresh_token||'')+'"></div>'+
    '<div class="field"><label>Access Token (AT · 有效期 '+(d.expires_in||3600)+'s)</label><input id="modalAtVal" class="mono" readonly value="'+escHtml(d.access_token||'')+'"></div>'+
    '<div class="actions"><button id="btnCopyRtModal" class="primary sm">复制 RT</button>'+
    '<button id="btnCopyAtModal" class="soft sm">复制 AT</button></div>';
  showResultModal('RT / AT 凭据 · '+a.email,html);
  const bRt=$('#btnCopyRtModal');if(bRt)bRt.onclick=()=>copyText(d.refresh_token||'','RT 已复制');
  const bAt=$('#btnCopyAtModal');if(bAt)bAt.onclick=()=>copyText(d.access_token||'','AT 已复制');
}
async function verifyModels(a){
  toast('正在本机串行检测全部 29 个模型（约 25-40 秒）…');
  const d=await jpost('/api/local/accounts/'+a.id+'/models',{mode:'full'});
  if(!d.ok)throw new Error(d.error||'验证失败');
  toast('验证完成：'+d.usable+'/'+d.tested+' 可用','ok');
  showResultModal('29 模型验证结果 · '+a.email,renderVerificationResult(d));
  await loadLocalDashboard();
}
async function showHistory(a){
  const d=await jpost('/api/local/accounts/'+a.id+'/history',{});
  const rows=(d.history||[]).slice().reverse();
  if(!rows.length){showResultModal('验证历史 · '+a.email,'<div class="hint">暂无验证记录</div>');return;}
  let h='';
  rows.forEach((r,i)=>{
    h+='<details style="border:1px solid var(--line);border-radius:8px;margin-bottom:8px;padding:8px 10px" '+(i===0?'open':'')+'>'+
      '<summary style="cursor:pointer;font-size:12px"><b>#'+(rows.length-i)+'</b> · '+escHtml(fmtTime(r.at))+' · <span style="color:#4ade80">'+(r.usable||0)+'</span>/'+(r.tested||0)+' 可用'+(r.fast_mode?' (极速探活)':'')+'</summary>'+
      '<div style="margin-top:8px">'+renderVerificationResult(Object.assign({ok:true},r))+'</div></details>';
  });
  showResultModal('验证历史 · '+a.email,h);
}
let PC_ON_CONFIRM=null;
function openParentConfirmModal(opts){
  const expected=String(opts.email||'').trim();
  $('#pcTitle').textContent=opts.title||'🔒 母账号已锁定 — 防误删二次确认';
  $('#pcDesc').textContent=opts.desc||'该账号已被设为母账号并自动锁定保护。为防止误删重要母账号，必须完成以下两步确认才能继续！';
  $('#pcTargetEmail').textContent=expected;
  $('#pcCheckLabel').textContent=opts.checkLabel||'第 1 步确认：我已知晓该账号为重要母账号（已锁定防误删），确认解锁并继续操作';
  const chk=$('#pcCheck');
  const inp=$('#pcEmailInput');
  const btn=$('#pcConfirmBtn');
  chk.checked=false;
  inp.value='';
  btn.textContent=opts.btnLabel||'🔒 确认解锁并移除母账号';
  btn.disabled=true;
  PC_ON_CONFIRM=opts.onConfirm||null;
  const sync=()=>{
    const match=expected!==''&&inp.value.trim().toLowerCase()===expected.toLowerCase();
    btn.disabled=!(chk.checked&&match);
  };
  chk.onchange=sync;
  inp.oninput=sync;
  btn.onclick=async()=>{
    if(btn.disabled||!PC_ON_CONFIRM)return;
    btn.disabled=true;
    const prevTxt=btn.textContent;
    btn.textContent='执行中…';
    try{
      await PC_ON_CONFIRM(inp.value.trim());
      closeModal('#parentConfirmModal');
    }catch(e){
      toast(e.message,'err');
      btn.textContent=prevTxt;
      sync();
    }
  };
  openModal('#parentConfirmModal');
  setTimeout(()=>inp.focus(),80);
}

async function changeAccountRole(a,targetRole){
  const isLockedParent=a.account_role==='parent'||Boolean(a.locked);
  if(isLockedParent&&targetRole!=='parent'){
    openParentConfirmModal({
      title:'🔒 解除母账号锁定并改为子账号 — 二次确认',
      desc:'账号「'+a.email+'」当前为已锁定的母账号。将其改为子账号将解除防误删锁定保护！',
      email:a.email,
      checkLabel:'第 1 步确认：我确认要解除此母账号的锁定保护并转为子账号',
      btnLabel:'确认解锁并改为子账号',
      onConfirm:async()=>{
        await jpost('/api/local/accounts/'+a.id+'/role',{account_role:targetRole,confirm_unlock:true});
        toast('已解锁并转为子账号','ok');
        await loadLocalDashboard();
      },
    });
    return;
  }
  const r=await jpost('/api/local/accounts/'+a.id+'/role',{account_role:targetRole,confirm_unlock:false});
  const autoTxt=(targetRole==='child'&&r&&r.auto_listing)?' · 🚀 已自动触发上架跑付平台！':'';
  toast(targetRole==='parent'?'已将 '+a.email+' 设为「👑 母账号」并自动锁定防误删！':'已将 '+a.email+' 设为「🧩 子账号」'+autoTxt,'ok');
  await loadLocalDashboard();
}

function renderSupplierBar(cfg){
  const pill=$('#supStatusPill');
  const hint=$('#supDetailHint');
  if(!pill||!hint)return;
  if(!cfg||!cfg.configured){
    pill.className='b';pill.textContent='未配置 API Key';
    hint.textContent='点击右侧「⚙ 配置跑付 API」填入令牌后，设置子账号将自动上架';
    return;
  }
  const host=(cfg.base_url||'web.agentdata.vip').replace(/^https?:\/\//i,'').split('/')[0];
  if(cfg.enabled&&cfg.auto_list_on_child){
    pill.className='b valid';pill.textContent='🟢 自动上架已开启 · '+(cfg.upstream_method||'oa2');
    hint.textContent='已对接 '+host+'（Key: '+(cfg.api_key_preview||'已加密')+'）· 设子号/拉入子号/登录选子号将自动秒上架';
  }else if(cfg.enabled){
    pill.className='b cooldown';pill.textContent='🟡 已对接（仅手动上架）';
    hint.textContent='已对接 '+host+'，可点子号行「🚀 上架」或「一键补架」';
  }else{
    pill.className='b';pill.textContent='⚪ 自动上架已关闭';
    hint.textContent='已保存 '+host+' 令牌，在「配置跑付 API」中勾选启用即可自动上架';
  }
}

function openSupplierModal(){
  const cfg=STATE.supplier||{};
  if($('#supBaseUrl'))$('#supBaseUrl').value=cfg.base_url||'https://web.agentdata.vip/api/supplier';
  if($('#supApiKey'))$('#supApiKey').value='';
  if($('#supKeyPreview'))$('#supKeyPreview').textContent=cfg.api_key_preview?('已存: '+cfg.api_key_preview):'未配置';
  if($('#supUpstream'))$('#supUpstream').value=cfg.upstream_method||'oa2';
  if($('#supEnabled'))$('#supEnabled').checked=(cfg.configured?Boolean(cfg.enabled):true);
  if($('#supAutoOnChild'))$('#supAutoOnChild').checked=(cfg.configured?Boolean(cfg.auto_list_on_child):true);
  if($('#supOverviewBox'))$('#supOverviewBox').style.display='none';
  openModal('#supplierModal');
}

async function saveSupplierConfigUI(){
  const base_url=($('#supBaseUrl')?.value||'').trim();
  const api_key=($('#supApiKey')?.value||'').trim();
  const upstream_method=$('#supUpstream')?.value||'oa2';
  const enabled=$('#supEnabled')?$('#supEnabled').checked:true;
  const auto_list_on_child=$('#supAutoOnChild')?$('#supAutoOnChild').checked:true;
  const b=$('#btnSupSave');
  if(b){b.disabled=true;b.textContent='保存中…';}
  try{
    const d=await jpost('/api/local/supplier/config',{base_url,api_key,upstream_method,enabled,auto_list_on_child,on_conflict:'update'});
    if(!d.ok)throw new Error(d.error||'保存失败');
    STATE.supplier=d.config;
    renderSupplierBar(d.config);
    if($('#supApiKey'))$('#supApiKey').value='';
    if($('#supKeyPreview'))$('#supKeyPreview').textContent=d.config?.api_key_preview?('已存: '+d.config.api_key_preview):'未配置';
    toast('✓ 跑付平台 API 配置已 DPAPI 加密保存并生效！','ok');
    closeModal('#supplierModal');
  }catch(e){toast(e.message,'err');}
  if(b){b.disabled=false;b.textContent='💾 保存并生效';}
}

async function syncSupplierOverviewUI(fromBar){
  const btn=$(fromBar?'#btnSupSyncBar':'#btnSupTestConn');
  const box=$('#supOverviewBox');
  const oldTxt=btn?btn.textContent:'';
  if(btn){btn.disabled=true;btn.textContent='连接同步中…';}
  try{
    const d=await jpost('/api/local/supplier/overview',{});
    if(!d.ok)throw new Error(d.error||'连接失败');
    toast(d.message||'✓ 跑付平台连通并同步成功','ok');
    if(box){
      const tierStr=d.tiers?Object.entries(d.tiers).map(([k,v])=>k+':'+v).join(' · '):'-';
      box.style.display='block';
      box.textContent=(d.message||'')+'\n'+
        '平台实时概况：总计 '+d.total+' · 正常 '+d.normal+' · 可调度 '+d.schedulable+' · 异常 '+d.abnormal+' · 停用 '+d.disabled+' · 失效 '+d.invalid+'\n'+
        '并发容量：'+d.inflight+' / '+d.capacity_limit+' · RPM '+d.rpm+' · TPM '+d.tpm+' · 档位分布：'+tierStr;
    }
    await loadLocalDashboard();
  }catch(e){
    toast(e.message,'err');
    if(box){box.style.display='block';box.textContent='✗ '+e.message;}
  }
  if(btn){btn.disabled=false;btn.textContent=oldTxt;}
}

async function listSingleAccountToSupplier(a){
  toast('正在调用跑付平台 API 上架 '+a.email+' …');
  try{
    const d=await jpost('/api/local/accounts/'+a.id+'/supplier-list',{force:true});
    const item=(d.items&&d.items[0])||null;
    if(d.listed>0){
      const warn=(item&&item.warnings&&item.warnings.length)?('（提示：'+item.warnings.join('；')+'）'):'';
      toast('✓ '+a.email+' 已成功上架到跑付平台'+(item&&item.remote_account_id?' ('+item.remote_account_id+')':'')+warn,'ok');
    }else{
      throw new Error((item&&item.error)||d.error||d.message||'上架失败');
    }
  }catch(e){
    toast(a.email+' 上架失败：'+e.message,'err');
  }
  await loadLocalDashboard();
}

async function listPendingSupplierChildren(){
  const btn=$('#btnSupListPending');
  if(btn){btn.disabled=true;btn.textContent='批量上架中…';}
  try{
    const d=await jpost('/api/local/supplier/list-pending',{force:false});
    if(d.listed>0&&d.failed===0){
      toast(d.message||('✓ 批量上架成功 '+d.listed+' 个子账号'),'ok');
    }else if(d.listed===0&&d.failed===0){
      toast(d.message||'当前没有未上架的子账号','info');
    }else{
      const firstErr=(d.items||[]).find(x=>x.error)?.error||d.error||d.message||'部分或全部上架失败';
      toast('上架结果：成功 '+(d.listed||0)+' · 失败 '+(d.failed||0)+'（'+firstErr+'）',d.listed>0?'info':'err');
    }
  }catch(e){toast('批量上架失败：'+e.message,'err');}
  if(btn){btn.disabled=false;btn.textContent='🚀 一键补架未上架子号';}
  await loadLocalDashboard();
}

async function deleteAccount(a){
  const isParent=a.account_role==='parent'||Boolean(a.locked);
  if(isParent){
    openParentConfirmModal({
      title:'🔒 移除已锁定的母账号 — 防误删二次确认',
      desc:'警告：账号「'+a.email+'」已标记为「👑 母账号」并处于锁定保护状态！移除后将清空其本地 RT 凭据与浏览器临时缓存。请完成下方两步核验以防误删。',
      email:a.email,
      checkLabel:'第 1 步确认：我已知晓这是已锁定的重要母账号，确认解锁并移除',
      btnLabel:'🔒 确认解锁并移除母账号',
      onConfirm:async(typedEmail)=>{
        await jreq('/api/local/accounts/'+a.id,'DELETE',{confirm_parent_delete:true,confirm_email:typedEmail});
        toast('已通过二次确认移除母账号 '+a.email,'ok');
        await loadLocalDashboard();
      },
    });
    return;
  }
  if(!confirm('移除子账号 '+a.email+' 并清理其本地浏览器临时文件？'))return;
  await jreq('/api/local/accounts/'+a.id,'DELETE',{});
  toast('已移除','ok');await loadLocalDashboard();
}

async function purgeArchivedAccount(a){
  const wasParent=a.account_role==='parent'||Boolean(a.locked);
  if(wasParent){
    openParentConfirmModal({
      title:'🔒 彻底清除母账号归档记录 — 二次确认',
      desc:'该归档记录曾为已锁定的母账号「'+a.email+'」，彻底清除后记录将永久消失。',
      email:a.email,
      checkLabel:'第 1 步确认：确认永久清除该母账号的历史归档记录',
      btnLabel:'确认永久清除记录',
      onConfirm:async(typedEmail)=>{
        await jpost('/api/local/accounts/purge',{id:a.id,confirm_parent_delete:true,confirm_email:typedEmail});
        toast('已彻底清除母账号归档记录','info');
        await loadLocalDashboard();
      },
    });
    return;
  }
  await jpost('/api/local/accounts/purge',{id:a.id});
  toast('已彻底清除','info');await loadLocalDashboard();
}
async function refreshAllAccounts(){
  const b=$('#bRefAll');b.disabled=true;b.textContent='并发验活中…';
  try{
    const d=await jpost('/api/local/accounts/refresh-all',{});
    toast('批量验活完成：'+d.valid+'/'+d.total+' 有效','ok');
    await loadLocalDashboard();
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='并发批量验活';
}
async function cleanupRevoked(){
  if(!confirm('移除所有已失效/异常子账号？（已锁定的母账号将被自动跳过保护，绝不误删）'))return;
  const d=await jpost('/api/local/accounts/cleanup-revoked',{});
  const sk=Number(d.skipped_locked||0);
  toast('已清理 '+(d.removed||0)+' 个失效账号'+(sk>0?('（🔒 已自动保护跳过 '+sk+' 个锁定母账号）'):''),'ok');
  await loadLocalDashboard();
}
async function healthCheckOne(a){
  const d=await jpost('/api/local/accounts/'+a.id+'/health',{});
  const cd=d.quota_5h_remain_min!=null?(' · 5H刷新剩 '+fmtRemainMin(d.quota_5h_remain_min)):'';
  const q5=d.quota_5h_pct!=null?(' · 5H '+Math.round(d.quota_5h_pct)+'%'):'';
  toast(a.email+'：'+(d.liveness_label||d.liveness_status)+q5+cd,d.liveness_status==='alive'?'ok':'err');
  await loadLocalDashboard();
}
async function healthCheckAllAccounts(){
  const b=$('#bHealthAll');b.disabled=true;b.textContent='全库深度体检中…';
  try{
    const d=await jpost('/api/local/accounts/health-all',{});
    toast('体检完成 '+d.total+' 个：真存活 '+d.alive+' · 封禁 '+d.banned+' · 踢出家庭组 '+d.kicked_from_family+' · 需验证 '+d.validation_required+' · 吊销 '+d.revoked,'ok');
    await loadLocalDashboard();
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='🩺 批量检测存活/5H额度/倒计时';
}
async function exportLocalAsBykeyJSON(){
  const valid=STATE.accounts.filter(a=>a.status==='valid'&&!a.deleted);
  if(!valid.length){toast('本地账号库暂无有效账号','err');return;}
  const out=[];
  for(const a of valid){
    try{
      const tok=await jpost('/api/local/accounts/'+a.id+'/token',{});
      if(tok&&tok.refresh_token){out.push({email:a.email,refresh_token:tok.refresh_token});}
    }catch(e){}
  }
  if(!out.length){toast('未能提取到有效 RT','err');return;}
  const txt=JSON.stringify(out,null,2);
  showResultModal('agy.bykey.ai 标准批量账号 JSON（共 '+out.length+' 个 · 无需密码与 2FA）',
    '<div class="hint" style="margin-bottom:8px">直接复制贴入 agy.bykey.ai 的「批量账号 JSON」输入框即可提交：</div>'+
    '<div class="code-box mono" style="max-height:320px;overflow:auto">'+escHtml(txt)+'</div>'+
    '<div class="actions" style="margin-top:8px"><button class="gold sm" id="btnCpBkExport">一键复制批量 JSON</button></div>');
  $('#btnCpBkExport').onclick=()=>copyText(txt,'已复制 '+out.length+' 条 agy.bykey.ai 批量 JSON');
}
function exportCsv(){
  const rows=[['email','account_role','locked','proxy_ip','proxy_region','tier_tag','note','status','rt_preview','created_at']];
  for(const a of STATE.accounts){
    rows.push([a.email,a.account_role||'',a.locked?'true':'false',a.proxy_ip||'',a.proxy_region||'',a.tier_tag||'',a.note||'',a.status,a.rt_preview,a.created_at]);
  }
  const csv=rows.map(r=>r.map(v=>'"'+String(v||'').replace(/"/g,'""')+'"').join(',')).join('\r\n');
  const blob=new Blob(['\ufeff'+csv],{type:'text/csv;charset=utf-8'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='google-rt-local.csv';a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1500);
}

// ---------- Local Direct Custom IP Pool & Webshare US Proxy Pool ----------
function renderProxySummary(ps){
  if(!ps)return;
  const used=Number(ps.used_count||0);
  const customCnt=Number(ps.custom_proxy_count||0);
  const wsOk=Boolean(ps.webshare_configured||(ps.api_key_preview&&ps.proxy_username));
  const src=ps.proxy_source||'auto';
  if($('#cntProxyIPs'))$('#cntProxyIPs').textContent=String(customCnt>0?customCnt:used);
  if($('#kDedupIPs'))$('#kDedupIPs').textContent=String(used);
  if($('#customProxySource'))$('#customProxySource').value=src;
  if($('#customPoolCountBadge'))$('#customPoolCountBadge').textContent='已存 '+customCnt+' 条';
  const prevBox=$('#customProxyPreviewList');
  if(prevBox){
    prevBox.innerHTML='';
    const prevs=ps.custom_proxy_preview||[];
    for(const item of prevs){
      prevBox.appendChild(el('span','ip-badge mono',item));
    }
    if(customCnt>prevs.length){
      prevBox.appendChild(el('span','hint','… 等共 '+customCnt+' 条'));
    }
  }
  if($('#customProxyPreviewHint')){
    $('#customProxyPreviewHint').textContent=customCnt>0?('DPAPI 已加密保存 '+customCnt+' 个自定义节点（密码已脱敏）'):'尚未导入自定义代理池，可在上方每行粘贴一条';
  }

  const pill=$('#agProxyStatusPill');
  if(pill){
    if(ps.enabled&&(customCnt>0||wsOk)){
      pill.className='proxy-pill on';
      if(src==='custom'||(src==='auto'&&customCnt>0)){
        pill.textContent='🌐 自定义 IP 池已启用（'+customCnt+' 节点 · 已去重 '+used+'）';
      }else{
        const poolStr=ps.us_pool_count?(' · US池 '+(ps.us_pool_count>=10000?(Math.round(ps.us_pool_count/10000)+'万+'):ps.us_pool_count)):'';
        pill.textContent='🇺🇸 Webshare 已启用（已去重 '+used+' IP'+poolStr+'）';
      }
    }else if(customCnt>0||wsOk){
      pill.className='proxy-pill';pill.textContent='代理池已配置但未开启 · 点此开启';
    }else{
      pill.className='proxy-pill';pill.textContent='未配置代理池 · 可在左侧直填 IP 或点此配置池';
    }
  }
  if($('#kProxyState')){
    const active=(ps.enabled&&(customCnt>0||wsOk));
    $('#kProxyState').textContent=active?(customCnt>0&&src!=='webshare'?'自定义 IP 池运行中':'Webshare US 运行中'):((customCnt>0||wsOk)?'已停用':'未配置');
    $('#kProxyState').style.color=active?'#34d399':'#94a3b8';
  }
  if($('#kProxyUser')){
    const parts=[];
    if(customCnt>0)parts.push('自定义池 '+customCnt+' 条');
    if(wsOk)parts.push('Webshare: '+ps.proxy_username);
    $('#kProxyUser').textContent=parts.length?parts.join(' · '):'支持直接填入自定义 HTTP/SOCKS5 IP 或 Webshare';
  }
  if($('#kProxyPool')){
    const poolParts=[];
    if(customCnt>0)poolParts.push(customCnt+' 直连');
    if(ps.us_pool_count)poolParts.push(Number(ps.us_pool_count).toLocaleString()+' US');
    $('#kProxyPool').textContent=poolParts.length?poolParts.join(' / '):'-';
  }
  if($('#kProxyUsed'))$('#kProxyUsed').textContent=String(used);
  if($('#kProxyMode'))$('#kProxyMode').textContent=customCnt>0?'HTTP + SOCKS5 透明转发':(wsOk?(ps.mode==='direct'?'静态 US 直连':'住宅粘性 Backbone'):'HTTP + SOCKS5');
  if($('#wsKeyPreview'))$('#wsKeyPreview').textContent=ps.api_key_preview?('本机 DPAPI 已加密存储 Key: '+ps.api_key_preview):'未配置密钥';
  if($('#wsEnabled')&&(customCnt>0||wsOk))$('#wsEnabled').checked=Boolean(ps.enabled);
}

async function saveCustomProxyPool(){
  const txt=($('#customProxyBatch')?.value||'').trim();
  const src=$('#customProxySource')?.value||'auto';
  const b=$('#btnSaveCustomPool');b.disabled=true;b.textContent='保存加密中…';
  try{
    const d=await jpost('/api/local/proxy/custom',{proxies_text:txt,proxy_source:src,enabled:true});
    if(!d.ok)throw new Error(d.error||'保存失败');
    const bad=(d.invalid||[]).length;
    toast('已加密保存 '+d.saved+' 条自定义代理 IP'+(bad?('（已忽略 '+bad+' 条格式错误行）'):''),'ok');
    await loadProxyConfig();
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='💾 保存自定义 IP 池（DPAPI 加密）';
}

async function clearCustomProxyPool(){
  if(!confirm('清空本机已保存的自定义代理 IP 池？'))return;
  try{
    await jpost('/api/local/proxy/custom',{proxies_text:'',proxy_source:'auto'});
    if($('#customProxyBatch'))$('#customProxyBatch').value='';
    toast('已清空自定义代理 IP 池','info');
    await loadProxyConfig();
  }catch(e){toast(e.message,'err');}
}

async function loadProxyConfig(){
  const d=await api('/api/local/proxy/config');
  if(!d||!d.ok)return;
  STATE.proxy=d.config;
  renderProxySummary(d.config);
  const list=d.recent_ips||[];
  if($('#wsLedgerCnt'))$('#wsLedgerCnt').textContent=list.length+' 条记录（累计去重 '+(d.config?.used_count||0)+' 个）';
  const tb=$('#proxyIpTb');if(!tb)return;
  tb.innerHTML='';
  if(!list.length){
    tb.innerHTML='<tr><td colspan="7" class="hint">尚无已分配的美国 IP 记录。开启授权窗口或点击上方「提取可用 IP」后，唯一出口 IP 将自动写入本机去重台账。</td></tr>';
    return;
  }
  for(const r of list){
    const tr=el('tr');
    const flag=(r.country_code==='US')?'🇺🇸 ':'🌐 ';
    const tdIp=el('td','mono');tdIp.appendChild(el('span','ip-badge',flag+r.exit_ip));tr.appendChild(tdIp);
    tr.appendChild(el('td',null,[r.region||r.country_code||'DIRECT',r.org||''].filter(Boolean).join(' · ')));
    tr.appendChild(el('td','mono',r.proxy_slot||'-'));
    tr.appendChild(el('td','mono',r.account_email||'(待提取)'));
    const tdSt=el('td');tdSt.appendChild(el('span','b '+(r.status==='used'?'valid':'acc'),r.status==='used'?'已绑定账号':'已锁定/外发'));tr.appendChild(tdSt);
    tr.appendChild(el('td','mono',fmtTime(r.allocated_at)));
    const tdAct=el('td');tdAct.style.textAlign='right';
    const cpBtn=el('button','sm soft','📋 提取格式');
    cpBtn.onclick=async()=>{cpBtn.disabled=true;await resolveLedgerProxyFormat(r);cpBtn.disabled=false;};
    tdAct.appendChild(cpBtn);tr.appendChild(tdAct);
    tb.appendChild(tr);
  }
}

async function saveProxyConfig(){
  const key=($('#wsApiKey')?.value||'').trim();
  const enabled=$('#wsEnabled')?$('#wsEnabled').checked:true;
  const b=$('#btnSaveProxy');b.disabled=true;b.textContent='同步 Webshare 中…';
  try{
    const d=await jpost('/api/local/proxy/config',{api_key:key,enabled,sync:!key});
    if(!d.ok)throw new Error(d.error||'保存失败');
    if($('#wsApiKey'))$('#wsApiKey').value='';
    toast('Webshare 美国住宅池已加密保存（US 池：'+Number(d.config?.us_pool_count||0).toLocaleString()+'）','ok');
    await loadProxyConfig();
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='保存并同步 Webshare 池';
}

async function testProxyIP(){
  const b=$('#btnTestProxy');const box=$('#wsTestResult');
  b.disabled=true;b.textContent='正在探活美国住宅 IP…';
  if(box)box.innerHTML='<div class="hint">正在通过本机连接 Webshare 分配并实测美国住宅出口 IP（自动跳过离线与重复节点）…</div>';
  try{
    const d=await jpost('/api/local/proxy/test',{record_usage:false});
    if(!d.ok)throw new Error(d.error||'探测失败');
    const px=d.proxy||{};
    if(box)box.innerHTML='<div class="b valid" style="display:block;padding:10px">✓ 成功连通美国住宅 IP：<b>🇺🇸 '+escHtml(px.exit_ip)+'</b>（'+escHtml(px.country_code||'US')+(px.region?' · '+escHtml(px.region):'')+(px.org?' · '+escHtml(px.org):'')+'） · 槽位 '+escHtml(px.slot||'-')+' · 延迟 '+(d.latency_ms||0)+'ms</div>';
    toast('美国住宅 IP 连通成功：'+px.exit_ip,'ok');
  }catch(e){
    if(box)box.innerHTML='<div class="b revoked" style="display:block;padding:10px">✗ 探测失败：'+escHtml(e.message)+'</div>';
    toast(e.message,'err');
  }
  b.disabled=false;b.textContent='测试提取 1 个美国 IP';
}

async function resetProxyIPs(){
  if(!confirm('清空本机已用美国 IP 去重历史并将槽位重置为 US-1？'))return;
  const d=await jpost('/api/local/proxy/reset-used',{});
  toast('已清空 '+(d.removed||0)+' 条去重记录','ok');
  await loadProxyConfig();
}

// ---------- RT Verify & Manual Import ----------
async function verifyAgRt(){
  const rt=$('#agVerifyRt').value.trim();
  const box=$('#agVerifyResult');
  if(!rt){box.innerHTML='<div class="hint" style="color:#f87171">请输入 refresh_token</div>';return;}
  const b=$('#btnAgVerify');b.disabled=true;b.textContent='检测中…';
  box.innerHTML='<div class="hint">正在本机直连验证 RT 换发 AT 与 Antigravity 权限…</div>';
  try{
    const d=await jpost('/api/local/verify-rt',{refresh_token:rt});
    if(d.valid){
      box.innerHTML='<div class="b valid" style="display:block;padding:10px">✓ RT 有效<br><span class="hint">'+escHtml(d.detail||'')+' · tier: '+escHtml(d.tier||'-')+' · 模型数: '+(d.models||0)+' · AT 有效期: '+(d.expires_in||'-')+'s</span></div>';
      toast('RT 有效','ok');
    }else{
      box.innerHTML='<div class="b revoked" style="display:block;padding:10px">✗ RT 无效：'+escHtml(d.error||'未知错误')+'</div>';
      toast('RT 无效','err');
    }
  }catch(e){box.innerHTML='<div class="b revoked" style="display:block;padding:10px">✗ 检测失败：'+escHtml(e.message)+'</div>';}
  b.disabled=false;b.textContent='检测 RT 有效性';
}

async function importManualRt(){
  const rt=$('#agVerifyRt').value.trim();
  const email=$('#impEmail').value.trim();
  const note=$('#impNote').value.trim()||'手动导入';
  if(!rt.startsWith('1//')){toast('请输入以 1// 开头的有效 refresh_token','err');return;}
  const b=$('#btnAgImport');b.disabled=true;
  try{
    const d=await jpost('/api/local/accounts/import',{refresh_token:rt,email,note});
    if(!d.ok)throw new Error(d.error||'导入失败');
    toast('已加密存入本地账号库：'+d.account.email,'ok');
    $('#agVerifyRt').value='';
    await loadLocalDashboard();
    switchTab('oauth');
  }catch(e){toast(e.message,'err');}
  b.disabled=false;
}

async function refreshAll(){
  const b=$('#bRefresh');b.disabled=true;b.textContent='刷新中…';
  try{
    await Promise.all([loadLocalDashboard(),loadProxyConfig(),loadPlatformState(),loadFamilyOverview(),pollSessions()]);
    toast('已刷新','ok');
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='刷新状态';
}

// ---------- Platform Pool & Auto-Failover Console (v3.1) ----------
function setPlatformFilter(v){
  STATE.plFilter=v;
  $$('#plFilterChips .chip').forEach(c=>c.classList.toggle('active',c.dataset.v===v));
  renderPlatformTable();
}

function renderQuotaCell(pct,resetIso,remainMin){
  const wrap=el('div','qbar-wrap');
  if(pct==null||isNaN(Number(pct))){
    wrap.appendChild(el('span','hint','-'));
    return wrap;
  }
  const p=Math.max(0,Math.min(100,Number(pct)));
  const top=el('div','qbar-top');
  top.appendChild(el('span',null,p.toFixed(1)+'%'));
  if(remainMin!=null&&!isNaN(Number(remainMin)))top.appendChild(el('span','mono','⏱ '+fmtRemainMin(remainMin)));
  else if(resetIso)top.appendChild(el('span',null,fmtTime(resetIso)));
  wrap.appendChild(top);
  const bar=el('div','qbar');
  const fill=el('div','qbar-fill'+(p<=10?' crit':(p<=30?' warn':'')));
  fill.style.width=p+'%';
  bar.appendChild(fill);
  wrap.appendChild(bar);
  return wrap;
}

async function loadPlatformState(){
  const d=await api('/api/local/platform/state');
  if(!d||!d.ok)return;
  STATE.platform=d;
  const cfg=d.config||{}, st=d.stats||{};
  const target=Number(st.target_active_slots||cfg.target_active_slots||3);
  const active=Number(st.active||0), standby=Number(st.standby||0), cd=Number(st.cooldown||0), dead=Number(st.dead||0);
  if($('#cntPlatformActive'))$('#cntPlatformActive').textContent=active+'/'+target;
  if($('#kPlActive')){
    $('#kPlActive').textContent=active+' / '+target;
    $('#kPlActive').style.color=active>=target?'#34d399':(active>0?'#fbbf24':'#f87171');
  }
  if($('#kPlActiveSub'))$('#kPlActiveSub').textContent=active>=target?'所有在役槽位满编运行中':('缺少 '+(target-active)+' 个槽位，导入 RT 自动补满');
  if($('#kPlStandby')){
    $('#kPlStandby').textContent=String(standby);
    $('#kPlStandby').style.color=st.low_stock?'#f87171':'#38bdf8';
  }
  if($('#kPlStandbySub'))$('#kPlStandbySub').textContent=st.low_stock?'⚠ 库存低于告警线，建议补充 RT':'热备库存充足，随时秒补';
  if($('#kPlCooldown'))$('#kPlCooldown').textContent=String(cd);
  if($('#kPlDead'))$('#kPlDead').textContent=String(dead);
  if($('#kPlReqs'))$('#kPlReqs').textContent='累计转发 '+(st.total_requests||0)+' 次 · '+(st.total_tokens||0)+' tokens';

  const base=d.base_url||'http://127.0.0.1:5399';
  if($('#plBaseUrl'))$('#plBaseUrl').value=base+'/v1';
  if($('#plApiKey'))$('#plApiKey').value=cfg.gateway_api_key||'';
  if($('#plEnabled'))$('#plEnabled').checked=Boolean(cfg.enabled);
  if($('#plSlots'))$('#plSlots').value=String(cfg.target_active_slots||3);
  if($('#plMinQuota'))$('#plMinQuota').value=String(cfg.min_quota_pct!=null?cfg.min_quota_pct:1);
  if($('#plPatrolSec'))$('#plPatrolSec').value=String(cfg.patrol_interval_sec||60);
  if($('#plAutoRecover'))$('#plAutoRecover').checked=Boolean(cfg.auto_recover_5h);
  if($('#plAuthDirEn'))$('#plAuthDirEn').checked=Boolean(cfg.auth_dir_enabled);
  if($('#plAuthDir'))$('#plAuthDir').value=cfg.auth_dir_path||'';
  if($('#plWebhookUrl'))$('#plWebhookUrl').value=cfg.webhook_url||'';
  if($('#plWebhookSecret'))$('#plWebhookSecret').value=cfg.webhook_secret||'';
  if($('#plWebhookRT'))$('#plWebhookRT').checked=Boolean(cfg.webhook_include_rt);
  if($('#plLowStock'))$('#plLowStock').value=String(cfg.low_stock_threshold!=null?cfg.low_stock_threshold:2);

  const sync=st.auth_dir_sync||{};
  if($('#plAuthDirStatus')){
    if(sync.error)$('#plAuthDirStatus').textContent='同步异常: '+sync.error;
    else if(cfg.auth_dir_enabled&&sync.at)$('#plAuthDirStatus').textContent='已同步 '+sync.count+' 个在役 JSON ('+fmtTime(sync.at)+')';
    else $('#plAuthDirStatus').textContent=cfg.auth_dir_enabled?'已启用，等待同步':'未启用';
  }
  const key=cfg.gateway_api_key||'kp_live_xxx';
  if($('#plApiDocs')){
    $('#plApiDocs').textContent=
      '# 1) 台子直接接固定 OpenAI 转发网关（自动轮换 + 跑完/禁用/封号无感切号重试）\n'+
      'Base URL : '+base+'/v1\n'+
      'API Key  : '+key+'\n'+
      'curl -X POST '+base+'/v1/chat/completions -H "Authorization: Bearer '+key+'" -H "Content-Type: application/json" \\\n'+
      '  -d \'{"model":"gemini-3-flash","messages":[{"role":"user","content":"Hello"}]}\'\n\n'+
      '# 2) 外部台子主动拉取当前所有在役槽位 RT（附带实时 AT 加 ?include_at=1）\n'+
      'curl '+base+'/api/platform/active?include_at=1 -H "Authorization: Bearer '+key+'"\n\n'+
      '# 3) 台子发现某号跑完/禁用/封号 -> 上报并秒领下一个热备 RT 顶上\n'+
      'curl -X POST '+base+'/api/platform/report-dead -H "Authorization: Bearer '+key+'" -H "Content-Type: application/json" \\\n'+
      '  -d \'{"email":"bad@gmail.com","reason":"revoked","detail":"401 banned","include_at":true}\'\n\n'+
      '# 4) 台子直接从热备池拉取下一个新 RT 上线\n'+
      'curl -X POST '+base+'/api/platform/pull-next -H "Authorization: Bearer '+key+'" -H "Content-Type: application/json" -d \'{"include_at":true}\'';
  }
  renderPlatformTable();
  renderPlatformEvents();
}

function renderPlatformTable(){
  const wrap=$('#plTableWrap');if(!wrap||!STATE.platform)return;
  const all=(STATE.platform.pool||[]).slice();
  const order={active:0,standby:1,cooldown:2,exhausted:3,disabled:4,kicked:5,revoked:6};
  all.sort((a,b)=>{
    const oa=order[a.state]??9, ob=order[b.state]??9;
    if(oa!==ob)return oa-ob;
    if(a.state==='active')return (a.slot_index||99)-(b.slot_index||99);
    return String(b.created_at||'').localeCompare(String(a.created_at||''));
  });
  const f=STATE.plFilter||'ALL';
  const list=all.filter(a=>{
    if(f==='ALL')return true;
    if(f==='dead')return a.state==='exhausted'||a.state==='disabled'||a.state==='kicked'||a.state==='revoked';
    return a.state===f;
  });
  if($('#plPoolCount'))$('#plPoolCount').textContent='共 '+all.length+' 个（当前显示 '+list.length+' 个）';
  wrap.innerHTML='';
  if(!list.length){
    wrap.appendChild(el('div','empty','号池暂无匹配账号。直接在上方粘贴 RT 点击「验活并一键入池上号」，或点击「从本地账号库一键同步」。'));
    return;
  }
  const tblWrap=el('div','tbl-wrap');
  const tbl=el('table');
  tbl.innerHTML='<thead><tr><th>槽位</th><th>邮箱 / 档位</th><th>5h 剩余额度</th><th>周剩余额度</th><th>状态</th><th>转发统计</th><th>最近信息</th><th style="text-align:right">操作</th></tr></thead>';
  const tb=el('tbody');
  const stLbl={active:'在役上线',standby:'热备待命',cooldown:'5h 冷却中',exhausted:'周额度跑完',disabled:'已禁用/受限',kicked:'已踢出家庭组',revoked:'封号/吊销'};
  const stCls={active:'valid',standby:'standby',cooldown:'cooldown',exhausted:'exhausted',disabled:'disabled',kicked:'revoked',revoked:'revoked'};
  for(const a of list){
    const tr=el('tr');
    const tdSlot=el('td');
    tdSlot.appendChild(el('span','slot-pill'+(a.slot_index>0?'':' off'),a.slot_index>0?('#'+a.slot_index):'队列'));
    tr.appendChild(tdSlot);

    const tdEm=el('td');
    const emLine=el('div',null,a.email);
    if(a.disposable)emLine.appendChild(el('span','disp-tag','一次性子号'));
    tdEm.appendChild(emLine);
    tdEm.appendChild(el('div','hint mono',(a.tier||'未识别档位')+' · '+a.rt_preview+(a.note?(' · '+a.note):'')));
    tr.appendChild(tdEm);

    const td5=el('td');td5.appendChild(renderQuotaCell(a.quota_5h_pct,a.quota_5h_reset,a.quota_5h_remain_min));tr.appendChild(td5);
    const tdW=el('td');tdW.appendChild(renderQuotaCell(a.quota_weekly_pct,a.quota_weekly_reset));tr.appendChild(tdW);

    const tdSt=el('td');
    tdSt.appendChild(el('span','b '+(stCls[a.state]||''),stLbl[a.state]||a.state));
    if(a.state==='cooldown'&&a.cooldown_until){
      tdSt.appendChild(el('div','hint mono','回池 '+fmtTime(a.cooldown_until)));
    }
    tr.appendChild(tdSt);

    const tdReq=el('td','mono');
    tdReq.textContent=(a.total_requests||0)+' 次';
    if(a.total_tokens)tdReq.appendChild(el('div','hint',a.total_tokens+' tok'));
    tr.appendChild(tdReq);

    const tdErr=el('td');
    const msg=a.last_error||(a.last_check_at?('巡检于 '+fmtTime(a.last_check_at)):'-');
    const sp=el('div','hint',msg);
    sp.style.maxWidth='210px';sp.style.overflow='hidden';sp.style.textOverflow='ellipsis';sp.title=msg;
    if(a.last_error)sp.style.color='#fca5a5';
    tdErr.appendChild(sp);tr.appendChild(tdErr);

    const tdOp=el('td');tdOp.style.textAlign='right';
    const ops=el('div','actions');ops.style.justifyContent='flex-end';
    if(a.state==='active'){
      const bSw=el('button','sm gold','切下并秒补');bSw.onclick=()=>swapPlatformAccount(a,'standby');ops.appendChild(bSw);
      if(a.disposable){
        const bEx=el('button','sm soft','跑完淘汰');bEx.onclick=()=>swapPlatformAccount(a,'exhausted');ops.appendChild(bEx);
      }else{
        const bCd=el('button','sm soft','标冷却');bCd.onclick=()=>swapPlatformAccount(a,'cooldown');ops.appendChild(bCd);
      }
      const bDead=el('button','sm danger','标封号');bDead.onclick=()=>swapPlatformAccount(a,'revoked');ops.appendChild(bDead);
    }else if(!a.disposable&&(a.state==='cooldown'||a.state==='exhausted'||a.state==='disabled')){
      const bAct=el('button','sm primary','重新启用');bAct.onclick=()=>activatePlatformAccount(a);ops.appendChild(bAct);
    }
    const bRt=el('button','sm','复制RT');bRt.onclick=()=>revealPlatformRT(a);ops.appendChild(bRt);
    const bRm=el('button','sm danger','移出');bRm.onclick=()=>removePlatformAccount(a);ops.appendChild(bRm);
    tdOp.appendChild(ops);tr.appendChild(tdOp);
    tb.appendChild(tr);
  }
  tbl.appendChild(tb);tblWrap.appendChild(tbl);wrap.appendChild(tblWrap);
}

function renderPlatformEvents(){
  const box=$('#plEventsList');if(!box||!STATE.platform)return;
  const evs=STATE.platform.events||[];
  if($('#plEvCount'))$('#plEvCount').textContent='最近 '+evs.length+' 条';
  box.innerHTML='';
  if(!evs.length){
    box.appendChild(el('div','hint','尚无自动切号记录。导入 RT 上号后，每次上线、额度跑完、封号淘汰、5h 冷却恢复都会实时记录在此。'));
    return;
  }
  const map={
    swap:['自动秒补','valid'],manual_swap:['手动换号','acc'],activate:['自动上线','valid'],
    onboard:['批量入池','standby'],recovered:['冷却回池','valid'],cooldown:['5h 冷却','cooldown'],
    exhausted:['周额度耗尽','exhausted'],disabled:['禁用淘汰','disabled'],kicked:['已踢出家庭组','revoked'],revoked:['封号吊销','revoked'],low_stock:['低库存告警','revoked'],
    anomaly_auto_replace:['异常自动补号','valid'],high_5h_auto_push:['高5H自动推号','valid'],pre_refresh_auto_onboard:['提前自动上号','valid'],manual_bykey_push:['手动推号','acc'],bykey_submit_failed:['上号失败/网站异常','revoked'],
  };
  for(const ev of evs.slice(0,50)){
    const row=el('div','ev-row');
    const l=el('div','ev-l');
    const meta=map[ev.event_type]||[ev.event_type,''];
    l.appendChild(el('span','b '+meta[1],meta[0]));
    if(ev.slot_index)l.appendChild(el('span','slot-pill','#'+ev.slot_index));
    if(ev.old_email&&ev.new_email){
      l.appendChild(el('span','mono',ev.old_email+' → '+ev.new_email));
    }else if(ev.new_email){
      l.appendChild(el('span','mono',ev.new_email));
    }else if(ev.old_email){
      l.appendChild(el('span','mono',ev.old_email));
    }
    if(ev.reason)l.appendChild(el('span','hint',ev.reason));
    l.appendChild(el('span','hint mono','(余备 '+ev.standby_left+')'));
    row.appendChild(l);
    row.appendChild(el('span','ev-t',fmtTime(ev.at)));
    box.appendChild(row);
  }
}

async function savePlatformConfig(){
  const b=$('#btnSavePlCfg');b.disabled=true;b.textContent='保存中…';
  try{
    const d=await jpost('/api/local/platform/config',{
      enabled:$('#plEnabled').checked,
      target_active_slots:Number($('#plSlots').value||3),
      min_quota_pct:Number($('#plMinQuota').value||1),
      patrol_interval_sec:Number($('#plPatrolSec').value||60),
      auto_recover_5h:$('#plAutoRecover').checked,
      auth_dir_enabled:$('#plAuthDirEn').checked,
      auth_dir_path:$('#plAuthDir').value.trim(),
      webhook_url:$('#plWebhookUrl').value.trim(),
      webhook_secret:$('#plWebhookSecret').value.trim(),
      webhook_include_rt:$('#plWebhookRT').checked,
      low_stock_threshold:Number($('#plLowStock').value||2),
    });
    if(!d.ok)throw new Error(d.error||'保存失败');
    toast('台子号池配置已保存并自动调整在役槽位','ok');
    await loadPlatformState();
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='保存配置并生效';
}

async function rotatePlatformKey(){
  if(!confirm('重置网关与供号 API Key？旧 Key 将立刻失效，台子端需同步更新。'))return;
  try{
    const d=await jpost('/api/local/platform/rotate-key',{});
    if(!d.ok)throw new Error(d.error||'重置失败');
    toast('已生成新的固定 API Key','ok');
    await loadPlatformState();
  }catch(e){toast(e.message,'err');}
}

async function importPlatformRTs(){
  const text=($('#plRtBatch')?.value||'').trim();
  if(!text){toast('请先粘贴至少一条 1// 开头的 RT','err');return;}
  const note=($('#plImportNote')?.value||'').trim();
  const b=$('#btnPlImport');b.disabled=true;b.textContent='并发验活入池中…';
  if($('#plImportResult'))$('#plImportResult').textContent='正在换发 AT、检查档位与 5h/周额度并自动顶满在役槽位…';
  try{
    const d=await jpost('/api/local/platform/import',{text,note});
    if(!d.ok)throw new Error(d.error||'导入失败');
    const summary='完成 '+d.total+' 条：可用 '+d.healthy+' · 自动上线 '+d.activated+' 个槽位 · 冷却 '+d.cooldown+' · 失效 '+d.failed+' · 当前热备 '+d.standby_left;
    if($('#plImportResult'))$('#plImportResult').textContent='✓ '+summary;
    $('#plRtBatch').value='';
    toast(summary,'ok');
    await loadPlatformState();
  }catch(e){
    if($('#plImportResult'))$('#plImportResult').textContent='✗ '+e.message;
    toast(e.message,'err');
  }
  b.disabled=false;b.textContent='🚀 验活并一键入池上号';
}

async function syncLocalToPlatform(){
  const b=$('#btnPlSyncLocal');b.disabled=true;b.textContent='同步验活中…';
  try{
    const d=await jpost('/api/local/platform/sync-local',{});
    if(d.total===0){toast('本地账号库中暂无可同步的有效 RT','info');}
    else{toast('已从本地账号库同步 '+d.total+' 条（可用 '+d.healthy+'，上线 '+d.activated+' 槽位）','ok');}
    await loadPlatformState();
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='📥 从本地账号库一键同步';
}

async function patrolPlatformNow(){
  const b=$('#btnPlPatrol');b.disabled=true;b.textContent='巡检中…';
  try{
    const d=await jpost('/api/local/platform/patrol',{});
    toast('巡检完成：检测 '+d.checked+' 个在役号 · 健康 '+d.healthy+' · 自动切补 '+d.swapped+' · 冷却回池 '+d.recovered,'ok');
    await loadPlatformState();
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='🔄 立即巡检切号';
}

async function syncAuthDirNow(){
  const b=$('#btnSyncDir');b.disabled=true;
  try{
    const d=await jpost('/api/local/platform/sync-dir',{});
    if(!d.ok)throw new Error(d.error||'同步失败');
    toast('已将 '+d.written+' 个在役账号 JSON 写入热替换目录','ok');
    await loadPlatformState();
  }catch(e){toast(e.message,'err');}
  b.disabled=false;
}

async function purgeDeadPlatform(){
  if(!confirm('清理所有已淘汰（周额度跑完 / 禁用 / 封号）账号记录？'))return;
  const d=await jpost('/api/local/platform/purge-dead',{});
  toast('已清理 '+(d.removed||0)+' 条淘汰记录','ok');
  await loadPlatformState();
}

async function testPlatformChat(){
  const b=$('#btnPlTestChat');b.disabled=true;b.textContent='转发测试中…';
  try{
    const r=await fetch('/api/local/platform/test-chat',{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({model:'gemini-3-flash',messages:[{role:'user',content:'Reply with OK and your model name.'}]}),
    });
    const d=await r.json().catch(()=>({}));
    if(!r.ok)throw new Error((d.error&&d.error.message)||d.error||('HTTP '+r.status));
    const slot=r.headers.get('X-KeyPulse-Slot')||'-';
    const acct=r.headers.get('X-KeyPulse-Account')||'-';
    const swapped=r.headers.get('X-KeyPulse-AutoSwapped')||'0';
    const txt=(d.choices&&d.choices[0]&&d.choices[0].message&&d.choices[0].message.content)||'(空回复)';
    showResultModal('OpenAI 网关实测成功',
      '<div class="b valid" style="display:block;padding:10px;margin-bottom:10px">✓ 网关自动路由成功 · 命中槽位 #'+escHtml(slot)+'（'+escHtml(acct)+'）'+(Number(swapped)>0?(' · 期间无感自动切号 '+swapped+' 次'):'')+'</div>'+
      '<div class="field"><label>模型回复内容</label><div class="code-box">'+escHtml(txt)+'</div></div>');
    toast('网关测试通过（槽位 #'+slot+'）','ok');
    await loadPlatformState();
  }catch(e){
    toast('网关测试失败：'+e.message,'err');
    await loadPlatformState();
  }
  b.disabled=false;b.textContent='🧪 测试转发与自动切号';
}

async function swapPlatformAccount(a,state){
  const labels={standby:'切回热备并顶上新号',cooldown:'标记 5h 冷却并秒补新号',revoked:'标记封号/吊销并秒补新号'};
  try{
    const d=await jpost('/api/local/platform/account/swap',{id:a.id,state,reason:'手动'+labels[state]});
    if(!d.ok)throw new Error(d.error||'切换失败');
    toast(d.new?('已切下 '+a.email+' → 秒补 '+d.new.email+'（余备 '+d.standby_left+'）'):('已下线 '+a.email+'（当前热备池已空）'),d.new?'ok':'info');
    await loadPlatformState();
  }catch(e){toast(e.message,'err');}
}

async function activatePlatformAccount(a){
  try{
    await jpost('/api/local/platform/account/activate',{id:a.id});
    toast('已重新放回可用池并触发补位','ok');
    await loadPlatformState();
  }catch(e){toast(e.message,'err');}
}

async function revealPlatformRT(a){
  try{
    const d=await jpost('/api/local/platform/account/reveal',{id:a.id});
    copyText(d.refresh_token||'','已复制 '+a.email+' 的 RT');
  }catch(e){toast(e.message,'err');}
}

async function removePlatformAccount(a){
  if(!confirm('从台子号池移出 '+a.email+'？'))return;
  await jpost('/api/local/platform/account/remove',{id:a.id});
  toast('已移出号池并自动重算在役槽位','info');
  await loadPlatformState();
}

// ---------- Family Group (1 Parent + 5 Disposable Children) Console (v3.2) ----------
async function loadFamilyOverview(){
  const d=await api('/api/local/family/overview');
  if(!d||!d.ok)return;
  STATE.family=d;
  if($('#cntFamilyBadge')){
    $('#cntFamilyBadge').textContent=d.unread_alerts>0?('🔔'+d.unread_alerts):String(d.total_parents||0);
  }
  if($('#kFamParents'))$('#kFamParents').textContent=String(d.total_parents||0);
  if($('#kFamSlotsSub'))$('#kFamSlotsSub').textContent=(d.total_active_children||0)+' / '+(d.total_max_child_slots||0)+' 个一次性子号在役';
  if($('#kFamRunnable'))$('#kFamRunnable').textContent=Math.round(Number(d.total_runnable_pct||0))+'%';
  if($('#kFamEquiv'))$('#kFamEquiv').textContent='约等效 '+Number(d.total_equivalent_children||0).toFixed(2)+' 个满额子号可跑';
  if($('#kFamFreeSlots'))$('#kFamFreeSlots').textContent=String(d.total_free_child_slots||0);
  if($('#kFamReadySub'))$('#kFamReadySub').textContent=(d.ready_to_add_parents||0)+' 个母账号可直接新增子号跑付';
  if($('#kFamPendingVerify')){
    $('#kFamPendingVerify').textContent=String(d.pending_verify_parents||0);
    $('#kFamPendingVerify').style.color=(d.pending_verify_parents||0)>0?'#fbbf24':'#34d399';
  }
  if(d.bykey)renderBykeyConfig(d.bykey);
  if(d.bykey_site_status)renderBykeySiteBanner(d.bykey_site_status);
  renderFamilyAlerts(d.alerts||[]);
  renderFamilyParents(d.parents||[]);
}

let BYKEY_BATCH_OPTS=[];
let LAST_BYKEY_EXPORT_JSON='';

function renderBykeySiteStatusHTML(ss){
  if(!ss)return '';
  const sev=ss.severity||'info';
  const cls=sev==='ok'?'valid':(sev==='warn'?'cooldown':'revoked');
  const icon=sev==='ok'?'🟢':(sev==='warn'?'🟡':'🔴');
  const meta=[];
  if(ss.http_status)meta.push('HTTP '+ss.http_status);
  if(ss.latency_ms!=null&&ss.latency_ms>0)meta.push(ss.latency_ms+'ms');
  if(ss.reachable){
    meta.push('开放批次: '+(ss.open_batch_count||0));
    if(ss.quota){
      meta.push('可建单='+(ss.quota.can_create?'是':'否'));
      meta.push('共享缺口='+(ss.quota.shared_available||0));
      if(ss.quota.dedicated_available)meta.push('专属='+(ss.quota.dedicated_available));
    }
    if(ss.next_claim_remain_min!=null&&ss.next_claim_remain_min>0){
      meta.push('下次申领约 '+fmtRemainMin(ss.next_claim_remain_min)+' 后');
    }
  }
  if(ss.checked_at)meta.push('检测于 '+fmtTime(ss.checked_at));
  const batchLine=(ss.open_batch_names&&ss.open_batch_names.length)
    ?('<div class="hint mono" style="margin-top:3px">开放批次：'+escHtml(ss.open_batch_names.join(' ｜ '))+'</div>')
    :'';
  return '<div class="b '+cls+'" style="display:block;padding:10px 12px;line-height:1.65;text-align:left;white-space:normal">'+
    '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">'+
      '<b>'+icon+' 当前网站情况：'+escHtml(ss.status_label||ss.status_code||'未知')+'</b>'+
      '<span class="hint mono">'+escHtml(meta.join(' · '))+'</span>'+
    '</div>'+
    '<div style="margin-top:4px">'+escHtml(ss.summary||'')+'</div>'+
    batchLine+
    (ss.suggestion?('<div style="margin-top:4px;opacity:.92">💡 <b>建议：</b>'+escHtml(ss.suggestion)+'</div>'):'')+
  '</div>';
}

function renderBykeySiteBanner(ss){
  const box=$('#bkSiteStatusBanner');if(!box)return;
  if(!ss){box.style.display='none';box.innerHTML='';return;}
  box.style.display='block';
  box.innerHTML=renderBykeySiteStatusHTML(ss);
}

async function checkBykeySiteStatus(){
  const b=$('#btnBkSiteStatus');if(b){b.disabled=true;b.textContent='检测中…';}
  try{
    const d=await jpost('/api/local/bykey/site-status',{force_auth:true});
    const ss=d.site_status;
    renderBykeySiteBanner(ss);
    if(ss){
      toast('网站情况：'+ss.status_label+' — '+ss.summary,ss.severity==='ok'?'ok':(ss.severity==='warn'?'info':'err'));
    }
  }catch(e){
    if(e.data&&e.data.site_status)renderBykeySiteBanner(e.data.site_status);
    toast('检测网站状态失败：'+e.message,'err');
  }
  if(b){b.disabled=false;b.textContent='🩺 检测网站状态';}
}
function renderBykeyConfig(c){
  if(!c)return;
  if($('#bkBaseUrl'))$('#bkBaseUrl').value=c.base_url||'https://agy.bykey.ai';
  if($('#bkUser'))$('#bkUser').value=c.username||'';
  if($('#bkPreMin'))$('#bkPreMin').value=String(c.default_pre_refresh_min!=null?c.default_pre_refresh_min:10);
  if($('#bkMin5h'))$('#bkMin5h').value=String(c.min_remaining_5h_to_swap!=null?c.min_remaining_5h_to_swap:20);
  if($('#bkProxy'))$('#bkProxy').value=c.default_proxy_url||'';
  if($('#bkEnabled'))$('#bkEnabled').checked=Boolean(c.enabled);
  if($('#bkAutoReplace'))$('#bkAutoReplace').checked=Boolean(c.auto_replace_on_anomaly);
  if($('#bkAutoPushHigh5h'))$('#bkAutoPushHigh5h').checked=c.auto_push_on_high_5h!==false;
  if($('#bkAutoClaim'))$('#bkAutoClaim').checked=Boolean(c.auto_claim_quota);
  const sel=$('#bkBatchSelect');
  if(sel&&c.batch_id&&![...sel.options].some(o=>o.value===c.batch_id)){
    const o=el('option',null,c.batch_label||c.batch_id);o.value=c.batch_id;sel.appendChild(o);
  }
  if(sel&&c.batch_id)sel.value=c.batch_id;
  if($('#bkStatusHint')){
    $('#bkStatusHint').textContent=c.configured
      ?((c.enabled?'✓ 已启用 · ':'已配置(未启用) · ')+c.username+' · 5H ≥ '+(c.min_remaining_5h_to_swap??20)+'% 自动抽健康RT上号 · 提前 '+c.default_pre_refresh_min+' 分'+(c.batch_label?(' · '+c.batch_label):''))
      :'尚未配置 agy.bykey.ai 账号（可仅用「批量 JSON 导出」）';
  }
}

async function saveBykeyConfig(){
  const b=$('#btnBkSave');b.disabled=true;b.textContent='保存中…';
  try{
    const selVal=$('#bkBatchSelect')?.value||'';
    const picked=BYKEY_BATCH_OPTS.find(x=>x.batch_id===selVal);
    const patch={
      enabled:Boolean($('#bkEnabled')?.checked),
      base_url:($('#bkBaseUrl')?.value||'').trim(),
      username:($('#bkUser')?.value||'').trim(),
      password:($('#bkPass')?.value||'').trim(),
      default_proxy_url:($('#bkProxy')?.value||'').trim(),
      auto_claim_quota:Boolean($('#bkAutoClaim')?.checked),
      auto_replace_on_anomaly:Boolean($('#bkAutoReplace')?.checked),
      auto_push_on_high_5h:Boolean($('#bkAutoPushHigh5h')?.checked),
      default_pre_refresh_min:Number($('#bkPreMin')?.value||10),
      min_remaining_5h_to_swap:Number($('#bkMin5h')?.value||20),
    };
    if(picked){
      patch.template_key=picked.template_key;
      patch.template_revision=picked.template_revision;
      patch.batch_id=picked.batch_id;
      patch.batch_label=picked.label;
    }
    const d=await jpost('/api/local/bykey/config',patch);
    if(!d.ok)throw new Error(d.error||'保存失败');
    if($('#bkPass'))$('#bkPass').value='';
    renderBykeyConfig(d.config);
    toast('agy.bykey.ai 台子配置已 DPAPI 加密保存','ok');
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='💾 保存台子配置';
}

async function fetchBykeyOptions(){
  const b=$('#btnBkFetchOpts');b.disabled=true;b.textContent='连接拉取中…';
  try{
    const d=await jpost('/api/local/bykey/options',{});
    if(d.site_status)renderBykeySiteBanner(d.site_status);
    if(!d.ok)throw new Error(d.error||'连接失败');
    BYKEY_BATCH_OPTS=d.batches||[];
    const sel=$('#bkBatchSelect');
    if(sel){
      sel.innerHTML='<option value="">自动选择首个可用批次</option>';
      for(const bt of BYKEY_BATCH_OPTS){
        const o=el('option',null,bt.label);o.value=bt.batch_id;sel.appendChild(o);
      }
      if(BYKEY_BATCH_OPTS.length)sel.value=BYKEY_BATCH_OPTS[0].batch_id;
    }
    const q=d.quota||{};
    toast('连接成功！拉取到 '+BYKEY_BATCH_OPTS.length+' 个投递批次 · 可建单='+(q.can_create?'是':'否')+' · 共享缺口='+(q.shared_available||0),'ok');
  }catch(e){
    const ss=e.data&&e.data.site_status;
    if(ss)renderBykeySiteBanner(ss);
    toast(e.message+(ss?(' ｜ 当前网站情况：'+ss.status_label):''),'err');
  }
  b.disabled=false;b.textContent='🔄 连接 & 拉取投递批次';
}

function openBykeyBatchModal(){
  $('#bkBatchOut').innerHTML='';
  openModal('#bykeyBatchModal');
}

function copyLastBykeyExportJSON(){
  if(!LAST_BYKEY_EXPORT_JSON){toast('暂无可复制的批量 JSON','err');return;}
  copyText(LAST_BYKEY_EXPORT_JSON,'已复制标准批量账号 JSON（可直接粘贴到网页端提交）');
}

async function runBykeyBatch(dryRun){
  const text=($('#bkBatchInput')?.value||'').trim();
  if(!text){toast('请粘贴至少一条 1// refresh_token','err');return;}
  const defaultProxy=($('#bkBatchProxy')?.value||'').trim();
  const out=$('#bkBatchOut');
  const b=$(dryRun?'#btnBkGenJson':'#btnBkSubmitBatch');
  b.disabled=true;
  out.innerHTML='<div class="hint">'+(dryRun?'正在用 RT 自动反查邮箱并生成标准批量 JSON…':'正在反查邮箱并调用 Open API 批量提交上号（失败时将自动诊断当前网站情况）…')+'</div>';
  try{
    const d=await jpost('/api/local/bykey/submit-batch',{text,default_proxy:defaultProxy,dry_run:dryRun});
    if(d.site_status)renderBykeySiteBanner(d.site_status);
    if(dryRun){
      const jsonStr=d.export_json||'[]';
      LAST_BYKEY_EXPORT_JSON=jsonStr;
      out.innerHTML='<div class="b valid" style="display:block;padding:8px;margin-bottom:6px">✓ 已生成 '+d.count+' 条标准批量账号 JSON（无需密码与 2FA）</div>'+
        '<div class="code-box mono" style="max-height:200px;overflow:auto">'+escHtml(jsonStr)+'</div>';
      copyText(jsonStr,'已复制 '+d.count+' 条 agy.bykey.ai 标准批量 JSON');
    }else{
      out.innerHTML='<div class="b valid" style="display:block;padding:8px;margin-bottom:6px">✓ 批量提交成功！批次任务 ID：'+escHtml(d.batch_job_id||'-')+' · 成功 '+d.submitted+' 条 · 失败 '+(d.failed||0)+' 条</div>'+
        (d.site_status?renderBykeySiteStatusHTML(d.site_status):'');
      toast('批量提交成功：'+d.submitted+' 条','ok');
    }
  }catch(e){
    const ss=e.data&&e.data.site_status;
    const fallbackJson=e.data&&e.data.export_json;
    if(ss)renderBykeySiteBanner(ss);
    let html='<div class="b revoked" style="display:block;padding:8px;margin-bottom:8px">✗ 上不了号：'+escHtml(e.message)+'</div>';
    if(ss){
      html+='<div style="margin-bottom:8px">'+renderBykeySiteStatusHTML(ss)+'</div>';
    }
    if(fallbackJson&&fallbackJson!=='[]'){
      LAST_BYKEY_EXPORT_JSON=fallbackJson;
      html+='<div class="field" style="margin-bottom:0"><div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:4px"><label style="margin:0">已自动生成标准批量 JSON 备用（可去网页端直接粘贴提交）</label><button class="sm soft" onclick="copyLastBykeyExportJSON()">📋 复制批量 JSON</button></div>'+
        '<div class="code-box mono" style="max-height:150px;overflow:auto">'+escHtml(fallbackJson)+'</div></div>';
    }
    out.innerHTML=html;
    toast('上不了号：'+e.message+(ss?(' ｜ 网站：'+ss.status_label):''),'err');
  }
  b.disabled=false;
}

function openFamilyStandbyModal(p){
  $('#famStandbyParentId').value=p.id;
  $('#famStandbyTitle').textContent='母号 '+p.email+' 备用子号 RT 队列（'+p.standby_queue_count+' 条待命）';
  $('#famStandbyHint').textContent='触发「5H 额度 ≥ '+Math.round(p.effective_min_5h_pct??20)+'% 自动抽健康 RT 推号（异常补号/空闲推号）」或「剩余 '+p.effective_pre_refresh_min+' 分钟刷新 5H」时，将自动按序跳过死号并推送下一条健康 RT。';
  const pv=$('#famStandbyPreview');
  const items=p.standby_queue_preview||[];
  pv.innerHTML=items.length
    ?('<div class="hint" style="margin-bottom:4px">当前排队中（前 '+items.length+' 条）：</div><div class="actions">'+items.map((x,i)=>'<span class="ip-badge mono">#'+(i+1)+' '+escHtml(x.email||x.rt_preview)+'</span>').join('')+'</div>')
    :'<div class="hint">当前备用队列为空，请在下方粘贴纯 1//... RT 加入待命。</div>';
  $('#famStandbyInput').value='';
  openModal('#famStandbyModal');
}

async function enqueueParentStandby(){
  const pid=$('#famStandbyParentId').value;
  const text=($('#famStandbyInput')?.value||'').trim();
  if(!text){toast('请粘贴至少一条 1// RT','err');return;}
  const b=$('#btnFamStandbyAdd');b.disabled=true;
  try{
    const d=await jpost('/api/local/family/standby/enqueue',{parent_id:pid,text});
    if(!d.ok)throw new Error(d.error||'追加失败');
    closeModal('#famStandbyModal');
    toast('已加密追加 '+d.added+' 条备用子号 RT（队列共 '+d.queue_count+' 条）','ok');
    await loadFamilyOverview();
  }catch(e){toast(e.message,'err');}
  b.disabled=false;
}

async function clearParentStandbyQueue(){
  const pid=$('#famStandbyParentId').value;
  if(!confirm('清空该母账号的全部待命子号 RT 队列？'))return;
  const d=await jpost('/api/local/family/standby/clear',{parent_id:pid});
  closeModal('#famStandbyModal');
  toast('已清空 '+(d.removed||0)+' 条待命 RT','info');
  await loadFamilyOverview();
}

async function pushStandbyChildNow(p){
  try{
    const d=await jpost('/api/local/family/standby/push-now',{parent_id:p.id});
    if(d.site_status)renderBykeySiteBanner(d.site_status);
    if(!d.ok)throw new Error(d.error||'推号失败');
    toast(d.message||('已推子号 '+d.email+' 上线'),'ok');
    await Promise.all([loadFamilyOverview(),loadPlatformState()]);
  }catch(e){
    const ss=e.data&&e.data.site_status;
    if(ss)renderBykeySiteBanner(ss);
    toast('上不了号：'+e.message,'err');
    if(ss){
      const restoredNote=e.data&&e.data.restored_rt
        ?'<div class="b valid" style="display:block;padding:8px;margin-top:8px">✓ 已自动将该健康备用 RT 放回队列头部（未丢失），待网站恢复后可重新推送。</div>'
        :'';
      showResultModal('上不了号 · 当前网站情况诊断',
        '<div class="b revoked" style="display:block;padding:8px;margin-bottom:8px">✗ '+escHtml(e.message)+'</div>'+
        renderBykeySiteStatusHTML(ss)+restoredNote);
    }
    await loadFamilyOverview();
  }
}

function renderFamilyAlerts(alerts){
  const unread=alerts.filter(a=>!a.acked);
  const wrap=$('#famAlertsWrap'), bar=$('#famAlertBar');
  if(!wrap||!bar)return;
  if(!unread.length){wrap.style.display='none';return;}
  wrap.style.display='block';
  if($('#famAlertCnt'))$('#famAlertCnt').textContent=unread.length+' 条未读提醒';
  bar.innerHTML='';
  for(const al of unread.slice(0,12)){
    const row=el('div','fam-alert '+(al.severity||'info'));
    const left=el('div');
    left.innerHTML='<b>'+escHtml(al.title||al.alert_type)+'</b><div style="opacity:.92;margin-top:2px">'+escHtml(al.message||'')+'</div>';
    row.appendChild(left);
    const acts=el('div','actions');
    if(al.alert_type==='reset_verify_required'||al.alert_type==='verify_failed'){
      const bv=el('button','sm primary','🔍 立即验 29 模型');
      bv.onclick=()=>openFamilyVerifyModal(al.parent_id,al.parent_email);
      acts.appendChild(bv);
    }
    if(al.alert_type==='can_add_child'||al.alert_type==='verified_ready_to_add'){
      const ba=el('button','sm gold','➕ 新增一次性子号');
      ba.onclick=()=>openFamilyChildModal(al.parent_id,al.parent_email,al.free_slots||5);
      acts.appendChild(ba);
    }
    if(al.alert_type==='bykey_site_issue'||al.alert_type==='bykey_submit_failed'){
      const bs=el('button','sm soft','🩺 复查网站状态');
      bs.onclick=()=>checkBykeySiteStatus();
      acts.appendChild(bs);
    }
    const bk=el('button','sm','已读');
    bk.onclick=()=>ackFamilyAlert(al.id);
    acts.appendChild(bk);
    row.appendChild(acts);
    bar.appendChild(row);
  }
}

function renderFamilyParents(parents){
  const box=$('#famGridWrap');if(!box)return;
  box.innerHTML='';
  if(!parents.length){
    box.appendChild(el('div','empty','尚未添加家庭组母账号。在上方填入母账号邮箱（可选填母号 RT）即可开始追踪 5 个一次性子号位、母号剩余可跑额度及重置全模型验证提醒。'));
    return;
  }
  const grid=el('div','fam-grid');
  for(const p of parents){
    const cardCls='fam-card'+(p.needs_reset_verify?' need-verify':(p.can_add_more_children?' ready-add':''));
    const card=el('div',cardCls);

    // Header
    const hd=el('div','card-hd');hd.style.marginBottom='0';
    const titleWrap=el('div');
    titleWrap.innerHTML='<b style="font-size:13.5px">'+escHtml(p.email)+'</b> '+
      (p.tier_label?'<span class="b valid" style="margin-left:4px">'+escHtml(p.tier_label)+'</span>':'')+
      (p.has_parent_rt?' <span class="hint mono">RT '+escHtml(p.parent_rt_preview)+'</span>':' <span class="hint">未绑母号RT</span>');
    hd.appendChild(titleWrap);

    const vBadgeMap={
      all_ok:['✅ '+p.last_verify_usable+'/'+p.last_verify_tested+' 全模型可用','valid'],
      pending_verify:['🔔 待验全 29 模型','cooldown'],
      partial_fail:['⚠ 仅 '+p.last_verify_usable+'/'+p.last_verify_tested+' 可用','revoked'],
      unverified:['未验 29 模型','standby'],
    };
    const vm=vBadgeMap[p.verify_status]||['未验证',''];
    hd.appendChild(el('span','b '+vm[1],vm[0]));
    card.appendChild(hd);

    // Runnable Quota Summary Row
    const statsRow=el('div','actions');statsRow.style.justifyContent='space-between';
    const leftStat=el('div');
    leftStat.innerHTML='<span style="font-size:18px;font-weight:700;color:#34d399">还可跑 '+Math.round(p.total_runnable_pct)+'%</span> '+
      '<span class="hint">（等效 <b>'+Number(p.equivalent_full_children||0).toFixed(2)+'</b> 个子号 · 在役剩 '+Math.round(p.active_remaining_pct)+'% + 空位 '+Math.round(p.free_slot_potential_pct)+'%）</span>';
    statsRow.appendChild(leftStat);
    statsRow.appendChild(el('span','hint mono','已消耗一次性子号：本周期 '+p.cycle_retired_children+' / 累计 '+p.total_retired_children));
    card.appendChild(statsRow);

    // Parent Self Reset Times + Live 5H Countdown + Auto-Onboard Rules
    const metaBits=[];
    if(p.parent_quota_5h_pct!=null)metaBits.push('母号 5h 剩 '+Number(p.parent_quota_5h_pct).toFixed(1)+'%');
    if(p.parent_quota_weekly_pct!=null)metaBits.push('母号周剩 '+Number(p.parent_quota_weekly_pct).toFixed(1)+'%');
    if(p.next_5h_remain_min!=null)metaBits.push('⏱ 5H刷新倒计时: 剩 '+fmtRemainMin(p.next_5h_remain_min));
    else if(p.next_5h_reset_at)metaBits.push('5h重置 '+fmtTime(p.next_5h_reset_at));
    if(p.next_weekly_reset_at)metaBits.push('周刷新 '+fmtTime(p.next_weekly_reset_at));
    if(p.effective_min_5h_pct!=null)metaBits.push('5H ≥ '+Number(p.effective_min_5h_pct).toFixed(0)+'% 自动抽健康RT上号');
    if(p.effective_pre_refresh_min>0)metaBits.push('提前 '+p.effective_pre_refresh_min+' 分钟自动上子号');
    if(p.auto_onboard_bykey)metaBits.push('自动推 agy.bykey.ai');
    if(p.note)metaBits.push('备注：'+p.note);
    if(metaBits.length){
      const mb=el('div','hint mono',metaBits.join(' · '));
      if(p.next_5h_remain_min!=null&&p.effective_pre_refresh_min>0&&p.next_5h_remain_min<=p.effective_pre_refresh_min){
        mb.style.color='#fbbf24';
      }
      card.appendChild(mb);
    }

    // 5 Disposable Child Slots Visual Grid (Spent | Active | Free)
    const slotsEl=el('div','fam-slots');
    const running=(p.children||[]).filter(c=>c.state==='active'||c.state==='standby');
    const spentCnt=Math.min(p.max_children||5,Number(p.cycle_retired_children||0));
    const maxSlots=p.max_children||5;
    for(let i=0;i<maxSlots;i++){
      if(i<spentCnt){
        const sl=el('div','fam-slot');
        sl.style.cssText='border-style:solid;border-color:rgba(148,163,184,.25);opacity:.65;text-align:center';
        sl.innerHTML='<b style="color:#94a3b8">✓ 已跑完</b><span class="hint">一次性耗尽</span>';
        slotsEl.appendChild(sl);
      }else if(i-spentCnt<running.length){
        const ch=running[i-spentCnt];
        const sl=el('div','fam-slot used');
        const rem=ch.quota_5h_pct!=null?Math.round(ch.quota_5h_pct)+'%':(ch.quota_weekly_pct!=null?Math.round(ch.quota_weekly_pct)+'%':'100%');
        sl.innerHTML='<b style="color:#6ee7b7">⚡ '+escHtml(rem)+'</b><span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="'+escHtml(ch.email)+'">'+escHtml(ch.email.split('@')[0])+'</span>';
        slotsEl.appendChild(sl);
      }else{
        const sl=el('div','fam-slot free');
        sl.textContent='+ 空位 #'+(i+1);
        sl.title='点击新增一次性子账号进组跑付';
        sl.onclick=()=>openFamilyChildModal(p.id,p.email,p.free_child_slots);
        slotsEl.appendChild(sl);
      }
    }
    card.appendChild(slotsEl);

    // Action Decision Prompt
    const pCls=p.needs_reset_verify?'warn':(p.verify_status==='partial_fail'?'err':(p.can_add_more_children?'ok':''));
    card.appendChild(el('div','fam-prompt '+pCls,p.action_prompt));

    // Action Buttons
    const ops=el('div','actions');ops.style.justifyContent='space-between';
    const leftOps=el('div','actions');
    const bAdd=el('button','sm gold','➕ 新增一次性子号 ('+p.free_child_slots+'空位)');
    bAdd.disabled=p.free_child_slots<=0;
    bAdd.onclick=()=>openFamilyChildModal(p.id,p.email,p.free_child_slots);
    leftOps.appendChild(bAdd);

    const bStandby=el('button','sm soft','📥 备用队列 ('+(p.standby_queue_count||0)+')');
    bStandby.title='追加待命子号 RT（仅需 RT，触发异常补号或提前刷新时自动推上台子）';
    bStandby.onclick=()=>openFamilyStandbyModal(p);
    leftOps.appendChild(bStandby);

    if((p.standby_queue_count||0)>0){
      const bPush=el('button','sm primary','🚀 推下一子号');
      bPush.onclick=()=>pushStandbyChildNow(p);
      leftOps.appendChild(bPush);
    }

    const bVer=el('button','sm '+(p.needs_reset_verify?'primary':'soft'),'🔍 验全 29 模型');
    bVer.onclick=()=>openFamilyVerifyModal(p.id,p.email);
    leftOps.appendChild(bVer);

    const bEdit=el('button','sm','⚙ 改规则');
    bEdit.title='回填该母账号的 5H 阈值、提前上号分钟数与开关到上方表单进行修改';
    bEdit.onclick=()=>editFamilyParent(p);
    leftOps.appendChild(bEdit);

    const bRst=el('button','sm','⏰ 标记周刷新');
    bRst.title='手动触发周额度刷新提醒（进入待验全 29 模型状态）';
    bRst.onclick=()=>triggerParentReset(p,'weekly');
    leftOps.appendChild(bRst);
    ops.appendChild(leftOps);

    const bDel=el('button','sm danger','删母号');
    bDel.onclick=()=>deleteFamilyParent(p);
    ops.appendChild(bDel);
    card.appendChild(ops);

    grid.appendChild(card);
  }
  box.appendChild(grid);
}

function editFamilyParent(p){
  if($('#famEmail'))$('#famEmail').value=p.email||'';
  if($('#famTier'))$('#famTier').value=p.tier_label||'';
  if($('#famMaxChildren'))$('#famMaxChildren').value=String(p.max_children||5);
  if($('#famParentRT'))$('#famParentRT').value='';
  if($('#famPreMin'))$('#famPreMin').value=String(p.pre_refresh_lead_minutes!=null?p.pre_refresh_lead_minutes:-1);
  if($('#famMin5hPct'))$('#famMin5hPct').value=String(p.min_5h_pct_to_auto_push!=null?p.min_5h_pct_to_auto_push:-1);
  if($('#famNote'))$('#famNote').value=p.note||'';
  if($('#famAutoVerify'))$('#famAutoVerify').checked=Boolean(p.auto_verify_on_reset);
  if($('#famAutoBykey'))$('#famAutoBykey').checked=Boolean(p.auto_onboard_bykey);
  $('#famEmail')?.scrollIntoView({behavior:'smooth',block:'center'});
  toast('已加载母号 '+p.email+' 当前规则，修改后点「+ 添加 / 更新母账号」保存（RT 留空保持不变）','info');
}

async function saveFamilyParent(){
  const email=($('#famEmail')?.value||'').trim();
  if(!email||!email.includes('@')){toast('请输入有效的母账号邮箱','err');return;}
  const b=$('#btnFamAddParent');b.disabled=true;b.textContent='保存中…';
  try{
    const min5hRaw=Number($('#famMin5hPct')?.value??-1);
    const payload={
      email,
      tier_label:($('#famTier')?.value||'').trim(),
      max_children:Number($('#famMaxChildren')?.value||5),
      parent_rt:($('#famParentRT')?.value||'').trim(),
      note:($('#famNote')?.value||'').trim(),
      auto_verify_on_reset:Boolean($('#famAutoVerify')?.checked),
      auto_onboard_bykey:Boolean($('#famAutoBykey')?.checked),
      pre_refresh_lead_minutes:Number($('#famPreMin')?.value??-1),
      min_5h_pct_to_auto_push:isNaN(min5hRaw)?-1:min5hRaw,
    };
    const d=await jpost('/api/local/family/parent',payload);
    if(!d.ok)throw new Error(d.error||'保存失败');
    $('#famEmail').value='';$('#famParentRT').value='';$('#famNote').value='';
    if($('#famPreMin'))$('#famPreMin').value='-1';
    if($('#famMin5hPct'))$('#famMin5hPct').value='-1';
    toast('母账号 '+d.parent.email+' 已保存（5H ≥ '+Math.round(d.parent.effective_min_5h_pct??20)+'% 自动上号 · 空位 '+d.parent.free_child_slots+'/'+d.parent.max_children+'）','ok');
    await loadFamilyOverview();
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='+ 添加 / 更新母账号';
}

async function deleteFamilyParent(p){
  openParentConfirmModal({
    title:'🔒 删除家庭组母账号 — 防误删二次确认',
    desc:'母账号「'+p.email+'」已启用防误删保护！删除后将移除其家庭组配置与备用队列（不会删除台子号池已有 RT）。请完成下方两步确认。',
    email:p.email,
    checkLabel:'第 1 步确认：我已知晓正在删除家庭组母账号，确认解锁删除',
    btnLabel:'🔒 确认删除家庭组母账号',
    onConfirm:async(typedEmail)=>{
      await jpost('/api/local/family/parent/delete',{id:p.id,confirm_parent_delete:true,confirm_email:typedEmail});
      toast('已通过二次确认删除母账号 '+p.email,'info');
      await loadFamilyOverview();
    },
  });
}

function openFamilyChildModal(parentId,parentEmail,freeSlots){
  $('#famChildParentId').value=parentId;
  $('#famChildTitle').textContent='为母号 '+parentEmail+' 新增一次性子账号';
  $('#famChildHint').textContent='当前剩余空位：'+freeSlots+' 个（一次性子号自动验活并推上台子跑付，跑完/封号自动淘汰释放坑位）。';
  $('#famChildBatch').value='';
  $('#famChildNote').value='';
  openModal('#famChildModal');
}

async function submitDisposableChildren(){
  const parentId=$('#famChildParentId').value;
  const text=($('#famChildBatch')?.value||'').trim();
  if(!text){toast('请粘贴至少一条 1// 子账号 RT','err');return;}
  const note=($('#famChildNote')?.value||'').trim();
  const b=$('#btnFamChildSubmit');b.disabled=true;b.textContent='验活并上号中…';
  try{
    const d=await jpost('/api/local/family/child/add',{parent_id:parentId,text,note});
    if(!d.ok)throw new Error(d.error||'添加失败');
    closeModal('#famChildModal');
    toast('已新增 '+d.healthy+' 个一次性子号（上台子 '+d.activated+' 个，母号余空位 '+d.free_slots+'）','ok');
    await Promise.all([loadFamilyOverview(),loadPlatformState()]);
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='🚀 验活并上台子跑付';
}

function openFamilyVerifyModal(parentId,parentEmail){
  $('#famVerifyParentId').value=parentId;
  $('#famVerifyTitle').textContent='验证母号 '+parentEmail+' 全部 29 个模型';
  $('#famVerifyHint').textContent='将实测全部 29 个 Antigravity 模型（约 25-40 秒）。只有全部模型都能使用时，才会放行并提醒增加一次性子账号去做跑付。';
  $('#famVerifyRT').value='';
  $('#famVerifyOutput').innerHTML='';
  openModal('#famVerifyModal');
}

async function runFamily29ModelVerify(){
  const parentId=$('#famVerifyParentId').value;
  const probeRT=($('#famVerifyRT')?.value||'').trim();
  const b=$('#btnFamVerifyRun');const out=$('#famVerifyOutput');
  b.disabled=true;b.textContent='全量验证 29 模型中…';
  out.innerHTML='<div class="hint">正在本机逐一探测全部 29 个模型，请稍候…</div>';
  try{
    const d=await jpost('/api/local/family/verify-models',{parent_id:parentId,probe_rt:probeRT});
    if(!d.ok)throw new Error(d.error||'验证失败');
    let banner=d.all_usable
      ? '<div class="b valid" style="display:block;padding:10px;margin-bottom:10px">✅ 全部 '+d.usable+'/'+d.tested+' 个模型均可用！现余 '+d.free_slots+' 个子号空位（可跑 '+Math.round(d.runnable_pct)+'%），请立即增加一次性子账号去做跑付！</div>'
      : '<div class="b revoked" style="display:block;padding:10px;margin-bottom:10px">⚠ 未全通过（仅 '+d.usable+'/'+d.tested+' 可用），暂不建议盲目新增一次性子账号。</div>';
    out.innerHTML=banner+renderVerificationResult(d.detail||{ok:true,tested:d.tested,usable:d.usable,results:[]});
    toast(d.all_usable?'全部 29 模型通过！可立即增加子账号跑付':'仅 '+d.usable+'/'+d.tested+' 可用',d.all_usable?'ok':'err');
    await loadFamilyOverview();
  }catch(e){
    out.innerHTML='<div class="b revoked" style="display:block;padding:10px">✗ '+escHtml(e.message)+'</div>';
    toast(e.message,'err');
  }
  b.disabled=false;b.textContent='🔍 开始全量验证 29 个模型';
}

async function checkFamilyResets(){
  const b=$('#btnFamCheckResets');b.disabled=true;b.textContent='巡检中…';
  try{
    const d=await jpost('/api/local/family/check-resets',{});
    toast('已巡检 '+d.checked+' 个母号 · 重置 '+d.resets_found+' · 异常补号 '+(d.anomaly_replaced||0)+' · 高5H推号 '+(d.high_5h_auto_pushed||0)+' · 提前上号 '+(d.pre_refresh_onboarded||0)+(d.auto_verified?(' · 自动验模 '+d.auto_verified):''),'ok');
    await Promise.all([loadFamilyOverview(),loadPlatformState()]);
  }catch(e){toast(e.message,'err');}
  b.disabled=false;b.textContent='🔄 巡检存活 / 重置 / 自动补号';
}

async function triggerParentReset(p,kind){
  try{
    await jpost('/api/local/family/trigger-reset',{parent_id:p.id,kind});
    toast('已标记 '+p.email+' 周额度刷新，请点击「验全 29 模型」','info');
    await loadFamilyOverview();
  }catch(e){toast(e.message,'err');}
}

async function ackFamilyAlert(id){
  await jpost('/api/local/family/alerts/ack',{id});
  await loadFamilyOverview();
}

// ---------- In-Place Self-Updater & Non-Destructive Incremental Merge Backup ----------
let LAST_UPDATE_INFO=null;
async function checkUpdatesUI(silent){
  const box=$('#updStatusBox');
  const applyBtn=$('#btnUpdApply');
  const topBtn=$('#btnCheckUpdate');
  if(!silent&&box)box.textContent='正在向更新通道检查最新版本…';
  if(!silent&&applyBtn)applyBtn.style.display='none';
  try{
    const d=await api('/api/local/update/check');
    LAST_UPDATE_INFO=d;
    if(!d.ok){
      if(!silent&&box)box.textContent='⚠ 检查更新失败\n通道：'+(d.channel_label||'-')+'\n当前版本：v'+(d.current_version||'-')+'\n原因：'+(d.error||'未知错误');
      return d;
    }
    if(d.has_update){
      if(topBtn){topBtn.className='gold sm';topBtn.textContent='⬆ 发现新版 v'+d.latest_version;}
      if(box){
        const mb=d.size?((d.size/1048576).toFixed(2)+' MB'):'-';
        box.textContent='🎉 发现新版本！可直接一键原地更新，原有账号与配置全部保留。\n\n'+
          '更新通道：'+(d.channel_label||d.channel)+'\n'+
          '当前版本：v'+d.current_version+'  →  最新版本：v'+d.latest_version+'\n'+
          '文件大小：'+mb+' · SHA-256: '+(d.sha256_short||'-')+'…\n'+
          (d.published_at?('发布时间：'+fmtTime(d.published_at)+'\n'):'')+
          (d.notes?('\n更新说明：\n'+d.notes):'');
      }
      if(applyBtn){applyBtn.style.display='inline-flex';applyBtn.disabled=false;applyBtn.textContent='🚀 立即原地更新到 v'+d.latest_version+' 并重启';}
    }else{
      if(topBtn){topBtn.className='soft sm';topBtn.textContent='⬆ 检查更新';}
      if(box){
        box.textContent='✓ 当前已是最新版本！\n\n'+
          '更新通道：'+(d.channel_label||d.channel)+'\n'+
          '当前版本：v'+d.current_version+' · 云端最新：v'+(d.latest_version||d.current_version)+'\n'+
          (d.notes?('\n版本说明：\n'+d.notes):'');
      }
      if(applyBtn)applyBtn.style.display='none';
    }
    return d;
  }catch(e){
    if(!silent&&box)box.textContent='✗ 检查更新异常：'+e.message;
    return null;
  }
}

function openUpdateModal(){
  openModal('#updateModal');
  checkUpdatesUI(false);
}

async function applySelfUpdateNow(){
  const btn=$('#btnUpdApply');
  const box=$('#updStatusBox');
  if(!btn)return;
  btn.disabled=true;btn.textContent='正在下载、SHA-256 校验并自动备份数据…';
  if(box)box.textContent='⏳ 正在下载新版程序并校验 SHA-256 完整性（同时自动备份本地 DPAPI 账号库），请勿关闭窗口…';
  try{
    const d=await jpost('/api/local/update/apply',{});
    if(!d.ok)throw new Error(d.error||'原地更新失败');
    if(box)box.textContent='✓ '+(d.message||'已完成原地更新，正在自动重启…')+(d.backup_path?('\n已自动备份至：'+d.backup_path):'');
    toast(d.message||'已完成原地更新，软件将自动重启到新版！','ok');
    const targetVer=d.target_version||'';
    setTimeout(()=>{
      const tmr=setInterval(async()=>{
        try{
          const h=await api('/health');
          if(h&&h.ok&&(!targetVer||h.version===targetVer)){
            clearInterval(tmr);
            location.reload();
          }
        }catch{}
      },900);
    },1400);
  }catch(e){
    if(box)box.textContent='✗ 更新中止（原程序与全部本地数据均完好未改动）：\n'+e.message;
    toast(e.message,'err');
    btn.disabled=false;btn.textContent='🚀 重试原地更新';
  }
}

function openBackupModal(){
  $('#bkMergeOut').innerHTML='';
  openModal('#backupModal');
}

function loadBackupFileIntoBox(input){
  const f=input&&input.files&&input.files[0];
  if(!f)return;
  const rd=new FileReader();
  rd.onload=()=>{
    $('#bkImportText').value=String(rd.result||'');
    toast('已读取文件 '+f.name+'，点击「执行增量合并更新」即可原地合并','info');
  };
  rd.readAsText(f,'utf-8');
}

async function exportVaultBundle(){
  const btn=$('#btnBkExport');
  btn.disabled=true;btn.textContent='导出中…';
  try{
    const pass=($('#bkExportPass')?.value||'').trim();
    const d=await jpost('/api/local/vault/export-bundle',{passphrase:pass});
    if(!d.ok)throw new Error(d.error||'导出失败');
    const blob=new Blob([d.content||''],{type:'application/json;charset=utf-8'});
    const a=document.createElement('a');
    a.href=URL.createObjectURL(blob);
    a.download=d.filename||'google-rt-backup.kpbackup.json';
    a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),1500);
    const c=d.counts||{};
    toast('✓ 已导出完整'+(d.encrypted?'加密':'')+'备份：账号 '+(c.accounts||0)+' · 家庭组 '+(c.family_parents||0)+' · 号池 '+(c.platform_pool||0),'ok');
  }catch(e){toast(e.message,'err');}
  btn.disabled=false;btn.textContent='💾 导出完整备份';
}

async function runVaultMergeImport(){
  const txt=($('#bkImportText')?.value||'').trim();
  if(!txt){toast('请先选择备份文件或粘贴要合并更新的账号内容','err');return;}
  const pass=($('#bkImportPass')?.value||'').trim();
  const btn=$('#btnBkMerge');
  const out=$('#bkMergeOut');
  btn.disabled=true;btn.textContent='正在备份并增量合并…';
  try{
    const d=await jpost('/api/local/vault/merge-import',{payload:txt,passphrase:pass});
    if(!d.ok)throw new Error(d.error||'合并导入失败');
    out.innerHTML='<div class="b valid" style="display:block;padding:8px 10px;line-height:1.55">'+escHtml(d.message)+
      (d.skipped_invalid?('（跳过无效行 '+d.skipped_invalid+'）'):'')+'</div>';
    toast(d.message,'ok');
    await Promise.all([loadLocalDashboard(),loadProxyConfig(),loadPlatformState(),loadFamilyOverview()]);
  }catch(e){
    out.innerHTML='<div class="err-txt">✗ '+escHtml(e.message)+'</div>';
    toast(e.message,'err');
  }
  btn.disabled=false;btn.textContent='🔄 执行增量合并更新';
}

async function boot(){
  initAgVerifyMode();
  syncCredQueueFromInput();
  try{
    const h=await api('/health');
    const concTag=Number(h.max_concurrent??0)===0?'∞ 无限制自动并发':('并发 '+h.max_concurrent);
    if($('#engineBadge'))$('#engineBadge').textContent='开源免费版 v'+(h.version||'1.0.1')+' · '+concTag;
    if($('#agMaxConc')&&h.max_concurrent!==undefined){
      const mc=String(h.max_concurrent);
      if([...$('#agMaxConc').options].some(o=>o.value===mc))$('#agMaxConc').value=mc;
      syncCredQueueFromInput();
    }
    await Promise.all([loadLocalDashboard(),loadProxyConfig(),loadPlatformState(),loadFamilyOverview(),pollSessions()]);
    checkUpdatesUI(true).catch(()=>{});
  }catch(e){
    toast('初始化本地控制台失败：'+e.message,'err');
  }
}

window.addEventListener('keydown',e=>{
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){
    e.preventDefault();
    switchTab('oauth');
    const q=$('#qOAuth');if(q){q.focus();q.select();}
  }
});
window.addEventListener('contextmenu',e=>{
  const tag=(e.target&&e.target.tagName||'').toUpperCase();
  if(tag==='INPUT'||tag==='TEXTAREA'||tag==='CODE'||tag==='PRE')return;
  const sel=window.getSelection&&String(window.getSelection()||'').trim();
  if(sel)return;
  e.preventDefault();
});
window.addEventListener('DOMContentLoaded',boot);
