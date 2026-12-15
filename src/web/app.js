'use strict';
const $ = id => document.getElementById(id);
const el = (name, text, cls) => {
  const n=document.createElement(name);
  if (text!=null) n.textContent=text;
  if (cls) n.className=cls;
  return n;
};
const append = (p,...children) => {p.append(...children);return p;};
const result=$('result'),impact=$('impact');
const terms=new Map(Object.entries({
  enforce:'拦截中',observe:'观察',enabled:'已开启',paused:'暂停',passive:'仅检测',
  verified:'核验通过',unknown:'未知',unchecked:'待核验',expired:'已过期',pending:'待处理',synced:'已同步',fault:'异常',
  blocked:'已拦截',ssh:'仅 SSH',host:'本机入站',block:'拦截',drop:'拦截',manual:'手动封禁',auto:'自动处罚',
  exempt:'已豁免','no-match':'未命中','outside-scope':'未接管','global-block':'全局黑名单','global-allow':'全局白名单',
  'service-block':'入口黑名单','service-allow':'入口白名单','ssh-allow':'SSH 来源限制','ssh-admin':'管理例外',
  'rate-limited':'适用限速','rate-observed':'观察限速',conditional:'按实时速率判断',unmanaged:'未接管',none:'无',
  critical:'紧急',high:'高危',warning:'警告',info:'信息',failed:'失败',accepted:'成功',full:'完整',partial:'部分',
  detailed:'详细',minimal:'精简',disabled:'禁用',fast:'快速失败',slow:'持续失败',key_mismatch:'指纹不匹配',new_key:'首次出现的指纹',
  matched:'符合基线',mismatch:'基线外指纹',unreviewed:'未审阅',unverifiable:'无法核对',applied:'已执行',
  removed:'已撤销',web_request:'网页操作申请',ban:'限时封禁 1 小时',remove_auto:'解除自动处罚',remove_manual:'解除手动封禁'
}));
const word=v=>terms.get(v)??(v===true?'是':v===false?'否':v??'—');
const date=t=>t>1e13?'永久':t?new Date(t*1000).toLocaleString('zh-CN',{hour12:false}):'—';
const num=v=>v==null?'—':v.toLocaleString('zh-CN');
const label=v=>el('span',word(v),['block','failed','critical','fault','high','expired'].includes(v)?'bad':
  ['enabled','verified','synced','accepted','enforce'].includes(v)?'good':['pending','warning','observe','unknown','unchecked'].includes(v)?'warn':'');
const addr=ip=>String(ip).replace(/\/(?:32|128)$/,'');
const listed=v=>v?.length?v.join(' · '):'—';
let token='',manage=false,tab='',rev=0,busy=false;
function message(text=''){ $('message').textContent=text;$('message').hidden=!text; }
async function api(op,data={}) {
  const res=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json','X-VPS':'6'},
    body:JSON.stringify({token,op,...data}),cache:'no-store',credentials:'omit',redirect:'error',signal:AbortSignal.timeout(22000)});
  if (!res.ok) throw Error('请求未通过验证');
  const json=await res.json();
  if (!json.ok) throw Error(json.error);
  return json.data;
}
async function run(f){
  if(busy)return;
  busy=true;message();
  try { await f(); }
  catch(e){message(e instanceof TypeError?'连接已中断。页面数据可能过期，请核实终端和 SSH 隧道。':e.message);}
  finally {busy=false;}
}
function button(text,fn,cls){
  const b=el('button',text,cls);b.type='button';
  b.addEventListener('click',()=>run(async()=>{b.disabled=true;try{await fn();}finally{b.disabled=false;}}));return b;
}
function panel(title,sub='',parent=result){
  const p=append(el('section'),el('h2',title)); if(sub)p.append(el('p',sub,'sub'));parent.append(p);return p;
}
function details(p,rows){
  const d=el('div',null,'details');
  for(const [name,value] of rows)d.append(append(el('div',null,'detail'),el('small',name),value instanceof Node?value:label(value)));
  p.append(d);
}
function stats(rows){
  const row=el('div',null,'metrics');
  for(const [k,v] of rows)row.append(append(el('div',null,'metric'),el('small',k),append(el('strong'),label(v))));
  result.append(row);
}
function grid(p,fields,rows){
  if(!rows.length){p.append(el('p','暂无记录','sub'));return;}
  const t=el('table'),body=el('tbody');
  t.append(append(el('thead'),append(el('tr'),...fields.map(x=>el('th',x)))));
  for(const row of rows){
    const tr=el('tr');
    row.forEach((val,i)=>{const td=el('td');td.dataset.label=fields[i];td.append(val instanceof Node?val:String(val??'—'));tr.append(td);});
    body.append(tr);
  }
  p.append(append(t,body));
}
function originLink(v){
  const ip=addr(v);
  if(!/^[0-9A-Fa-f:.]+$/.test(ip)||!/[.:]/.test(ip)) return v;
  return button(ip,()=>{$('ip').value=ip;$('entry').value='';return show('check');},'link');
}
function status(d){
  const g=d.ssh_pipeline||{};
  if(d.pending_until)panel('等待新 SSH 会话确认','自动撤销时间 '+date(d.pending_until)+'。请在新连接的终端菜单中确认。');
  if(!d.journal||g.capacity_warning||g.kernel_sync==='pending'||d.verification==='fault'){
    panel('需要核对防护状态',[
      !d.journal?'SSH 日志监听不可用':'',g.capacity_warning?'计数容量不足':'',
      g.kernel_sync==='pending'?'动态规则尚待同步':'',d.verification==='fault'?'规则核验异常':''
    ].filter(Boolean).join(' · ')+'。请在终端运行健康检查。');
  }
  stats([['防火墙',d.firewall],['今日认证失败 · UTC',num(d.today_failed_utc)],['自动封禁',num(d.auto_bans)],['重载后丢包',num(d.drops_since_reload)]]);
  details(panel('防护状态','策略版本 '+d.generation+'　·　上次完整检查 '+date(d.last_deep_check?.at)),[
    ['保护范围',d.mode],['完整性核验',d.verification],['SSH 端口',d.ssh],['自动防御',d.ssh_defense],
    ['SSH 日志监听',d.journal?'enabled':'不可用'],['最近事件',date(g.last_event)],
    ['上次采集延迟',g.ingest_lag_seconds==null?'—':g.ingest_lag_seconds+' 秒'],['动态规则回执',g.kernel_sync],
    ['观察命中',num(d.observed_since_reload)],['陈旧来源',num(d.stale_count)],['待处理高危及紧急事件',num((d.open_24h||[]).slice(2).reduce((a,b)=>a+b,0))]]);
  const max=Math.max(1,...d.days.map(x=>x[1]));
  grid(panel('近期趋势','按 UTC 日期统计，最近 7 个有记录的日期'),['日期','拦截报文','观察命中','认证失败','登录成功'],d.days.map(([day,drop,obs,fail,ok])=>{
    const bar=el('meter');bar.min=0;bar.max=max;bar.value=drop;bar.setAttribute('aria-label',day+' 丢包');
    return [day,append(el('div'),bar,' '+num(drop)),num(obs),num(fail),num(ok)];
  }));
  grid(panel('入口计数','从最近一次规则重载开始'),['入口','策略','命中报文'],Object.entries(d.entry_counters||{}).map(([k,v])=>[k,label(v.action),num(v.packets)]));
}
function policy(d){
  const f=d.defense;
  details(panel('生效范围','敏感变更请使用终端菜单'),[['模式',d.mode],['SSH 管理端口',d.ssh],['全局观察',d.observe],['转发 TCP',listed(d.ports)],
    ['短时阈值',f.attempts+' 次 / '+f.window+' 秒'],['持续失败阈值',f.slow_attempts+' 次 / '+f.slow_window+' 秒']]);
  grid(panel('在线名单'),['来源','动作'],d.sources.map(x=>[x,label(d.watch.includes(x)||d.observe?'observe':'block')]));
  grid(panel('单独配置的入口','同一入口上的网站会共同受到规则影响。'),['入口','观察','跳过来源','白名单条数','黑名单条数'],
    d.services.map(x=>[x.entry,word(x.observe||d.observe),listed(x.skip),x.allow.length,x.block.length]));
}
function logins(d){
  const t=d.ssh_today;
  stats([['密码失败',num(t.password_failed)],['公钥失败',num(t.publickey_failed)],['公钥成功',num(t.publickey_accepted)],['无效账号',num(t.invalid_user)]]);
  details(panel('日志覆盖','仅统计已采集的记录。公钥日志不完整时，失败计数可能偏低。'),[
    ['日志级别',d.ssh_logging?.level],['公钥失败记录',d.ssh_logging?.publickey],['日志监听',d.journal_active?'enabled':'不可用']]);
  grid(panel('最近登录','最多显示 60 条。点击来源查看入口判定。'),['时间','来源','账号','方式','结果','密钥基线','指纹','处罚回执'],
    d.logins.map(x=>[date(x.time),originLink(x.source),x.account,x.method,label(x.result),
      x.key_review==='removed'?'已移出':label(x.key_review),x.fingerprint,x.action_id?'#'+x.action_id+' '+word(x.action_state):'—']));
}
function events(d){
  grid(panel('近期事件','最近 80 组。点击来源查看规则，需恢复时通过终端菜单操作。'),['时间','级别','类别','来源或对象','详情','次数','状态'],
    d.incidents.map(x=>[date(x.time),label(x.level),word(x.kind),originLink(x.subject),x.detail,x.count,x.resolved?'已处理':'待核对']));
  panel('访问恢复','保留原 SSH 连接。待确认期间可在终端菜单按 X 撤销。失去连接后请等待超时回滚，必要时使用服务商控制台。');
}
async function preview(ip,action,id){
  impact.replaceChildren();
  const d=await api('preview',{ip,action,id});
  const p=panel(word(action)+'　·　'+ip,'策略版本 '+d.generation+'，45 秒内有效。下列为受管入口的策略推演。',impact);
  grid(p,['入口','当前','变更后','剩余原因'],d.rows.map(x=>[x.entry,label(x.before),label(x.after),word(x.reason)]));
  const apply=button('确认变更',async()=>{
    impact.replaceChildren();
    await api('apply',{receipt:d.receipt});
    await show('check');
    panel('操作完成','已重新查询该地址。请核对上方各入口的实际结果。',impact);
  },'primary');
  p.append(append(el('div',null,'actions'),apply,button('取消',()=>impact.replaceChildren())));
  p.scrollIntoView({block:'nearest'});
}
function check(d){
  const p=panel(d.source,d.verified?'已核验受管规则。下表仅说明本工具对新连接的判断，其他防火墙和代理仍可能影响访问。':'内核状态尚未核验，下表为策略推演。');
  grid(p,['入口','处置','决定原因','匹配来源','跳过来源'],d.comparison.map(x=>[x.entry,label(x.policy_action),word(x.reason),listed(x.matching_feeds),listed(x.excluded_feeds)]));
  details(p,[['全局黑名单',listed(d.matching_block)],['全局白名单',listed(d.matching_allow)],['所选入口黑名单',listed(d.service_block)],['所选入口白名单',listed(d.service_allow)]]);
  const q=panel('限时与自动处罚',manage?'仅支持单地址限时操作。永久规则、网段和其他高风险变更请在终端处理。':'当前为只读会话。');
  grid(q,['编号','范围','来源','到期','操作'],d.actions.map(({entry:b,id})=>
    [id,b.network,word(b.kind),date(b.until),manage&&b.until<1e13&&addr(b.network)===d.source?
      button('预演解除',()=>preview(d.source,'remove_'+b.kind,id),'link'):'—']));
  if(manage&&!d.actions.some(a=>a.entry.kind==='manual'))q.append(button('预演限时封禁 1 小时',()=>preview(d.source,'ban')));
}
async function show(next=tab,poll=false){
  tab=next;const i=++rev;
  const nav=document.querySelectorAll('nav button');
  nav.forEach(b=>{if(b.dataset.tab===next){b.setAttribute('aria-current','page');$('title').textContent=b.textContent;}else b.removeAttribute('aria-current');});
  $('lookup').hidden=tab!=='check';
  if(!poll){result.replaceChildren();impact.replaceChildren();$('stamp').textContent='';}
  if(tab==='check'&&!$('ip').value.trim()){panel('按入口对比规则','可选填 host/tcp/443 或 dnat/udp/53。默认从受管 SSH 入口开始。');return;}
  const d=await api(poll?'poll':tab,tab==='check'?{ip:$('ip').value.trim(),entry:$('entry').value.trim()||null}:{});
  if(i!==rev)return;
  result.replaceChildren();
  ({status,check,events,policy,logins})[tab](d);
  $('stamp').textContent=(tab==='status'?'每 15 秒刷新　·　':'')+'采样 '+date(d.sampled_at||Date.now()/1000);
}
$('login').onsubmit=e=>{e.preventDefault();run(async()=>{
  const code=$('code').value.trim();$('code').value='';
  const r=await api('pair',{token:code});
  token=r.token;manage=r.manage;
  $('role').textContent=manage?'限时管理':'只读会话';
  $('shell').hidden=false;$('quit').hidden=false;$('pair').hidden=true;
  await show('status');
});};
$('lookup').onsubmit=e=>{e.preventDefault();run(()=>show('check'));};
for(const input of [$('ip'),$('entry')])input.oninput=()=>{rev++;result.replaceChildren();impact.replaceChildren();};
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>run(()=>show(b.dataset.tab)));
$('refresh').onclick=()=>run(()=>show());
$('quit').onclick=()=>run(async()=>{
  try{await api('logout');}finally{token='';$('shell').remove();$('quit').remove();$('role').textContent='会话已关闭';message('当前页面已退出。重新访问请在终端开启新会话。');}
});
setInterval(()=>{if(token&&tab==='status'&&!document.hidden&&!busy)run(()=>show('status',true));},15000);
