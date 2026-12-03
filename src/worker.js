import {allowedEndpoint,sendPush,unb64,b64,bytes} from './push.js';
import {pushConfig,ensurePushConfig} from './push-config.js';
const now=()=>Date.now();const id=()=>crypto.randomUUID();const fail=(status,message)=>{throw Object.assign(new Error(message),{status});};
const json=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
const sha=async s=>b64(await crypto.subtle.digest('SHA-256',bytes(s)));
const q=(env,sql,...args)=>env.DB.prepare(sql).bind(...args);
const all=async(env,sql,...args)=>(await q(env,sql,...args).all()).results;
const run=(env,sql,...args)=>q(env,sql,...args).run();
const one=(env,sql,...args)=>q(env,sql,...args).first();
const changes=r=>r.meta.changes;
async function body(req){if((req.headers.get('content-type')||'').split(';')[0]!=='application/json')fail(415,'JSONが必要です');const t=await req.text();if(t.length>16000)fail(413,'入力が長すぎます');try{const v=JSON.parse(t);if(!v||Array.isArray(v)||typeof v!=='object')throw Error();return v;}catch{fail(400,'入力が不正です');}}
const codeless=env=>!env.FAMILY_CODE&&env.ALLOW_CODELESS==='true';
async function checkCode(req,env,code){if(!codeless(env)&&(!env.FAMILY_CODE||env.FAMILY_CODE.length<12))fail(503,'管理者による初期設定が必要です');const t=now(), ip=req.headers.get('CF-Connecting-IP')||'local';const key=await sha(`${ip}:${Math.floor(t/900000)}`);const hit=await one(env,'INSERT INTO login_limits VALUES (?,1,?) ON CONFLICT(bucket) DO UPDATE SET attempts=attempts+1 RETURNING attempts',key,t+900000);if(hit.attempts>20)fail(429,'しばらくしてから再試行してください');if(!codeless(env)&&(typeof code!=='string'||await sha(code)!==await sha(env.FAMILY_CODE)))fail(403,'家族コードが違います');}
async function auth(req,env){const token=(req.headers.get('Authorization')||'').replace(/^Bearer /,'');if(!/^[A-Za-z0-9_-]{43}$/.test(token))fail(401,'名前を選び直してください');const hash=await sha(token), member=await one(env,'SELECT m.id,m.name FROM sessions s JOIN members m ON m.id=s.member_id WHERE s.token=? AND s.expires>? AND m.active=1',hash,now());if(!member)fail(401,'名前を選び直してください');return {...member,hash};}
function range(b){if(!Number.isSafeInteger(b.start)||!Number.isSafeInteger(b.end)||b.start>=b.end||b.start<now()-60000||b.end>now()+366*86400000)fail(400,'未来の開始日時と終了日時を正しく指定してください（1年以内）');return [b.start,b.end];}
async function state(env,m){const results=await env.DB.batch([
 q(env,'SELECT id,name FROM members WHERE active=1 ORDER BY rowid'),
 q(env,'SELECT u.id,u.member_id,m.name,u.started FROM usage u JOIN members m ON m.id=u.member_id WHERE u.ended IS NULL'),
 q(env,'SELECT r.*,m.name FROM reservations r JOIN members m ON m.id=r.member_id WHERE r.end>? ORDER BY r.start LIMIT 200',now()),
 q(env,'SELECT u.*,m.name,e.name AS ended_name FROM usage u JOIN members m ON m.id=u.member_id LEFT JOIN members e ON e.id=u.ended_by WHERE u.ended IS NOT NULL ORDER BY u.started DESC LIMIT 100')]);
 let push=null;try{push=await pushConfig(env);}catch{console.error('push config read failed');}
 return {me:{id:m.id,name:m.name},members:results[0].results,usage:results[1].results[0]||null,reservations:results[2].results,history:results[3].results,pushKey:push?.VAPID_PUBLIC_KEY||null,pushSetup:'auto-v3'};}
async function api(req,env){const p=new URL(req.url).pathname,method=req.method;if(method!=='GET'&&method!=='POST')fail(405,'操作できません');
 if(method==='POST'&&req.headers.get('Origin')&&req.headers.get('Origin')!==new URL(req.url).origin)fail(403,'不正なアクセス');
 if(p==='/api/join'&&method==='GET'){return json(codeless(env)?{codeRequired:false,members:await all(env,'SELECT id,name FROM members WHERE active=1 ORDER BY rowid')}:{codeRequired:true});}
 if(p==='/api/join'&&method==='POST'){const b=await body(req);await checkCode(req,env,b.code);return json({members:await all(env,'SELECT id,name FROM members WHERE active=1 ORDER BY rowid')});}
 if(p==='/api/login'&&method==='POST'){const b=await body(req);await checkCode(req,env,b.code);if(!await one(env,'SELECT id FROM members WHERE id=? AND active=1',String(b.memberId)))fail(400,'使用者を選択してください');const token=b64(crypto.getRandomValues(new Uint8Array(32)));await run(env,'INSERT INTO sessions VALUES (?,?,?)',await sha(token),b.memberId,now()+365*86400000);return json({token});}
 const m=await auth(req,env);if(p==='/api/state'&&method==='GET')return json(await state(env,m));if(method!=='POST')fail(404,'見つかりません');const b=await body(req);const t=now();
 if(p==='/api/push-init'){const config=await ensurePushConfig(env,new URL(req.url).origin);return json({pushKey:config.VAPID_PUBLIC_KEY});}
 switch(p){
 case '/api/start':{
 const acknowledged=typeof b.ackReservationId==='string'?b.ackReservationId:'';
 const started=await run(env,'INSERT INTO usage(id,member_id,started) SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM reservations WHERE member_id<>? AND start<=? AND end>? AND id<>?)',id(),m.id,t,m.id,t,t,acknowledged);
 if(!changes(started)){
  const conflict=await one(env,'SELECT r.id,r.start,r.end,m.name FROM reservations r JOIN members m ON m.id=r.member_id WHERE r.member_id<>? AND r.start<=? AND r.end>? AND r.id<>? ORDER BY r.start LIMIT 1',m.id,t,t,acknowledged);
  if(conflict)return json({error:'他の家族の予約時間中です',code:'reservation_caution',conflict},409);
  fail(409,'予約状況が変わりました。もう一度使用開始を押してください');
 }
 break;}
 case '/api/end':if(!changes(await run(env,'UPDATE usage SET ended=?,ended_by=? WHERE id=? AND ended IS NULL AND (member_id=? OR ?=1)',t,m.id,String(b.id),m.id,b.force===true?1:0)))fail(409,'使用状況が変わりました。もう一度確認してください');break;
 case '/api/reserve':{const [s,e]=range(b);await run(env,'INSERT INTO reservations VALUES (?,?,?,?)',id(),m.id,s,e);break;}
 case '/api/reschedule':{const [s,e]=range(b);if(!changes(await run(env,'UPDATE reservations SET start=?,end=? WHERE id=? AND member_id=? AND start>?',s,e,String(b.id),m.id,t)))fail(409,'開始済み、または変更できない予約です');break;}
 case '/api/cancel':if(!changes(await run(env,'DELETE FROM reservations WHERE id=? AND member_id=?',String(b.id),m.id)))fail(409,'削除できない予約です');break;
 case '/api/member-add':case '/api/member-rename':{const name=typeof b.name==='string'?b.name.trim():'';if(!name||name.length>24)fail(400,'名前は1〜24文字で入力してください');if(p.endsWith('add'))await run(env,'INSERT INTO members VALUES (?,?,1)',id(),name);else if(!changes(await run(env,'UPDATE members SET name=? WHERE id=? AND active=1',name,String(b.id))))fail(404,'家族が見つかりません');break;}
 case '/api/member-remove':{const target=String(b.id);if(target===m.id)fail(400,'自分自身は削除できません');const r=await env.DB.batch([q(env,'UPDATE members SET active=0 WHERE id=? AND active=1 AND NOT EXISTS(SELECT 1 FROM usage WHERE member_id=? AND ended IS NULL)',target,target),q(env,'DELETE FROM reservations WHERE member_id=? AND EXISTS(SELECT 1 FROM members WHERE id=? AND active=0)',target,target),q(env,'DELETE FROM sessions WHERE member_id=? AND EXISTS(SELECT 1 FROM members WHERE id=? AND active=0)',target,target),q(env,'DELETE FROM subscriptions WHERE member_id=? AND EXISTS(SELECT 1 FROM members WHERE id=? AND active=0)',target,target)]);if(!changes(r[0]))fail(409,'使用中の家族は削除できません');break;}
 case '/api/push':{if(!await pushConfig(env))fail(503,'通知の初期設定が必要です');const sub=b.subscription;if(!sub||!allowedEndpoint(sub.endpoint)||typeof sub.keys?.p256dh!=='string'||typeof sub.keys?.auth!=='string')fail(400,'通知先が不正です');try{if(unb64(sub.keys.p256dh).length!==65||unb64(sub.keys.auth).length!==16)throw Error();}catch{fail(400,'通知キーが不正です');}await run(env,'INSERT INTO subscriptions VALUES (?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET member_id=excluded.member_id,p256dh=excluded.p256dh,auth=excluded.auth,reminder=excluded.reminder',sub.endpoint,m.id,sub.keys.p256dh,sub.keys.auth,b.reminder===false?0:1);break;}
 case '/api/push-off':await run(env,'DELETE FROM subscriptions WHERE endpoint=? AND member_id=?',String(b.endpoint),m.id);break;
 case '/api/logout':await env.DB.batch([q(env,'DELETE FROM subscriptions WHERE endpoint=? AND member_id=?',String(b.endpoint||''),m.id),q(env,'DELETE FROM sessions WHERE token=?',m.hash)]);return json({ok:true});
 default:fail(404,'見つかりません');}
 return json(await state(env,m));}
export async function scheduled(env,t=now()){
 const config=await pushConfig(env);if(!config)return;
 const reminders=await all(env,`SELECT r.id,r.start,m.name,s.endpoint,s.p256dh,s.auth,'remind' AS kind FROM reservations r JOIN members m ON m.id=r.member_id JOIN subscriptions s ON s.member_id=r.member_id WHERE m.active=1 AND s.reminder=1 AND r.start>? AND r.start<=?`,t,t+600000);
 const conflicts=await all(env,`SELECT r.id,r.start,m.name,s.endpoint,s.p256dh,s.auth,'conflict' AS kind FROM reservations r JOIN members m ON m.id=r.member_id JOIN usage u ON u.ended IS NULL AND u.member_id<>r.member_id AND u.started<=r.start JOIN subscriptions s ON s.member_id=u.member_id WHERE m.active=1 AND r.start<=? AND r.start>? AND r.end>?`,t,t-600000,t);
 for(const n of [...conflicts,...reminders].slice(0,30)){const event=`${n.kind}:${n.id}:${n.start}`;if(!changes(await run(env,'INSERT OR IGNORE INTO notifications VALUES (?,?,?)',event,n.endpoint,t)))continue;const time=new Intl.DateTimeFormat('ja-JP',{timeZone:'Asia/Tokyo',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(n.start);const payload={title:n.kind==='conflict'?'他の家族の予約時間になりました':'もうすぐ予約時間です',body:n.kind==='conflict'?`${n.name}さんの予約が${time}から開始されています。`:`あなたの車の予約は${time}からです。`,tag:event};try{const status=await sendPush(config,n,payload);if(status===404||status===410)await run(env,'DELETE FROM subscriptions WHERE endpoint=?',n.endpoint);else if(status<200||status>=300){await run(env,'DELETE FROM notifications WHERE event=? AND endpoint=?',event,n.endpoint);console.error('push status',status);}}catch(e){await run(env,'DELETE FROM notifications WHERE event=? AND endpoint=?',event,n.endpoint);console.error('push failed',e.message);}}
 if(new Date(t).getUTCMinutes()===0)await env.DB.batch([q(env,'DELETE FROM notifications WHERE created<?',t-7*86400000),q(env,'DELETE FROM sessions WHERE expires<?',t),q(env,'DELETE FROM login_limits WHERE expires<?',t)]);
}
export default {async fetch(req,env){const url=new URL(req.url);if(!url.pathname.startsWith('/api/'))return env.ASSETS.fetch(req);try{return await api(req,env);}catch(e){if(e.status)return json({error:e.message},e.status);const message=String(e.message);if(message.includes('reservation_overlap'))return json({error:'他の予約と時間が重なっています'},409);if(message.includes('one_active_usage')||message.includes('UNIQUE constraint failed: index'))return json({error:'すでに誰かが使用中です'},409);console.error(message);return json({error:'サーバーで問題が発生しました。再度お試しください'},500);}},scheduled(event,env,ctx){ctx.waitUntil(scheduled(env));}};
