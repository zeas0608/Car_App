// Dedicated server-only D1 table. INSERT OR IGNORE selects a single durable
// signing key even when several family members enable push simultaneously.
import {b64} from './push.js';
const select=async env=>{
 try{return await env.DB.prepare('SELECT public_key,private_jwk,subject FROM push_identity WHERE id=1').first();}
 catch(e){if(/no such table/i.test(String(e.message)))return null;throw e;}
};
const fromRow=row=>row?{VAPID_PUBLIC_KEY:row.public_key,VAPID_PRIVATE_JWK:row.private_jwk,VAPID_SUBJECT:row.subject}:null;
export async function pushConfig(env){
 const saved=fromRow(await select(env));
 if(saved)return saved;
 return env.VAPID_PUBLIC_KEY&&env.VAPID_PRIVATE_JWK&&env.VAPID_SUBJECT?{VAPID_PUBLIC_KEY:env.VAPID_PUBLIC_KEY,VAPID_PRIVATE_JWK:env.VAPID_PRIVATE_JWK,VAPID_SUBJECT:env.VAPID_SUBJECT}:null;
}
export async function ensurePushConfig(env,origin){
 const current=await pushConfig(env);
 if(current)return current;
 const url=new URL(origin);
 if(url.protocol!=='https:')throw Object.assign(Error('通知にはHTTPSが必要です'),{status:400});
 await env.DB.prepare('CREATE TABLE IF NOT EXISTS push_identity(id INTEGER PRIMARY KEY CHECK(id=1),public_key TEXT NOT NULL,private_jwk TEXT NOT NULL,subject TEXT NOT NULL)').run();
 const saved=fromRow(await select(env));if(saved)return saved;
 // Preserve existing subscriptions if their original signing key is missing.
 const existing=await env.DB.prepare('SELECT 1 AS present FROM subscriptions LIMIT 1').first();
 if(existing)throw Object.assign(Error('既存の通知登録があります。元の通知鍵を復元してください'),{status:409});
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const publicKey=b64(await crypto.subtle.exportKey('raw',pair.publicKey));
 const privateJwk=JSON.stringify(await crypto.subtle.exportKey('jwk',pair.privateKey));
 await env.DB.prepare('INSERT OR IGNORE INTO push_identity VALUES (1,?,?,?)').bind(publicKey,privateJwk,url.origin+'/').run();
 const chosen=fromRow(await select(env));if(!chosen)throw Error('Notification identity was not saved');
 return chosen;
}
