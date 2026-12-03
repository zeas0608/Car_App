const enc = new TextEncoder();
export const bytes = s => enc.encode(s);
export const b64 = a => btoa(String.fromCharCode(...new Uint8Array(a))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
export const unb64 = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)), c=>c.charCodeAt(0));
export const concat=(...parts)=>{const out=new Uint8Array(parts.reduce((n,p)=>n+p.byteLength,0));let i=0;for(const p of parts){out.set(new Uint8Array(p),i);i+=p.byteLength;}return out;};
async function hkdf(ikm,salt,info,length){const key=await crypto.subtle.importKey('raw',ikm,'HKDF',false,['deriveBits']);return new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt,info},key,length*8));}
export async function encryptPush(sub,payload){
 const client=unb64(sub.p256dh), auth=unb64(sub.auth), salt=crypto.getRandomValues(new Uint8Array(16));
 const clientKey=await crypto.subtle.importKey('raw',client,{name:'ECDH',namedCurve:'P-256'},false,[]);
 const pair=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);
 const pub=new Uint8Array(await crypto.subtle.exportKey('raw',pair.publicKey));
 const shared=await crypto.subtle.deriveBits({name:'ECDH',public:clientKey},pair.privateKey,256);
 const ikm=await hkdf(shared,auth,concat(bytes('WebPush: info\0'),client,pub),32);
 const key=await hkdf(ikm,salt,bytes('Content-Encoding: aes128gcm\0'),16), iv=await hkdf(ikm,salt,bytes('Content-Encoding: nonce\0'),12);
 const plaintext=concat(bytes(JSON.stringify(payload)),new Uint8Array([2]));if(plaintext.length>3993)throw Error('push too large');
 const aes=await crypto.subtle.importKey('raw',key,'AES-GCM',false,['encrypt']);
 const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv},aes,plaintext);
 return concat(salt,new Uint8Array([0,0,16,0,pub.length]),pub,cipher);
}
export function allowedEndpoint(endpoint){try{const u=new URL(endpoint);return u.protocol==='https:'&&!u.username&&!u.password&&!u.port&&(['fcm.googleapis.com','updates.push.services.mozilla.com','push.services.mozilla.com','web.push.apple.com'].includes(u.hostname)||u.hostname.endsWith('.push.apple.com')||u.hostname.endsWith('.notify.windows.com'));}catch{return false;}}
export async function sendPush(env,sub,payload){
 if(!allowedEndpoint(sub.endpoint))return 410;
 const jwk=JSON.parse(env.VAPID_PRIVATE_JWK);const key=await crypto.subtle.importKey('jwk',jwk,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
 const h=b64(bytes(JSON.stringify({typ:'JWT',alg:'ES256'}))),p=b64(bytes(JSON.stringify({aud:new URL(sub.endpoint).origin,exp:Math.floor(Date.now()/1000)+3600,sub:env.VAPID_SUBJECT})));
 const sig=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,bytes(`${h}.${p}`));
 const body=await encryptPush(sub,payload);
 const res=await fetch(sub.endpoint,{method:'POST',redirect:'error',headers:{Authorization:`vapid t=${h}.${p}.${b64(sig)}, k=${env.VAPID_PUBLIC_KEY}`,'Content-Encoding':'aes128gcm','Content-Type':'application/octet-stream',TTL:'300',Urgency:'high'},body});return res.status;
}
