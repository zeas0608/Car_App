'use strict';
const $=id=>document.getElementById(id);
const b64=buf=>btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
$('generate').addEventListener('click',async()=>{
 const email=$('email').value.trim();
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)){ $('status').textContent='有効なメールアドレスを入力してください。';return; }
 $('generate').disabled=true;
 try{
  const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const values={VAPID_PUBLIC_KEY:b64(await crypto.subtle.exportKey('raw',pair.publicKey)),VAPID_PRIVATE_JWK:JSON.stringify(await crypto.subtle.exportKey('jwk',pair.privateKey)),VAPID_SUBJECT:'mailto:'+email};
  for(const [name,value] of Object.entries(values)){
   const box=document.createElement('div');box.className='field';
   const label=document.createElement('label');label.textContent=name;
   const area=document.createElement('textarea');area.value=value;area.readOnly=true;area.rows=name==='VAPID_PRIVATE_JWK'?5:2;area.spellcheck=false;area.autocomplete='off';area.setAttribute('aria-label',name);
   const button=document.createElement('button');button.className='secondary wide';button.textContent='値をコピー';
   button.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(area.value);$('status').textContent=name+' をコピーしました。';}catch{area.focus();area.select();$('status').textContent='選択した値をコピーしてください。';}});
   box.append(label,area,button);$('fields').append(box);
  }
  $('keys').hidden=false;$('status').textContent='生成しました。下の3つを登録してください。';
 }catch(e){$('status').textContent='生成できません。HTTPSのページでChromeまたはSafariを使ってください。';$('generate').disabled=false;}
});
$('clear').addEventListener('click',()=>{$('fields').replaceChildren();$('keys').hidden=true;$('email').value='';$('status').textContent='画面から消去しました。';});
