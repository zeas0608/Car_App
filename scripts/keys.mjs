import {writeFileSync} from 'node:fs';
const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const pub=Buffer.from(await crypto.subtle.exportKey('raw',pair.publicKey)).toString('base64url');
const jwk=JSON.stringify(await crypto.subtle.exportKey('jwk',pair.privateKey));
const pin=Buffer.from(crypto.getRandomValues(new Uint8Array(12))).toString('base64url');
const subject=process.argv[2];if(!subject||!/^mailto:[^\s@]+@[^\s@]+\.[^\s@]+$/.test(subject)){console.error('Usage: npm run keys -- mailto:YOUR_EMAIL');process.exit(1);}
writeFileSync('.dev.vars',`FAMILY_CODE="${pin}"\nVAPID_PUBLIC_KEY="${pub}"\nVAPID_PRIVATE_JWK='${jwk}'\nVAPID_SUBJECT="${subject}"\n`,{flag:'wx',mode:0o600});
console.log('Created .dev.vars (do not commit). Family code:',pin);
