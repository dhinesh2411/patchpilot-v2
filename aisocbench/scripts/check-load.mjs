import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';

const url = process.env.CHECK_ORIGIN;
const account = JSON.parse(readFileSync(process.env.CHECK_LOGIN_FILE));
if (!['127.0.0.1','localhost'].includes(new URL(url).hostname)) throw Error('This benchmark requires a local exercise.');
const login = await fetch(url+'/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:account.email,password:account.password})});
assert.equal(login.status,200);
const cookie = login.headers.get('set-cookie').split(';')[0];
const {csrfToken}=await login.json();
const times=[];
try {
 await Promise.all(Array.from({length:8},async()=>{
  for(let i=0;i<25;i++){
   const started=performance.now();
   const r=await fetch(url+['/api/cases','/api/overview','/api/metrics?days=7'][i%3],{headers:{cookie}});
   assert.equal(r.status,200);
   await r.json();
   times.push(performance.now()-started);
  }
 }));
 times.sort((a,b)=>a-b);
 const p95=Math.ceil(times[Math.ceil(.95*times.length)-1]);
 console.log(JSON.stringify({requests:times.length,concurrency:8,p95ms:p95}));
 assert.ok(p95<1000,'Exercise read target exceeded');
} finally {
 await fetch(url+'/api/logout',{method:'POST',headers:{cookie,'x-csrf-token':csrfToken}});
}
