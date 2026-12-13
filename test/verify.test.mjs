import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { verifyWebhook,verifyHmac,verifyGitHub,providers } from '../dist/index.js';
const now=1760270400;
const raw=Buffer.from('{"message":"こんにちは 🌍","amount":1.50}\n');
const plain='test-only-secret-not-a-production-key';
const key=Buffer.from('01234567890123456789012345678901');
const standard='whsec_'+key.toString('base64');
const mac=(secret,message,hash='sha256',encoding='hex')=>createHmac(hash,secret).update(message).digest(encoding);
const join=(prefix,body)=>Buffer.concat([Buffer.from(prefix),body]);
function fixture(provider,body=raw,time=now,override){
  let secret=override??plain,headers={};
  const svix=['svix','clerk','resend'].includes(provider);
  if(['standard','polar-standard','svix','clerk','resend','gitlab','polar'].includes(provider)){
    secret=override??(provider==='polar'?plain:standard);
    const stem=svix?'svix':'webhook',id='msg_123';
    const signing=provider==='polar'?secret:Buffer.from(secret.slice(6),'base64');
    headers={[stem+'-id']:id,[stem+'-timestamp']:String(time),[stem+'-signature']:'v1,'+mac(signing,join(id+'.'+time+'.',body),'sha256','base64')};
  }else if(provider==='stripe'||provider==='paystack'||provider==='paddle'){
    const p=provider==='paddle',ps=provider==='paystack';
    if(ps)secret=override??'whsec_test-only-paystack';
    const digest=mac(secret,join(time+(p?':':'.'),body),ps?'sha512':'sha256');
    headers[p?'paddle-signature':ps?'paystack-signature':'stripe-signature']=p?'ts='+time+';h1='+digest:'t='+time+',v1='+(ps?'whk_test:':'')+digest;
  }else if(provider==='slack'){
    headers={'x-slack-request-timestamp':String(time),'x-slack-signature':'v0='+mac(secret,join('v0:'+time+':',body))};
  }else{
    const names={github:'x-hub-signature-256',shopify:'x-shopify-hmac-sha256','paystack-legacy':'x-paystack-signature',flutterwave:'flutterwave-signature',razorpay:'x-razorpay-signature',lemonsqueezy:'x-signature',linear:'linear-signature'};
    if(provider==='linear')body=Buffer.from(JSON.stringify({webhookTimestamp:time*1000,message:'hello 🌍'}));
    const digest=mac(secret,body,provider==='paystack-legacy'?'sha512':'sha256',['shopify','flutterwave'].includes(provider)?'base64':'hex');
    headers[names[provider]]=(provider==='github'?'sha256=':'')+digest;
  }
  return {provider,body,headers,secret,now};
}
const sigName=o=>Object.keys(o.headers).find(k=>k.includes('signature')||k.includes('hmac'));
for(const provider of providers){
  test(provider+' accepts independently signed bytes',async()=>assert.equal((await verifyWebhook(fixture(provider))).valid,true));
  test(provider+' rejects modified body',async()=>{const f=fixture(provider);assert.equal((await verifyWebhook({...f,body:Buffer.concat([f.body,Buffer.from(' ')])})).valid,false)});
  test(provider+' rejects wrong secret',async()=>{const f=fixture(provider),wrong=f.secret.startsWith('whsec_')&&['standard','polar-standard','svix','clerk','resend','gitlab'].includes(provider)?'whsec_'+Buffer.alloc(32,99).toString('base64'):'incorrect';assert.equal((await verifyWebhook({...f,secret:wrong})).valid,false)});
  test(provider+' handles rotation',async()=>{const f=fixture(provider),wrong=['standard','polar-standard','svix','clerk','resend','gitlab'].includes(provider)?'whsec_'+Buffer.alloc(32,99).toString('base64'):'incorrect';assert.equal((await verifyWebhook({...f,secret:[wrong,f.secret]})).valid,true)});
  test(provider+' rejects missing signature',async()=>{const f=fixture(provider);delete f.headers[sigName(f)];assert.equal((await verifyWebhook(f)).valid,false)});
  test(provider+' supports mixed-case headers',async()=>{const f=fixture(provider);f.headers=Object.fromEntries(Object.entries(f.headers).map(([k,v])=>[k.toUpperCase(),v]));assert.equal((await verifyWebhook(f)).valid,true)});
  test(provider+' supports Fetch Headers',async()=>{const f=fixture(provider);assert.equal((await verifyWebhook({...f,headers:new Headers(f.headers)})).valid,true)});
  test(provider+' rejects duplicate case-insensitive header',async()=>{const f=fixture(provider),k=sigName(f);f.headers[k.toUpperCase()]=f.headers[k];assert.equal((await verifyWebhook(f)).valid,false)});
  test(provider+' rejects empty secret',async()=>assert.equal((await verifyWebhook({...fixture(provider),secret:''})).valid,false));
}
const timed=['stripe','paystack','paddle','slack','linear','polar','polar-standard','standard','svix','clerk','resend','gitlab'];
for(const provider of timed){
  test(provider+' rejects old timestamp',async()=>assert.equal((await verifyWebhook(fixture(provider,raw,now-3601))).code,'TIMESTAMP_EXPIRED'));
  test(provider+' rejects future timestamp',async()=>assert.equal((await verifyWebhook(fixture(provider,raw,now+3601))).code,'TIMESTAMP_EXPIRED'));
}
test('GitHub published HMAC example',async()=>{
  assert.equal((await verifyGitHub({body:'Hello, World!',secret:"It's a Secret to Everybody",signature:'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17'})).valid,true);
});
test('Slack documented signing scheme',async()=>{
  const body='token=xyzz0WbapA4bVCDEFasx0q6G&team_id=T1DC2JH3J';
  const secret='8f742231b10e8888abcd99yyyzzz85a5',time=1531420618;
  const signature='v0='+mac(secret,'v0:'+time+':'+body);
  assert.equal((await verifyWebhook({provider:'slack',body,secret,now:time,headers:{'x-slack-request-timestamp':String(time),'x-slack-signature':signature}})).valid,true);
});
test('binary non-UTF8 bytes preserved',async()=>assert.equal((await verifyWebhook(fixture('github',Buffer.from([0,255,195,40])))).valid,true));
test('ArrayBuffer input',async()=>{const f=fixture('github');assert.equal((await verifyWebhook({...f,body:Uint8Array.from(f.body).buffer})).valid,true)});
test('UTF8 string input',async()=>{const f=fixture('github');assert.equal((await verifyWebhook({...f,body:f.body.toString('utf8')})).valid,true)});
test('invalid body object',async()=>assert.equal((await verifyWebhook({...fixture('github'),body:{}})).code,'INVALID_BODY'));
test('body length bounded',async()=>assert.equal((await verifyWebhook({...fixture('github'),body:Buffer.alloc(2*1024*1024+1)})).code,'INVALID_BODY'));
test('unknown provider rejected',async()=>assert.equal((await verifyWebhook({...fixture('github'),provider:'unknown'})).code,'UNSUPPORTED_PROVIDER'));
test('unknown inherited provider rejected',async()=>assert.equal((await verifyWebhook({...fixture('github'),provider:'constructor'})).code,'UNSUPPORTED_PROVIDER'));
test('oversized signature header',async()=>assert.equal((await verifyWebhook({...fixture('github'),headers:{'x-hub-signature-256':'a'.repeat(8193)}})).code,'INVALID_HEADER'));
test('duplicate array header rejected',async()=>{const f=fixture('github');const k=sigName(f);f.headers[k]=[f.headers[k],f.headers[k]];assert.equal((await verifyWebhook(f)).code,'INVALID_HEADER')});
test('single array header accepted',async()=>{const f=fixture('github');const k=sigName(f);f.headers[k]=[f.headers[k]];assert.equal((await verifyWebhook(f)).valid,true)});
test('malformed hex',async()=>assert.equal((await verifyWebhook({...fixture('github'),headers:{'x-hub-signature-256':'sha256='+ 'z'.repeat(64)}})).code,'INVALID_ENCODING'));
test('GitHub SHA1 never accepted',async()=>{const f=fixture('github');f.headers={'x-hub-signature':'sha1='+mac(plain,raw,'sha1')};assert.equal((await verifyWebhook(f)).valid,false)});
test('malformed base64',async()=>assert.equal((await verifyWebhook({...fixture('shopify'),headers:{'x-shopify-hmac-sha256':'===='}})).code,'INVALID_ENCODING'));
test('base64 unpadded accepted',async()=>{const f=fixture('shopify');f.headers['x-shopify-hmac-sha256']=f.headers['x-shopify-hmac-sha256'].replace(/=+$/,'');assert.equal((await verifyWebhook(f)).valid,true)});
test('base64 URL alphabet rejected',async()=>assert.equal((await verifyWebhook({...fixture('shopify'),headers:{'x-shopify-hmac-sha256':'_'.repeat(43)}})).valid,false));
test('too many keys',async()=>assert.equal((await verifyWebhook({...fixture('github'),secret:Array(9).fill(plain)})).code,'INVALID_SECRET'));
test('invalid standard secret',async()=>assert.equal((await verifyWebhook({...fixture('standard'),secret:'whsec_%%%'})).code,'INVALID_SECRET'));
test('missing standard secret prefix',async()=>assert.equal((await verifyWebhook({...fixture('standard'),secret:standard.slice(6)})).code,'INVALID_SECRET'));
test('duplicate timestamp rejected',async()=>{const f=fixture('stripe');f.headers['stripe-signature']+=',t='+now;assert.equal((await verifyWebhook(f)).code,'INVALID_HEADER')});
test('signature rotation entries',async()=>{const f=fixture('stripe');f.headers['stripe-signature']+=' ,v1='+'0'.repeat(64);assert.equal((await verifyWebhook(f)).valid,true)});
test('unknown version is not accepted',async()=>{const f=fixture('stripe');f.headers['stripe-signature']=f.headers['stripe-signature'].replace('v1=','v0=');assert.equal((await verifyWebhook(f)).valid,false)});
test('standard rotation entries',async()=>{const f=fixture('standard');f.headers['webhook-signature']='v1,'+Buffer.alloc(32).toString('base64')+' '+f.headers['webhook-signature'];assert.equal((await verifyWebhook(f)).valid,true)});
test('standard missing id',async()=>{const f=fixture('standard');delete f.headers['webhook-id'];assert.equal((await verifyWebhook(f)).code,'MISSING_ID')});
test('standard invalid id',async()=>{const f=fixture('standard');f.headers['webhook-id']='ambiguous.id';assert.equal((await verifyWebhook(f)).code,'INVALID_ID')});
test('invalid timestamp syntax',async()=>{const f=fixture('slack');f.headers['x-slack-request-timestamp']='1e9';assert.equal((await verifyWebhook(f)).code,'INVALID_TIMESTAMP')});
test('clock options reject NaN',async()=>assert.equal((await verifyWebhook({...fixture('stripe'),now:NaN})).code,'INVALID_OPTIONS'));
test('clock tolerance cannot be disabled with Infinity',async()=>assert.equal((await verifyWebhook({...fixture('stripe'),toleranceSeconds:Infinity})).code,'INVALID_OPTIONS'));
test('Paddle default tolerance 5 seconds',async()=>{assert.equal((await verifyWebhook(fixture('paddle',raw,now-5))).valid,true);assert.equal((await verifyWebhook(fixture('paddle',raw,now-6))).code,'TIMESTAMP_EXPIRED')});
test('Linear default tolerance 60 seconds',async()=>{assert.equal((await verifyWebhook(fixture('linear',raw,now-60))).valid,true);assert.equal((await verifyWebhook(fixture('linear',raw,now-61))).code,'TIMESTAMP_EXPIRED')});
test('Paystack legacy not accepted in current mode',async()=>{const f=fixture('paystack-legacy');assert.equal((await verifyWebhook({...f,provider:'paystack'})).valid,false)});
test('Flutterwave static secret not accepted as HMAC',async()=>assert.equal((await verifyWebhook({...fixture('flutterwave'),headers:{'verif-hash':plain}})).valid,false));
test('GitLab static token not accepted as HMAC',async()=>assert.equal((await verifyWebhook({...fixture('gitlab'),headers:{'x-gitlab-token':plain}})).valid,false));
test('Polar modes do not silently fall back',async()=>{const f=fixture('polar-standard');assert.equal((await verifyWebhook({...f,provider:'polar'})).valid,false)});
test('linear signed body requires timestamp',async()=>{const body=Buffer.from('{}');assert.equal((await verifyWebhook({provider:'linear',body,secret:plain,now,headers:{'linear-signature':mac(plain,body)}})).code,'MISSING_TIMESTAMP')});
test('custom SHA256 hex',async()=>assert.equal((await verifyHmac({body:raw,secret:plain,signature:mac(plain,raw)})).valid,true));
test('custom SHA512 base64',async()=>assert.equal((await verifyHmac({body:raw,secret:plain,signature:mac(plain,raw,'sha512','base64'),algorithm:'SHA-512',encoding:'base64'})).valid,true));
test('custom rejects SHA1',async()=>assert.equal((await verifyHmac({body:raw,secret:plain,signature:'x',algorithm:'SHA-1'})).code,'INVALID_OPTIONS'));
test('custom rejects mismatched signature',async()=>assert.equal((await verifyHmac({body:raw,secret:plain,signature:'00'.repeat(32)})).valid,false));
