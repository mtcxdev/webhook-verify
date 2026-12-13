/** HMAC-only webhook verification. Never parse or transform the raw body first. */
export const providers = [
  'stripe','github','shopify','polar','polar-standard','standard','svix','clerk','resend','gitlab',
  'paystack','paystack-legacy','flutterwave','razorpay','lemonsqueezy','slack','linear','paddle'
] as const;
export type Provider=typeof providers[number];
export type ErrorCode='UNSUPPORTED_PROVIDER'|'INVALID_BODY'|'INVALID_SECRET'|'INVALID_HEADER'|'MISSING_SIGNATURE'|'INVALID_ENCODING'|'INVALID_SIGNATURE'|'MISSING_TIMESTAMP'|'INVALID_TIMESTAMP'|'TIMESTAMP_EXPIRED'|'MISSING_ID'|'INVALID_ID'|'INVALID_OPTIONS'|'CRYPTO_UNAVAILABLE'|'CRYPTO_ERROR';
export type Result={valid:true;provider:string}|{valid:false;provider:string;code:ErrorCode};
export type RawBody=string|Uint8Array|ArrayBuffer;
export type HeaderInput=Headers|Record<string,string|string[]|undefined>;
export interface VerifyOptions {
  provider:Provider;
  body:RawBody;
  headers:HeaderInput;
  secret:string|readonly string[];
  /** Seconds since Unix epoch; trusted application clock only. */
  now?:number;
  toleranceSeconds?:number;
}
export interface HmacOptions {
  body:RawBody;
  signature:string;
  secret:string|readonly string[];
  algorithm?:'SHA-256'|'SHA-512';
  encoding?:'hex'|'base64';
}
type Bytes=Uint8Array;
type Hash='SHA-256'|'SHA-512';
type Encoding='hex'|'base64';
const MAX_BODY=2*1024*1024,MAX_HEADER=8192,MAX_KEYS=8,MAX_SIGS=16,MAX_SECRET=4096;
const encoder=new TextEncoder();
class Failure extends Error {constructor(readonly code:ErrorCode){super(code)}}
function fail(code:ErrorCode):never {throw new Failure(code);}
function bytes(body:RawBody):Bytes{
  if(typeof body==='string'){
    if(body.length>MAX_BODY)fail('INVALID_BODY');
    const v=encoder.encode(body);if(v.length>MAX_BODY)fail('INVALID_BODY');return v;
  }
  if(body instanceof Uint8Array){
    if(body.byteLength>MAX_BODY)fail('INVALID_BODY');
    return new Uint8Array(body);
  }
  if(body instanceof ArrayBuffer){
    if(body.byteLength>MAX_BODY)fail('INVALID_BODY');
    return new Uint8Array(body.slice(0));
  }
  return fail('INVALID_BODY');
}
function concat(prefix:string,body:Bytes):Bytes{
  const p=encoder.encode(prefix),out=new Uint8Array(p.length+body.length);
  out.set(p);out.set(body,p.length);return out;
}
function hex(s:string,length:number):Bytes{
  if(s.length!==length*2||!/^[0-9a-fA-F]+$/.test(s))fail('INVALID_ENCODING');
  const out=new Uint8Array(length);for(let i=0;i<length;i++)out[i]=parseInt(s.slice(i*2,i*2+2),16);return out;
}
function base64(s:string):Bytes{
  // Standard alphabet and canonical padding; accept unpadded equivalents.
  if(!s||s.length>MAX_HEADER||!/^[A-Za-z0-9+/]+={0,2}$/.test(s))fail('INVALID_ENCODING');
  const raw=s.replace(/=+$/,'');if(raw.length%4===1)fail('INVALID_ENCODING');
  const padded=raw.padEnd(Math.ceil(raw.length/4)*4,'=');
  if(s.includes('=')&&s!==padded)fail('INVALID_ENCODING');
  let binary:string;try{binary=atob(padded)}catch{return fail('INVALID_ENCODING')}
  if(btoa(binary)!==padded)fail('INVALID_ENCODING');
  return Uint8Array.from(binary,c=>c.charCodeAt(0));
}
function decode(s:string,encoding:Encoding,hash:Hash):Bytes{
  const n=hash==='SHA-256'?32:64;
  const out=encoding==='hex'?hex(s,n):base64(s);
  if(out.length!==n)fail('INVALID_ENCODING');return out;
}
function keys(secret:VerifyOptions['secret'],format:'raw'|'standard'='raw'):Bytes[]{
  const list=typeof secret==='string'?[secret]:secret;
  if(!Array.isArray(list)||!list.length||list.length>MAX_KEYS)fail('INVALID_SECRET');
  return list.map(s=>{
    if(typeof s!=='string'||!s.trim()||s.length>MAX_SECRET)fail('INVALID_SECRET');
    if(format==='standard'){
      if(!s.startsWith('whsec_'))fail('INVALID_SECRET');
      try{const key=base64(s.slice(6));if(!key.length||key.length>MAX_SECRET)fail('INVALID_SECRET');return key;}
      catch{return fail('INVALID_SECRET')}
    }
    const key=encoder.encode(s);if(key.length>MAX_SECRET)fail('INVALID_SECRET');return key;
  });
}
function header(headers:HeaderInput,name:string,missing:ErrorCode='MISSING_SIGNATURE'):string{
  let value:unknown;
  if(typeof Headers!=='undefined'&&headers instanceof Headers){value=headers.get(name);}
  else {
    if(!headers||typeof headers!=='object'||Array.isArray(headers))fail('INVALID_HEADER');
    const found=Object.entries(headers).filter(([k])=>k.toLowerCase()===name);
    if(found.length>1)fail('INVALID_HEADER');
    value=found[0]?.[1];
  }
  if(Array.isArray(value)){if(value.length!==1)fail('INVALID_HEADER');value=value[0];}
  if(value===null||value===undefined||value==='')fail(missing);
  if(typeof value!=='string'||value.length>MAX_HEADER||/[\x00-\x08\x0a-\x1f\x7f]/.test(value))fail('INVALID_HEADER');
  const trimmed=value.trim();if(!trimmed)fail(missing);return trimmed;
}
function timestamp(raw:string,now:number,tolerance:number,unit=1):void{
  if(!/^(?:0|[1-9][0-9]{0,15})$/.test(raw))fail('INVALID_TIMESTAMP');
  const t=Number(raw);
  if(!Number.isSafeInteger(t)||t<=0)fail('INVALID_TIMESTAMP');
  if(Math.abs(now-t/unit)>tolerance)fail('TIMESTAMP_EXPIRED');
}
function clock(opts:VerifyOptions,defaultTolerance:number):[number,number]{
  const now=opts.now===undefined?Date.now()/1000:opts.now;
  const tolerance=opts.toleranceSeconds===undefined?defaultTolerance:opts.toleranceSeconds;
  if(typeof now!=='number'||!Number.isFinite(now)||now<=0||typeof tolerance!=='number'||!Number.isFinite(tolerance)||tolerance<0||tolerance>3600)fail('INVALID_OPTIONS');
  return [now,tolerance];
}
function signatures(values:string[],encoding:Encoding,hash:Hash):Bytes[]{
  if(!values.length)fail('MISSING_SIGNATURE');
  if(values.length>MAX_SIGS)fail('INVALID_HEADER');
  const decoded:Bytes[]=[];
  for(const s of values){try{decoded.push(decode(s,encoding,hash));}catch(e){if(!(e instanceof Failure))throw e;}}
  if(!decoded.length)fail('INVALID_ENCODING');return decoded;
}
function fields(value:string,separator:string,timeKey:string,sigKey:string):{time:string;sigs:string[]}{
  const parts=value.split(separator);if(parts.length>64)fail('INVALID_HEADER');
  let time:string|undefined;const sigs:string[]=[];
  for(const part of parts){
    const pos=part.indexOf('=');if(pos<1)fail('INVALID_HEADER');
    const k=part.slice(0,pos).trim(),v=part.slice(pos+1).trim();
    if(k===timeKey){if(time!==undefined)fail('INVALID_HEADER');time=v;}
    if(k===sigKey)sigs.push(v);
  }
  if(!time)fail('MISSING_TIMESTAMP');
  return {time,sigs};
}
async function verifyMac(hash:Hash,secretKeys:Bytes[],message:Bytes,sigs:Bytes[]):Promise<boolean>{
  const subtle=globalThis.crypto?.subtle;
  if(!subtle)fail('CRYPTO_UNAVAILABLE');
  // Native HMAC verification; no JavaScript string/byte comparison.
  // Evaluate all bounded combinations, so key/signature ordering is not exposed
  // by an early return. Runtime timing guarantees depend on the crypto provider.
  let matched=0;
  for(const secret of secretKeys){
    const key=await subtle.importKey('raw',secret,{name:'HMAC',hash},false,['verify']);
    for(const sig of sigs)matched|=Number(await subtle.verify('HMAC',key,sig,message));
  }
  return matched!==0;
}
const simple={
  github:['x-hub-signature-256','SHA-256','hex','sha256='],
  shopify:['x-shopify-hmac-sha256','SHA-256','base64',''],
  'paystack-legacy':['x-paystack-signature','SHA-512','hex',''],
  flutterwave:['flutterwave-signature','SHA-256','base64',''],
  razorpay:['x-razorpay-signature','SHA-256','hex',''],
  lemonsqueezy:['x-signature','SHA-256','hex',''],
  linear:['linear-signature','SHA-256','hex','']
} as const;
function prefixless(s:string,prefix:string):string{
  if(!s.startsWith(prefix))fail('INVALID_ENCODING');
  return s.slice(prefix.length);
}
function reject(provider:string,error:unknown):Result{
  return {valid:false,provider,code:error instanceof Failure?error.code:'CRYPTO_ERROR'};
}
export async function verifyWebhook(opts:VerifyOptions):Promise<Result>{
  const provider=typeof opts?.provider==='string'?opts.provider:'unknown';
  try{
    if(!providers.includes(provider as Provider))fail('UNSUPPORTED_PROVIDER');
    const body=bytes(opts.body);
    let message=body,hash:Hash='SHA-256',sigs:Bytes[],secretKeys:Bytes[];
    let linearClock:[number,number]|undefined;
    if(Object.hasOwn(simple,provider)){
      const [name,alg,encoding,prefix]=simple[provider as keyof typeof simple];hash=alg;
      secretKeys=keys(opts.secret);
      sigs=signatures([prefixless(header(opts.headers,name),prefix)],encoding,hash);
      if(provider==='linear')linearClock=clock(opts,60);
    }else if(provider==='stripe'||provider==='paystack'||provider==='paddle'){
      const paddle=provider==='paddle',paystack=provider==='paystack';
      const name=paddle?'paddle-signature':paystack?'paystack-signature':'stripe-signature';
      const {time,sigs:raw}=fields(header(opts.headers,name),paddle?';':',',paddle?'ts':'t',paddle?'h1':'v1');
      timestamp(time,...clock(opts,paddle?5:300));
      hash=paystack?'SHA-512':'SHA-256';
      const values=paystack?raw.map(s=>{const match=/^whk_[A-Za-z0-9_-]+:([0-9a-fA-F]+)$/.exec(s);return match?.[1]??''}):raw;
      sigs=signatures(values,'hex',hash);secretKeys=keys(opts.secret);
      message=concat(time+(paddle?':':'.'),body);
    }else if(provider==='slack'){
      const time=header(opts.headers,'x-slack-request-timestamp','MISSING_TIMESTAMP');
      timestamp(time,...clock(opts,300));
      sigs=signatures([prefixless(header(opts.headers,'x-slack-signature'),'v0=')],'hex',hash);
      secretKeys=keys(opts.secret);message=concat('v0:'+time+':',body);
    }else{
      const svix=provider==='svix'||provider==='clerk'||provider==='resend';
      const stem=svix?'svix':'webhook';
      const id=header(opts.headers,stem+'-id','MISSING_ID');
      if(id.length>256||! /^[A-Za-z0-9_-]+$/.test(id))fail('INVALID_ID');
      const time=header(opts.headers,stem+'-timestamp','MISSING_TIMESTAMP');
      timestamp(time,...clock(opts,300));
      const raw=header(opts.headers,stem+'-signature').split(/[ \t]+/);
      if(raw.length>MAX_SIGS)fail('INVALID_HEADER');
      sigs=signatures(raw.filter(s=>s.startsWith('v1,')).map(s=>s.slice(3)),'base64',hash);
      // Polar's original UTF-8 key and newer Standard key are explicit modes.
      secretKeys=keys(opts.secret,provider==='polar'?'raw':'standard');
      message=concat(id+'.'+time+'.',body);
    }
    if(!await verifyMac(hash,secretKeys,message,sigs))fail('INVALID_SIGNATURE');
    if(linearClock){
      // Inspect timestamp only after body authentication.
      let data:unknown;try{data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(body));}catch{return fail('INVALID_BODY')}
      if(!data||typeof data!=='object'||Array.isArray(data)||!Object.hasOwn(data,'webhookTimestamp'))fail('MISSING_TIMESTAMP');
      const time=(data as {webhookTimestamp:unknown}).webhookTimestamp;
      if(typeof time!=='number'||!Number.isSafeInteger(time))fail('INVALID_TIMESTAMP');
      timestamp(String(time),...linearClock,1000);
    }
    return {valid:true,provider};
  }catch(error){return reject(provider,error)}
}
export async function verifyHmac(opts:HmacOptions):Promise<Result>{
  const provider='custom';
  try{
    const hash=opts.algorithm??'SHA-256',encoding=opts.encoding??'hex';
    if(!['SHA-256','SHA-512'].includes(hash)||!['hex','base64'].includes(encoding))fail('INVALID_OPTIONS');
    const body=bytes(opts.body),secretKeys=keys(opts.secret);
    if(typeof opts.signature!=='string'||opts.signature.length>MAX_HEADER)fail('INVALID_ENCODING');
    const sigs=signatures([opts.signature],encoding,hash);
    if(!await verifyMac(hash,secretKeys,body,sigs))fail('INVALID_SIGNATURE');
    return {valid:true,provider};
  }catch(error){return reject(provider,error)}
}
export type GitHubOptions=Omit<VerifyOptions,'provider'|'headers'>&{signature:string};
export function verifyGitHub({signature,...options}:GitHubOptions):Promise<Result>{
  return verifyWebhook({...options,provider:'github',headers:{'x-hub-signature-256':signature}});
}
