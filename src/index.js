import { sign, verify } from 'node:crypto';

const MAX_TOKEN = 4096;
const MAX_TTL = 3600;
const claimKeys = ['issuer','subject','audience','task','id','notBefore','expiresAt','grants'];
const requestKeys = ['issuer','subject','audience','task','action','resource'];
const text = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$/.test(value);
const exact = (obj,keys) => obj !== null && typeof obj === 'object' && !Array.isArray(obj) && Object.keys(obj).length === keys.length && keys.every(k=>Object.hasOwn(obj,k));
const timestamp = v => Number.isSafeInteger(v) && v >= 0;
const ed25519 = (key,type) => key?.type === type && key?.asymmetricKeyType === 'ed25519';

function normalizedClaims(c) {
  if (!exact(c,claimKeys) || !['issuer','subject','audience','task','id'].every(k=>text(c[k])) || !timestamp(c.notBefore) || !timestamp(c.expiresAt) || c.expiresAt <= c.notBefore || c.expiresAt-c.notBefore > MAX_TTL || !Array.isArray(c.grants) || c.grants.length < 1 || c.grants.length > 32) throw new TypeError('Invalid permit claims');
  const seen=new Set();
  const grants=c.grants.map(g=>{
    if(!exact(g,['action','resource']) || !text(g.action) || !text(g.resource)) throw new TypeError('Invalid grant');
    const k=JSON.stringify([g.action,g.resource]);
    if(seen.has(k))throw new TypeError('Duplicate grant');seen.add(k);
    return {action:g.action,resource:g.resource};
  });
  return {issuer:c.issuer,subject:c.subject,audience:c.audience,task:c.task,id:c.id,notBefore:c.notBefore,expiresAt:c.expiresAt,grants};
}
function decode(segment) {
  if(typeof segment !== 'string' || !/^[A-Za-z0-9_-]+$/.test(segment))throw new TypeError('Invalid encoding');
  const bytes=Buffer.from(segment,'base64url');
  if(bytes.toString('base64url')!==segment)throw new TypeError('Noncanonical encoding');
  return bytes;
}

/** Issue an educational, signed permit with an already-trusted Ed25519 private KeyObject. */
export function issuePermit(privateKey,claims) {
  if(!ed25519(privateKey,'private'))throw new TypeError('Ed25519 private key required');
  const payload=Buffer.from(JSON.stringify(normalizedClaims(claims))).toString('base64url');
  const message='v1.'+payload;
  const token=message+'.'+sign(null,Buffer.from(message),privateKey).toString('base64url');
  if(token.length>MAX_TOKEN)throw new TypeError('Permit too large');
  return token;
}

/** Deny by default. The caller supplies its trusted public key, request context, and current Unix seconds. */
export function verifyPermit(token,publicKey,request,now) {
  const deny=reason=>({ok:false,reason});
  try {
    if(!ed25519(publicKey,'public') || !timestamp(now) || !exact(request,requestKeys) || !requestKeys.every(k=>text(request[k])))return deny('invalid_context');
    if(typeof token!=='string' || token.length>MAX_TOKEN)return deny('invalid_token');
    const parts=token.split('.');
    if(parts.length!==3 || parts[0]!=='v1')return deny('invalid_token');
    const payload=decode(parts[1]);const signature=decode(parts[2]);
    if(signature.length!==64 || !verify(null,Buffer.from('v1.'+parts[1]),publicKey,signature))return deny('invalid_signature');
    const claims=normalizedClaims(JSON.parse(payload.toString('utf8')));
    if(Buffer.from(JSON.stringify(claims)).toString('base64url')!==parts[1])return deny('invalid_claims');
    if(now<claims.notBefore || now>=claims.expiresAt)return deny('invalid_time');
    if(!['issuer','subject','audience','task'].every(k=>request[k]===claims[k]))return deny('context_mismatch');
    if(!claims.grants.some(g=>g.action===request.action && g.resource===request.resource))return deny('grant_mismatch');
    return {ok:true,id:claims.id,expiresAt:claims.expiresAt};
  } catch {return deny('invalid_token');}
}
