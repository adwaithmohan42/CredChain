import fs from 'node:fs/promises';
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import zlib, { brotliCompressSync, gzipSync } from 'node:zlib';
import { ZeroHash, getAddress, verifyMessage, id } from 'ethers';
import { issuanceEvidence, documentEvidence } from './evidence.mjs';
import { pdfHash, maxDocumentBytes } from './document.mjs';
import { verifyEmail } from './identity.mjs';
import { role as issuerRole } from './chain.mjs';
import { rateLimiter, defaultLimits, clientIp, memo } from './limits.mjs';
import { canonical } from '../public/proof.js';
import { fundIssuer, grantAmount, feeOutlook } from './funding.mjs';
import { qrSvg } from './qr.mjs';

// Large free mail providers; an address elsewhere is more likely an institution's own.
const personalMail=new Set(['gmail.com','googlemail.com','outlook.com','hotmail.com','live.com','msn.com','yahoo.com','yahoo.co.in','ymail.com','icloud.com','me.com','aol.com','proton.me','protonmail.com','zoho.com','gmx.com','mail.com','rediffmail.com','yandex.com']);
const emailKind=email=>{const domain=String(email||'').split('@')[1]?.toLowerCase()||'';return {domain,personal:!domain||personalMail.has(domain)}};

const sessionMs=3600000, challengeMs=300000, recallMs=60000, recallMax=5000, maxBatch=50;
const hashPattern=/^0x[0-9a-f]{64}$/;
const uuidPattern=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const tokenPattern=/^[0-9a-f]{64}$/;
const sha256=value=>createHash('sha256').update(value).digest('hex');

const files={'/':'public/index.html','/privacy':'public/privacy.html','/ethers.js':'node_modules/ethers/dist/ethers.min.js'};
for (const file of ['app.js','registry.css','rosette.js','proof.js','manifest.webmanifest','icon-192.png','icon-512.png','sw.js','offline.html','experience.js','batch.js','transcript.js','wallet-network.js','document.js','core.js','auth.js','records.js','issue.js','review.js','revocation.js','csv.js']) files['/'+file]='public/'+file;
const mime={jpg:'image/jpeg',css:'text/css',js:'text/javascript',webmanifest:'application/manifest+json',png:'image/png',html:'text/html; charset=utf-8'};

class HttpError extends Error { constructor(status,message){super(message);this.status=status} }

// Builds the CredChain request handler from its chain contracts, private store and configuration.
export function createApp({store,pdfStore,students,credentials,documents=null,config,origin,env=process.env,limits=defaultLimits,funder=null}) {
  const host=new URL(origin).host;
  const allow=rateLimiter();
  const evidenceCache=memo();
  // The read proxy only serves CredChain's own contracts.
  const readable=new Set(Object.values(config.addresses).filter(Boolean).map(a=>a.toLowerCase()));
  function limit(kind,req) {
    const [clientMax,clientWindow]=limits[kind].client,[globalMax,globalWindow]=limits[kind].global;
    if(!allow(kind+':*',globalMax,globalWindow)||!allow(kind+':'+clientIp(req,env.CLIENT_IP_HEADER),clientMax,clientWindow)){
      throw new HttpError(429,'Too many requests. Wait a minute and try again.');
    }
  }
  async function isAdministrator(wallet) {
    const roles=await Promise.all([students.hasRole(ZeroHash,wallet),credentials.hasRole(ZeroHash,wallet)]);
    return roles.every(Boolean);
  }
  async function verifiedAccount(accessToken) {
    if(typeof accessToken!=='string'||!accessToken)throw Error('Sign in with Google or email.');
    const reply=await fetch(config.supabase.url+'/auth/v1/user',{headers:{apikey:config.supabase.key,Authorization:'Bearer '+accessToken}});
    if(!reply.ok)throw Error('Sign in with Google or email.');
    const user=await reply.json();
    return {user_id:user.id,email:verifyEmail(user,env.INSTITUTION_DOMAINS)};
  }
  async function openSession({user_id,wallet,email}) {
    const token=randomBytes(32).toString('hex');
    await store.addSession({token_hash:sha256(token),user_id,wallet,email,expires_at:new Date(Date.now()+sessionMs).toISOString()});
    return {token,wallet,email};
  }
  const textField=(value,max)=>{if(typeof value!=='string'||!value.trim()||value.length>max) throw Error('Check the required fields and their lengths.');return value.trim()};

  // Sessions and profiles are read on every signed-in request; keep them briefly so a click costs one
  // database round trip at most. Every write path below drops the entry it changes.
  const sessions=new Map(),profiles=new Map();
  const remember=(map,key,load)=>{
    const hit=map.get(key);
    if(hit&&hit.until>Date.now())return hit.value;
    const value=Promise.resolve().then(load);
    map.set(key,{value,until:Date.now()+recallMs});
    value.catch(()=>map.delete(key));
    if(map.size>recallMax)map.delete(map.keys().next().value);
    return value;
  };
  const sessionFor=async tokenHash=>{
    const session=await remember(sessions,tokenHash,()=>store.session(tokenHash));
    return session&&Date.parse(session.expires_at)>Date.now()?session:null;
  };
  const endSession=async tokenHash=>{sessions.delete(tokenHash);await store.deleteSession(tokenHash)};
  const profileOf=wallet=>remember(profiles,wallet,()=>store.profile(wallet));
  // Only an issuer application that was not rejected, for a wallet that holds the role now, names an institution.
  const issuerNames=new Map();
  async function institutionOf(wallet){
    const [profile,active]=await Promise.all([profileOf(wallet),credentials.hasRole(issuerRole,wallet)]);
    return active&&profile?.kind==='Issuer'&&profile.status!=='rejected'?profile.organization:null;
  }
  const grant=grantAmount(env);

  // Static files are compressed once per version and revalidated by ETag, so repeat visits only confirm them.
  const prepared=new Map();
  async function staticFile(file){
    const {mtimeMs,size}=await fs.stat(file);
    const hit=prepared.get(file);
    if(hit&&hit.mtimeMs===mtimeMs&&hit.size===size)return hit;
    const body=await fs.readFile(file);
    const compressible=!/\.(png|jpg)$/.test(file);
    const entry={mtimeMs,size,body,etag:'"'+createHash('sha256').update(body).digest('base64url').slice(0,22)+'"',
      br:compressible?brotliCompressSync(body,{params:{[zlib.constants.BROTLI_PARAM_QUALITY]:11}}):null,
      gzip:compressible?gzipSync(body,{level:9}):null};
    prepared.set(file,entry);
    return entry;
  }

  async function readChain(call){
    if(!call||typeof call!=='object')throw Error('Unsupported read request.');
    const params=Array.isArray(call.params)?call.params:[];
    const target=call.method==='eth_call'?params[0]?.to:call.method==='eth_getCode'?params[0]:null;
    if(!['eth_chainId','eth_blockNumber','eth_call','eth_getCode','eth_getTransactionReceipt'].includes(call.method))throw Error('Unsupported read request.');
    if(target!==null&&(typeof target!=='string'||!readable.has(target.toLowerCase())))throw Error('Only CredChain registry contracts can be read.');
    return {id:call.id,jsonrpc:'2.0',result:await credentials.runner.send(call.method,params)};
  }

  return async function handle(req,res) {
    const json=value=>{res.setHeader('Content-Type','application/json');res.end(JSON.stringify(value))};
    try {
      if(req.method==='GET'&&req.url==='/healthz'){
        res.writeHead(200,{'Content-Type':'text/plain','Cache-Control':'no-store'});
        return res.end('ok');
      }
      if(req.headers.host!==host)throw Error('Unexpected host.');
      const url=new URL(req.url,origin),path=url.pathname;
      res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');
      if(req.method==='GET'&&Object.hasOwn(files,path)){
        const file=await staticFile(files[path]);
        res.setHeader('Content-Type',mime[files[path].split('.').pop()]);
        res.setHeader('Cache-Control','no-cache');res.setHeader('ETag',file.etag);res.setHeader('Vary','Accept-Encoding');
        if(req.headers['if-none-match']===file.etag){res.statusCode=304;return res.end()}
        const accepts=String(req.headers['accept-encoding']||'');
        const encoding=file.br&&/\bbr\b/.test(accepts)?'br':file.gzip&&/\bgzip\b/.test(accepts)?'gzip':null;
        if(encoding)res.setHeader('Content-Encoding',encoding);
        return res.end(encoding?file[encoding]:file.body);
      }
      if(req.method==='GET'&&path==='/api/config')return json(config);
      const qrPath=/^\/qr\/(0x[0-9a-f]{64})\.svg$/.exec(path);
      if(req.method==='GET'&&qrPath){
        // A credential's QR code opens its verification page; the link for an ID never changes.
        limit('documents',req);
        const link=new URL('/',origin);link.searchParams.set('credential',qrPath[1]);link.hash='verify';
        res.writeHead(200,{'Content-Type':'image/svg+xml','Cache-Control':'public, max-age=31536000, immutable'});
        return res.end(qrSvg(link.href));
      }
      const documentPath=/^\/documents\/([0-9a-f]{64})\.pdf$/.exec(path);
      if(req.method==='GET'&&documentPath){
        // Anyone with the hash can fetch the PDF; viewers compare it with the on-chain hash.
        limit('documents',req);
        const bytes=documents&&await pdfStore.get('0x'+documentPath[1]);
        if(!bytes)throw new HttpError(404,'Certificate PDF not found.');
        res.writeHead(200,{'Content-Type':'application/pdf','Content-Disposition':'inline; filename="CredChain-'+documentPath[1].slice(0,12)+'.pdf"','Cache-Control':'public, max-age=31536000, immutable'});
        return res.end(bytes);
      }

      const upload=path==='/api/document';
      const type=upload?'application/pdf':'application/json';
      if(req.method!=='POST'||req.headers.origin!==origin||!req.headers['content-type']?.startsWith(type))throw Error('Use the CredChain application origin.');
      const chunks=[];let size=0;
      for await(const chunk of req){size+=chunk.length;if(size>(upload?maxDocumentBytes:65000))throw new HttpError(413,upload?'Choose a PDF under 2 MB.':'Request too large.');chunks.push(chunk)}
      const raw=Buffer.concat(chunks);
      const b=upload?{}:JSON.parse(raw.toString('utf8')||'{}');

      if(path==='/rpc'){
        if(!Array.isArray(b)){limit('rpc',req);return json(await readChain(b))}
        // A batch counts as one read per call; each call is checked on its own.
        if(!b.length||b.length>maxBatch)throw Error('Send between 1 and '+maxBatch+' reads at once.');
        for(let i=0;i<b.length;i++)limit('rpc',req);
        return json(await Promise.all(b.map(call=>readChain(call).catch(e=>({id:call?.id??null,jsonrpc:'2.0',error:{code:-32000,message:e.shortMessage||e.message}})))));
      }
      if(path==='/api/evidence'){
        if(typeof b.digest!=='string'||!hashPattern.test(b.digest.toLowerCase())||(b.transactionHash&&!/^0x[0-9a-f]{64}$/i.test(b.transactionHash)))throw Error('Invalid credential or transaction ID.');
        const digest=b.digest.toLowerCase();
        // Issuance never changes, so a found result is cached; only uncached lookups count against the limit.
        return json(await evidenceCache('issued:'+digest,()=>{limit('evidence',req);return issuanceEvidence(credentials,digest,b.transactionHash)}));
      }
      if(path==='/api/document-evidence'){
        if(!documents)throw Error('Certificate PDFs are not configured.');
        if(typeof b.digest!=='string'||!hashPattern.test(b.digest.toLowerCase()))throw Error('Invalid credential ID.');
        const digest=b.digest.toLowerCase();
        return json(await evidenceCache('document:'+digest,()=>{limit('evidence',req);return documentEvidence(documents,digest)}));
      }
      if(path==='/api/find-document'){
        // Public: which credentials carry this exact PDF. Supabase only suggests candidates;
        // each one is kept only if the chain records the same fingerprint for it.
        if(!documents)throw Error('Certificate PDFs are not configured.');
        const hash=typeof b.sha256==='string'?b.sha256.toLowerCase():'';
        if(!hashPattern.test(hash))throw Error('Invalid PDF fingerprint.');
        limit('evidence',req);
        const uses=(await store.documentUses(hash)).slice(0,10);
        const found=await Promise.all(uses.map(async({digest})=>(await documents.documents(digest)).sha256Hash.toLowerCase()===hash?digest:null));
        return json({digests:found.filter(Boolean)});
      }
      if(path==='/api/issuers'){
        // Public: the institution each issuing wallet was approved for, shown on verification results.
        const list=Array.isArray(b.wallets)?b.wallets:[];
        if(!list.length||list.length>25)throw Error('Ask for between 1 and 25 issuers.');
        limit('rpc',req);
        const names={};
        await Promise.all(list.map(async w=>{
          const address=getAddress(String(w)).toLowerCase();
          names[address]=await remember(issuerNames,address,()=>institutionOf(address));
        }));
        return json(names);
      }
      if(path==='/api/session'){
        limit('auth',req);
        const account=await verifiedAccount(b.accessToken);
        const link=await store.linkedWallet(account.user_id);
        if(!link||link.verified_email.toLowerCase()!==account.email.toLowerCase())return json({walletRequired:true});
        return json(await openSession({...account,wallet:getAddress(link.wallet).toLowerCase()}));
      }
      if(path==='/api/challenge'){
        limit('auth',req);
        const wallet=getAddress(b.wallet).toLowerCase();
        const account=await verifiedAccount(b.accessToken);
        const nonce=randomUUID(),expiresAt=new Date(Date.now()+challengeMs).toISOString();
        const message=['CredChain wallet sign-in',origin,wallet,account.user_id,nonce,expiresAt].join('\n');
        await store.addChallenge({nonce,...account,wallet,message,expires_at:expiresAt});
        return json({nonce,message});
      }
      if(path==='/api/login'){
        limit('auth',req);
        const c=typeof b.nonce==='string'&&uuidPattern.test(b.nonce)?await store.takeChallenge(b.nonce):null;
        if(!c||typeof b.signature!=='string'||verifyMessage(c.message,b.signature).toLowerCase()!==c.wallet)throw Error('Wallet sign-in failed. Try again.');
        if(!await store.linkWallet(c.user_id,c.wallet,c.email))throw Error('This wallet or account already has a different link. Use the originally linked wallet and email.');
        return json(await openSession(c));
      }

      const token=req.headers.authorization?.replace(/^Bearer /,'')||'';
      const session=tokenPattern.test(token)?await sessionFor(sha256(token)):null;
      if(!session)throw new HttpError(401,'Sign in to open this workspace.');
      limit('write',req);
      const wallet=session.wallet;
      if(path==='/api/logout'){await endSession(sha256(token));return json({ok:true})}
      const profile=await profileOf(wallet);
      if(profile&&profile.user_id!==session.user_id){
        await endSession(sha256(token));
        throw new HttpError(403,'This wallet is linked to a different account.');
      }
      if(path==='/api/me'){
        const [administrator,issuer,student]=await Promise.all([isAdministrator(wallet),credentials.hasRole(issuerRole,wallet),students.enrolled(wallet)]);
        // Issuers see what their balance covers in the setup checklist.
        const fees=issuer?await feeOutlook(credentials.runner,wallet).catch(()=>null):null;
        return json({wallet,profile:profile||null,roles:{administrator,issuer,student},fees});
      }
      if(path==='/api/apply'){
        const application={name:textField(b.name,120),kind:b.kind,organization:textField(b.organization,180),evidence:textField(b.evidence,1000)};
        if(!['Student','Issuer'].includes(application.kind))throw Error('Select an application type.');
        if(profile&&profile.status!=='rejected')throw Error('An application already exists for this wallet.');
        // A rejected applicant can correct and resubmit; the earlier review is cleared.
        if(profile)await store.updateProfile(wallet,{...application,status:'pending',review_note:null,reviewed_at:null,reviewed_by:null,submitted_at:new Date().toISOString()});
        else await store.addProfile({wallet,user_id:session.user_id,email:session.email,...application});
        profiles.delete(wallet);issuerNames.delete(wallet);
        return json({ok:true});
      }
      if(path==='/api/applications'){
        if(!await isAdministrator(wallet))throw new HttpError(403,'Registry administrator access required.');
        return json((await store.profiles()).map(p=>({...p,emailKind:emailKind(p.email)})));
      }
      if(path==='/api/review'){
        if(!await isAdministrator(wallet))throw new HttpError(403,'Registry administrator access required.');
        const applicant=typeof b.wallet==='string'?getAddress(b.wallet).toLowerCase():'';
        const target=applicant&&await store.profile(applicant);
        if(!target)throw Error('Application not found.');
        if(!['approved','rejected'].includes(b.decision))throw Error('Choose approve or reject.');
        const note=b.note==null||b.note===''?null:textField(b.note,1000);
        if(b.decision==='rejected'&&!note)throw Error('Give the applicant a reason for the rejection.');
        // The chain decides access; the review only records the decision and note for the applicant.
        const active=target.kind==='Student'?await students.enrolled(applicant):await credentials.hasRole(issuerRole,applicant);
        if(b.decision==='approved'&&!active)throw Error('Approve access on-chain before recording the approval.');
        if(b.decision==='rejected'&&active)throw Error('Deactivate on-chain access before rejecting this application.');
        await store.updateProfile(applicant,{status:b.decision,review_note:note,reviewed_at:new Date().toISOString(),reviewed_by:wallet});
        profiles.delete(applicant);
        issuerNames.delete(applicant);
        // A newly approved issuer gets test ETH for fees when a funding wallet is configured.
        let funding=null;
        if(b.decision==='approved'&&target.kind==='Issuer'){
          try{funding=await fundIssuer({funder,wallet:applicant,amount:grant})}
          catch(e){funding={skipped:'Sending test ETH failed: '+(e.shortMessage||e.message)}}
        }
        return json({ok:true,funding});
      }
      if(path==='/api/draft'){
        const p=b.proof;const digest=id(canonical(p));
        if(p.issuer!==wallet||p.chainId!==String(config.chainId)||p.registry!==credentials.target.toLowerCase()||!await credentials.hasRole(issuerRole,wallet)||!await students.enrolled(p.student))throw Error('An approved issuer and enrolled student are required.');
        if(!await store.proof(digest))await store.addProof(digest,p);
        return json({digest});
      }
      if(path==='/api/document'){
        // Stored before the on-chain attachment, like the proof itself.
        if(!documents)throw Error('Certificate PDFs are not configured.');
        const digest=url.searchParams.get('digest')||'';
        if(!hashPattern.test(digest))throw Error('Invalid digest.');
        const p=await store.proof(digest);
        if(!p||p.issuer!==wallet||!await credentials.hasRole(issuerRole,wallet))throw new HttpError(403,'Only the issuing wallet can upload this credential’s PDF.');
        const hash=pdfHash(raw);
        await store.trackDocument(hash,digest);
        await pdfStore.put(hash,raw);
        return json({sha256:hash});
      }
      if(path==='/api/details'){
        if(typeof b.digest!=='string'||!hashPattern.test(b.digest))throw Error('Invalid digest.');
        const p=await store.proof(b.digest);
        return json(p&&[p.student,p.issuer].includes(wallet)?p:null);
      }
      throw new HttpError(404,'Unknown endpoint.');
    } catch(e) {
      if(res.headersSent)return res.destroy();
      res.statusCode=e.status||400;
      res.setHeader('Content-Type','application/json');
      res.end(JSON.stringify({error:e.shortMessage||e.message||'Request failed.'}));
    }
  };
}
