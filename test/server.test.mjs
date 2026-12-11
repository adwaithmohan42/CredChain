import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { BrowserProvider, Contract, Wallet, hexlify, randomBytes, id, parseEther } from 'ethers';
import ganache from 'ganache';
import { compile, deploy, deployAddon, role } from '../lib/chain.mjs';
import { createApp } from '../lib/app.mjs';
import { identityStore } from '../lib/identity.mjs';
import { documentStore, cleanupDocuments, pdfHash } from '../lib/document.mjs';
import { cleanupDrafts } from '../lib/drafts.mjs';
import { defaultLimits } from '../lib/limits.mjs';
import { fundingWallet, grantAmount } from '../lib/funding.mjs';
import { canonical } from '../public/proof.js';
import { startSupabase } from './support/supabase.mjs';

// Ganache's deterministic accounts; message signing needs the private keys.
const keys=['0x4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d','0x6cbed15c793ce57650b9877cf6fa156fbef513c4e6134f022a85b1ffdd59b2a1','0x6370fd033278c143179d81c5526140625662b8daa446c22ee2d73db3707e620c','0x646f1ce2fdad0e6deeeb5c7e8e5543bdde65e86029e2fd9fc169899c440a7913'];
const ids={admin:'00000000-0000-4000-8000-000000000000',issuer:'00000000-0000-4000-8000-000000000001',student:'00000000-0000-4000-8000-000000000002',outsider:'00000000-0000-4000-8000-000000000003'};
let evm,provider,supabase,env,store,pdfStore,chain,config,signers,wallets,servers=[];

before(async()=>{
  evm=ganache.provider({logging:{quiet:true},chain:{chainId:11155111},wallet:{deterministic:true}});
  provider=new BrowserProvider(evm,undefined,{cacheTimeout:-1,pollingInterval:50});
  signers=await Promise.all([0,1,2,3].map(i=>provider.getSigner(i)));
  wallets=keys.map(key=>new Wallet(key));
  wallets.forEach((w,i)=>assert.equal(w.address,signers[i].address));
  const {artifacts}=compile();
  const addresses=await deploy(artifacts,signers[0]);
  addresses.documents=await deployAddon(artifacts,signers[0],'DocumentRegistry',addresses.credentials);
  addresses.revocations=await deployAddon(artifacts,signers[0],'RevocationRegistry',addresses.credentials);
  chain={
    students:new Contract(addresses.students,artifacts.StudentRegistry.abi,provider),
    credentials:new Contract(addresses.credentials,artifacts.CredentialRegistry.abi,provider),
    documents:new Contract(addresses.documents,artifacts.DocumentRegistry.abi,provider)
  };
  await (await chain.credentials.connect(signers[0]).grantRole(role,signers[1].address)).wait();
  supabase=await startSupabase();
  env={SUPABASE_URL:supabase.url,SUPABASE_SERVICE_ROLE_KEY:'service'};
  store=identityStore(env);pdfStore=documentStore(env);
  config={chainId:11155111,network:{name:'Sepolia'},addresses,abis:{},supabase:{url:supabase.url,key:'anon'}};
});
after(async()=>{
  for(const s of servers)await new Promise(resolve=>s.close(resolve));
  await supabase.close();
  await evm.disconnect();
});

// Starts a CredChain server; a second call with the same store simulates a restart.
async function startApp(limits=defaultLimits,extra={}){
  let app;
  const server=http.createServer((req,res)=>app(req,res));
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  servers.push(server);
  const origin='http://127.0.0.1:'+server.address().port;
  app=createApp({store,pdfStore,...chain,config,origin,env,limits,...extra});
  async function call(path,body={},token,type='application/json'){
    const res=await fetch(origin+path,{method:'POST',headers:{Origin:origin,'Content-Type':type,Authorization:'Bearer '+(token||'')},body:type==='application/json'?JSON.stringify(body):body});
    return {status:res.status,body:await res.json()};
  }
  async function signIn(index,name){
    const accessToken=supabase.user(ids[name],name+'@example.test');
    const challenge=await call('/api/challenge',{wallet:wallets[index].address,accessToken});
    assert.equal(challenge.status,200,JSON.stringify(challenge.body));
    const login=await call('/api/login',{nonce:challenge.body.nonce,signature:await wallets[index].signMessage(challenge.body.message)});
    assert.equal(login.status,200,JSON.stringify(login.body));
    return login.body.token;
  }
  return {origin,call,signIn};
}
const tight=(kind,max)=>({...defaultLimits,[kind]:{client:[max,60000],global:[1000,60000]}});

test('sessions survive a restart, challenges are single-use and logout ends the session',async()=>{
  const app=await startApp();
  const accessToken=supabase.user(ids.outsider,'outsider@example.test');
  assert.deepEqual((await app.call('/api/session',{accessToken})).body,{walletRequired:true});
  const challenge=await app.call('/api/challenge',{wallet:wallets[3].address,accessToken});
  const signature=await wallets[3].signMessage(challenge.body.message);
  const forged=await app.call('/api/login',{nonce:challenge.body.nonce,signature:await wallets[2].signMessage(challenge.body.message)});
  assert.equal(forged.status,400);
  const replacement=await app.call('/api/challenge',{wallet:wallets[3].address,accessToken});
  const login=await app.call('/api/login',{nonce:replacement.body.nonce,signature:await wallets[3].signMessage(replacement.body.message)});
  assert.equal(login.status,200);
  assert.equal((await app.call('/api/login',{nonce:replacement.body.nonce,signature:await wallets[3].signMessage(replacement.body.message)})).status,400,'a challenge works once');
  assert.equal((await app.call('/api/login',{nonce:challenge.body.nonce,signature})).status,400,'a failed attempt consumes the challenge');
  assert.ok(!supabase.tables.sessions.some(s=>s.token_hash===login.body.token),'only the token hash is stored');

  const restarted=await startApp();
  const me=await restarted.call('/api/me',{},login.body.token);
  assert.equal(me.status,200);
  assert.equal(me.body.wallet,wallets[3].address.toLowerCase());
  assert.equal((await restarted.call('/api/session',{accessToken})).status,200,'a linked account signs in without MetaMask');

  assert.equal((await restarted.call('/api/logout',{},login.body.token)).status,200);
  assert.equal((await app.call('/api/me',{},login.body.token)).status,401);
  assert.equal((await app.call('/api/me',{},'not-a-token')).status,401);
});

test('the read proxy only reads CredChain contracts',async()=>{
  const app=await startApp();
  const data=chain.credentials.interface.encodeFunctionData('count',[wallets[2].address]);
  const ok=await app.call('/rpc',{id:1,jsonrpc:'2.0',method:'eth_call',params:[{to:config.addresses.credentials,data},'latest']});
  assert.equal(ok.status,200);
  const foreign=await app.call('/rpc',{id:2,jsonrpc:'2.0',method:'eth_call',params:[{to:wallets[3].address,data},'latest']});
  assert.match(foreign.body.error,/Only CredChain/);
  const code=await app.call('/rpc',{id:3,jsonrpc:'2.0',method:'eth_getCode',params:[wallets[3].address,'latest']});
  assert.match(code.body.error,/Only CredChain/);
  assert.match((await app.call('/rpc',{method:'eth_sendRawTransaction',params:['0x00']})).body.error,/Unsupported/);
  const batch=await app.call('/rpc',[{id:4,jsonrpc:'2.0',method:'eth_call',params:[{to:config.addresses.credentials,data},'latest']},{id:5,jsonrpc:'2.0',method:'eth_call',params:[{to:wallets[3].address,data},'latest']},{id:6,jsonrpc:'2.0',method:'eth_sendRawTransaction',params:['0x00']}]);
  assert.equal(batch.status,200,'batches are read call by call');
  assert.equal(batch.body[0].result,ok.body.result);
  assert.match(batch.body[1].error.message,/Only CredChain/);
  assert.match(batch.body[2].error.message,/Unsupported/);
  assert.match((await app.call('/rpc',[])).body.error,/between 1 and 50/,'empty batches are refused');
});

test('static files are compressed and revalidated by ETag',async()=>{
  const app=await startApp();
  const plain=await fetch(app.origin+'/ethers.js',{headers:{'Accept-Encoding':'identity'}});
  const size=(await plain.arrayBuffer()).byteLength;
  const etag=plain.headers.get('etag');
  assert.ok(etag,'an ETag is sent');
  assert.equal(plain.headers.get('cache-control'),'no-cache');
  const packed=await new Promise((resolve,reject)=>http.get(app.origin+'/ethers.js',{headers:{'Accept-Encoding':'br, gzip'}},res=>{let n=0;res.on('data',c=>n+=c.length).on('end',()=>resolve({encoding:res.headers['content-encoding'],n}))}).on('error',reject));
  assert.equal(packed.encoding,'br');
  assert.ok(packed.n<size/2,'brotli at least halves the library');
  const again=await fetch(app.origin+'/ethers.js',{headers:{'If-None-Match':etag}});
  assert.equal(again.status,304,'an unchanged file is only confirmed');
});

test('rate limits return 429 and cached evidence does not count',async()=>{
  const auth=await startApp(tight('auth',2));
  const accessToken=supabase.user(ids.outsider,'outsider@example.test');
  assert.equal((await auth.call('/api/session',{accessToken})).status,200);
  assert.equal((await auth.call('/api/session',{accessToken})).status,200);
  const limited=await auth.call('/api/session',{accessToken});
  assert.equal(limited.status,429);

  const evidenceApp=await startApp(tight('evidence',1));
  const digest=id('evidence-test');
  await (await chain.students.connect(signers[0]).setEnrollment(wallets[2].address,true)).wait();
  await (await chain.credentials.connect(signers[1]).issue(wallets[2].address,digest)).wait();
  const first=await evidenceApp.call('/api/evidence',{digest});
  assert.equal(first.status,200);
  assert.ok(first.body.transactionHash);
  assert.deepEqual((await evidenceApp.call('/api/evidence',{digest})).body,first.body,'served from cache');
  assert.equal((await evidenceApp.call('/api/evidence',{digest:id('missing')})).status,429);
});

test('administrators reject with a note, applicants resubmit, approval follows the chain',async()=>{
  const app=await startApp();
  const admin=await app.signIn(0,'admin');
  const student=await app.signIn(2,'student');
  const application={kind:'Student',name:'Student One',organization:'Test University',evidence:'Student ID 42'};
  assert.equal((await app.call('/api/apply',application,student)).status,200);
  assert.match((await app.call('/api/apply',application,student)).body.error,/already exists/);
  assert.equal((await app.call('/api/applications',{},student)).status,403);

  const wallet=wallets[2].address;
  await (await chain.students.connect(signers[0]).setEnrollment(wallet,false)).wait();
  assert.match((await app.call('/api/review',{wallet,decision:'rejected'},admin)).body.error,/reason/);
  assert.match((await app.call('/api/review',{wallet,decision:'approved'},admin)).body.error,/on-chain/);
  assert.equal((await app.call('/api/review',{wallet,decision:'rejected',note:'The student ID could not be confirmed.'},admin)).status,200);
  const rejected=(await app.call('/api/me',{},student)).body.profile;
  assert.equal(rejected.status,'rejected');
  assert.equal(rejected.review_note,'The student ID could not be confirmed.');

  assert.equal((await app.call('/api/apply',{...application,evidence:'Student ID 42, enrolled 2026'},student)).status,200);
  const resubmitted=(await app.call('/api/me',{},student)).body.profile;
  assert.equal(resubmitted.status,'pending');
  assert.equal(resubmitted.review_note,null);
  assert.equal(resubmitted.evidence,'Student ID 42, enrolled 2026');

  await (await chain.students.connect(signers[0]).setEnrollment(wallet,true)).wait();
  assert.match((await app.call('/api/review',{wallet,decision:'rejected',note:'Too late'},admin)).body.error,/Deactivate/);
  assert.equal((await app.call('/api/review',{wallet,decision:'approved'},admin)).status,200);
  assert.equal((await app.call('/api/me',{},student)).body.profile.status,'approved');
});

test('new issuers get test ETH, a fee outlook and a public institution name',async()=>{
  const app=await startApp(defaultLimits,{funder:signers[3]});
  const admin=await app.signIn(0,'admin');
  // A brand-new wallet with no ETH, signing in with an institutional address.
  const newcomer=Wallet.createRandom();
  const accessToken=supabase.user('00000000-0000-4000-8000-000000000009','registrar@riverside.edu');
  const challenge=await app.call('/api/challenge',{wallet:newcomer.address,accessToken});
  const token=(await app.call('/api/login',{nonce:challenge.body.nonce,signature:await newcomer.signMessage(challenge.body.message)})).body.token;
  assert.equal((await app.call('/api/apply',{kind:'Issuer',name:'Registrar',organization:'Riverside Institute',evidence:'Registrar office'},token)).status,200);

  const listed=(await app.call('/api/applications',{},admin)).body.find(p=>p.wallet===newcomer.address.toLowerCase());
  assert.deepEqual(listed.emailKind,{domain:'riverside.edu',personal:false});
  const wallet=newcomer.address.toLowerCase();
  assert.deepEqual((await app.call('/api/issuers',{wallets:[wallet]})).body,{[wallet]:null},'no name before access is granted');

  await (await chain.credentials.connect(signers[0]).grantRole(role,newcomer.address)).wait();
  const approved=await app.call('/api/review',{wallet,decision:'approved'},admin);
  assert.equal(approved.status,200);
  assert.match(approved.body.funding.transactionHash,/^0x[0-9a-f]{64}$/);
  assert.equal(await provider.getBalance(newcomer.address),parseEther('0.05'));
  assert.match((await app.call('/api/review',{wallet,decision:'approved'},admin)).body.funding.skipped,/already has/,'a second approval does not pay again');

  assert.deepEqual((await app.call('/api/issuers',{wallets:[wallet]})).body,{[wallet]:'Riverside Institute'});
  assert.match((await app.call('/api/issuers',{wallets:[]})).body.error,/between 1 and 25/);
  const fees=(await app.call('/api/me',{},token)).body.fees;
  assert.equal(fees.balance,parseEther('0.05').toString());
  assert.ok(BigInt(fees.perCredential)>0n);
  assert.equal((await app.call('/api/me',{},admin)).body.fees,null,'only issuers get a fee outlook');
  assert.throws(()=>fundingWallet({FUNDING_PRIVATE_KEY:keys[3]},provider,1),/only allowed on test networks/,'never on mainnet');
  assert.equal(fundingWallet({},provider,11155111),null);
  assert.throws(()=>grantAmount({ISSUER_GRANT_ETH:'5'}),/at most 1/);
});

test('only the issuing wallet uploads PDFs, and unattached uploads are cleaned up',async()=>{
  const app=await startApp();
  const issuer=await app.signIn(1,'issuer');
  const student=await app.signIn(2,'student');
  await (await chain.students.connect(signers[0]).setEnrollment(wallets[2].address,true)).wait();
  const proof=title=>({version:'1',chainId:'11155111',registry:config.addresses.credentials.toLowerCase(),issuer:wallets[1].address.toLowerCase(),student:wallets[2].address.toLowerCase(),category:'Course',title,organization:'Test University',description:'',salt:hexlify(randomBytes(32))});
  const kept=proof('Attached course'),dropped=proof('Abandoned course');
  assert.match((await app.call('/api/draft',{proof:{...kept,student:wallets[3].address.toLowerCase()}},issuer)).body.error,/enrolled student/);
  const keptDigest=(await app.call('/api/draft',{proof:kept},issuer)).body.digest;
  const droppedDigest=(await app.call('/api/draft',{proof:dropped},issuer)).body.digest;
  assert.equal(keptDigest,id(canonical(kept)));

  const pdfA=Buffer.from('%PDF-1.4 attached certificate'),pdfB=Buffer.from('%PDF-1.4 abandoned certificate');
  assert.equal((await app.call('/api/document?digest='+keptDigest,pdfA,student,'application/pdf')).status,403);
  assert.match((await app.call('/api/document?digest='+keptDigest,Buffer.from('plain text'),issuer,'application/pdf')).body.error,/PDF/);
  const uploadA=await app.call('/api/document?digest='+keptDigest,pdfA,issuer,'application/pdf');
  assert.equal(uploadA.body.sha256,pdfHash(pdfA));
  await app.call('/api/document?digest='+droppedDigest,pdfB,issuer,'application/pdf');
  const served=await fetch(app.origin+'/documents/'+uploadA.body.sha256.slice(2)+'.pdf');
  assert.equal(served.status,200);
  assert.deepEqual(Buffer.from(await served.arrayBuffer()),pdfA);

  await (await chain.credentials.connect(signers[1]).issue(wallets[2].address,keptDigest)).wait();
  await (await chain.documents.connect(signers[1]).attachDocument(keptDigest,uploadA.body.sha256)).wait();
  const early=await cleanupDocuments({store,pdfStore,documents:chain.documents});
  assert.deepEqual(early,{kept:0,removed:0},'recent uploads are left alone');
  const result=await cleanupDocuments({store,pdfStore,documents:chain.documents,now:Date.now()+25*3600000});
  assert.deepEqual(result,{kept:1,removed:1});
  assert.equal((await fetch(app.origin+'/documents/'+uploadA.body.sha256.slice(2)+'.pdf')).status,200);
  assert.equal((await fetch(app.origin+'/documents/'+pdfHash(pdfB).slice(2)+'.pdf')).status,404);
  assert.deepEqual(await cleanupDocuments({store,pdfStore,documents:chain.documents,now:Date.now()+25*3600000}),{kept:0,removed:0});

  // Anyone holding the attached PDF finds its credential; other files find nothing.
  assert.deepEqual((await app.call('/api/find-document',{sha256:uploadA.body.sha256})).body,{digests:[keptDigest]});
  assert.deepEqual((await app.call('/api/find-document',{sha256:pdfHash(Buffer.from('%PDF-1.4 edited copy'))})).body,{digests:[]});
  assert.match((await app.call('/api/find-document',{sha256:'not a hash'})).body.error,/Invalid PDF fingerprint/);
  // A fingerprint Supabase lists but the chain does not record is not reported.
  const unattached=proof('Never attached');
  const unattachedDigest=(await app.call('/api/draft',{proof:unattached},issuer)).body.digest;
  await store.trackDocument(uploadA.body.sha256,unattachedDigest);
  assert.deepEqual((await app.call('/api/find-document',{sha256:uploadA.body.sha256})).body,{digests:[keptDigest]},'the chain confirms every match');
});

test('every credential has a QR code that opens its verification page',async()=>{
  const app=await startApp();
  const digest='0x'+'ab'.repeat(32);
  const res=await fetch(app.origin+'/qr/'+digest+'.svg');
  assert.equal(res.status,200);
  assert.equal(res.headers.get('content-type'),'image/svg+xml');
  assert.match(res.headers.get('cache-control'),/immutable/);
  assert.match(await res.text(),/^<svg [^>]*viewBox="0 0 (\d+) \1"[\s\S]*<path fill="#0e1512" d="M/);
  assert.equal((await fetch(app.origin+'/qr/0xnothex.svg')).status,400);
});

test('drafts never issued on-chain are removed after the grace period',async()=>{
  const app=await startApp();
  const issuer=await app.signIn(1,'issuer');
  const student=await app.signIn(2,'student');
  await (await chain.students.connect(signers[0]).setEnrollment(wallets[2].address,true)).wait();
  // Earlier tests leave their own drafts; mark them handled so this test counts only its own.
  await cleanupDrafts({store,credentials:chain.credentials,now:Date.now()+8*86400000});
  const draft=title=>({version:'1',chainId:'11155111',registry:config.addresses.credentials.toLowerCase(),issuer:wallets[1].address.toLowerCase(),student:wallets[2].address.toLowerCase(),category:'Certification',title,organization:'Test University',description:'',salt:hexlify(randomBytes(32))});
  const issuedDigest=(await app.call('/api/draft',{proof:draft('Issued certification')},issuer)).body.digest;
  const abandonedDigest=(await app.call('/api/draft',{proof:draft('Abandoned certification')},issuer)).body.digest;
  await (await chain.credentials.connect(signers[1]).issue(wallets[2].address,issuedDigest)).wait();

  assert.deepEqual(await cleanupDrafts({store,credentials:chain.credentials}),{confirmed:0,removed:0},'recent drafts are left alone');
  const later=Date.now()+8*86400000;
  assert.deepEqual(await cleanupDrafts({store,credentials:chain.credentials,now:later}),{confirmed:1,removed:1});
  assert.equal((await app.call('/api/details',{digest:issuedDigest},student)).body.title,'Issued certification');
  assert.equal((await app.call('/api/details',{digest:abandonedDigest},issuer)).body,null);
  assert.deepEqual(await cleanupDrafts({store,credentials:chain.credentials,now:later}),{confirmed:0,removed:0},'confirmed drafts are not checked again');

  // An issuer retrying after cleanup saves the same draft again.
  const retry=draft('Retried certification');
  const retryDigest=(await app.call('/api/draft',{proof:retry},issuer)).body.digest;
  await cleanupDrafts({store,credentials:chain.credentials,now:later});
  assert.equal((await app.call('/api/draft',{proof:retry},issuer)).body.digest,retryDigest);
  assert.equal((await app.call('/api/details',{digest:retryDigest},issuer)).body.title,'Retried certification');
});
