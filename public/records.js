// Reading, showing and acting on individual credential records.
import {ZeroAddress,ZeroHash,getAddress} from '/ethers.js';
import {$,esc,short,panel,status,wire,api,config,state,creds,docs,revs,students,hashProof,walletLine,send,uploadPdf} from '/core.js';
import {previewCertificate} from '/experience.js';
import {openDocument,documentLink,sha256,maxPdfBytes} from '/document.js';
import {readRevocation,revocationNotice,revokeForm} from '/revocation.js';
import {rosette} from '/rosette.js';

let shown=[];

export const showPdf=digest=>openDocument(digest,{documents:docs,revocations:revs,network:config.network,evidence:d=>api('document-evidence',{digest:d}),escape:esc});

// The institution an issuing wallet was approved for, asked once per wallet; null when unknown.
const institutions=new Map();
function institutionOf(wallet){
  wallet=wallet.toLowerCase();
  if(!institutions.has(wallet))institutions.set(wallet,api('issuers',{wallets:[wallet]}).then(names=>names[wallet]||null,()=>{institutions.delete(wallet);return null}));
  return institutions.get(wallet);
}

// Reads a credential from the chain and checks any proof against it.
export async function record(digest,provided){
  if(!/^0x[0-9a-fA-F]{64}$/.test(digest))throw Error('Enter a 32-byte credential ID beginning with 0x.');
  digest=digest.toLowerCase();
  // All reads start together; the chain reads share one batched request.
  const details=provided||!state.auth?Promise.resolve(provided||null):api('details',{digest});
  details.catch(()=>{});
  const [r,attached,revocation]=await Promise.all([creds.records(digest),docs?docs.documents(digest):null,readRevocation(revs,digest)]);
  if(r.issuer===ZeroAddress)throw Error('No credential with this ID exists in this registry.');
  const pdf=attached&&attached.sha256Hash!==ZeroHash?attached.sha256Hash:null;
  const [proof,institution]=await Promise.all([details,institutionOf(r.issuer)]);
  if(proof&&(hashProof(proof)!==digest||proof.student!==r.student.toLowerCase()||proof.issuer!==r.issuer.toLowerCase()||proof.registry!==creds.target.toLowerCase()||proof.chainId!==String(config.chainId)))throw Error('Credential details do not match the on-chain record.');
  const issued=new Date(Number(r.issuedAt)*1000);
  return {digest,proof,pdf,revocation,issuer:r.issuer.toLowerCase(),student:r.student.toLowerCase(),institution,issuerLabel:(institution?institution+' · ':'')+walletLine(r.issuer),studentLabel:walletLine(r.student),issued:issued.toUTCString(),issuedLocal:issued.toLocaleString()};
}

function actions(rec){
  const wallet=state.auth?.wallet.toLowerCase(),roles=state.roles||{};
  const issuing=wallet===rec.issuer&&roles.issuer;
  const d=rec.digest;
  return '<div class="actions"><button data-share="'+d+'">Copy verification link</button><button data-evidence="'+d+'">View block and transaction</button>'+
    (rec.pdf?'<a class="button" data-pdf="'+d+'" href="'+esc(documentLink(d))+'">View certificate PDF</a>':'')+
    (rec.proof?'<button data-download="'+d+'">Download proof</button><button data-print="'+d+'">View certificate</button>':'')+
    (docs&&!rec.pdf&&!rec.revocation&&issuing?'<button data-attach="'+d+'">Attach certificate PDF</button>':'')+
    (revs&&!rec.revocation&&(issuing||roles.administrator)?'<button class="danger-outline" data-revoke="'+d+'">Revoke</button>':'')+
    '</div>';
}
const details=rec=>'<dl>'+[['Issued',rec.issuedLocal],['Issuer',rec.issuerLabel],['Student',rec.studentLabel],['Credential ID',rec.digest]].map(([k,v])=>'<dt>'+k+'</dt><dd class="mono">'+esc(v)+'</dd>').join('')+'</dl>';
const tail=rec=>actions(rec)+'<div class="record-action"></div><div class="chain-evidence" aria-live="polite"></div>';

// A single result gets the full record sheet: verdict, details, the credential's rosette and its history.
function sheet(rec){
  const p=rec.proof,r=rec.revocation;
  const verdict=r?'Revoked on '+r.revokedAt.toLocaleDateString(undefined,{day:'numeric',month:'long',year:'numeric'})+'. '+r.reason+'.'
    :p?'Authentic. The details match the registry entry.':'Recorded on the registry. Load the proof file to see its details.';
  const label=r?'Revoked':p?'Verified':'On record';
  const step=(cls,title,text)=>'<li class="'+cls+'"><b>'+title+'</b>'+esc(text)+'</li>';
  return '<article class="sheet'+(r?' is-revoked':'')+'" data-record="'+rec.digest+'"><div class="sheet-top"><div class="sheet-copy">'+
    '<p class="verdict" role="'+(r?'alert':'status')+'">'+esc(verdict)+'</p>'+
    '<h3 class="sheet-title">'+esc(p?.title||'Credential on record')+'</h3>'+
    (p?'<p class="sheet-sub">'+esc(p.organization)+' · '+esc(p.category)+'</p>'+(p.description?'<p>'+esc(p.description)+'</p>':''):'<p class="sheet-sub">'+(rec.institution?'Issued by '+esc(rec.institution)+'. ':'')+'Private details stay with the holder until they share the proof.</p>')+
    details(rec)+'</div>'+
    '<div class="field">'+rosette(rec.digest)+'<span class="field-tag">Status<b>'+label+'</b></span><span class="field-id">Pattern drawn from<br>'+esc(short(rec.digest))+'</span></div></div>'+
    '<ol class="history">'+step('done','Issued',rec.issuedLocal)+
    step(rec.pdf?'done':'off',rec.pdf?'Certificate PDF attached':'No certificate PDF',rec.pdf?'Fingerprint stored on the chain':'Nothing attached to this credential')+
    (r?step('alarm','Revoked',r.reason+' · '+r.revokedAt.toLocaleString()):step('off','Not revoked','Checked '+new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})))+
    '</ol>'+tail(rec)+'</article>';
}
function card(rec){
  if(shown.length===1)return sheet(rec);
  const p=rec.proof;
  const tag=rec.revocation?'<span class="tag revoked">Revoked</span>':'<span class="tag">'+(p?'Proof matched':'On-chain record')+'</span>';
  return '<article class="item'+(rec.revocation?' is-revoked':'')+'" data-record="'+rec.digest+'"><div class="thumb">'+rosette(rec.digest,{lines:10,steps:200,weight:2.2})+'</div>'+tag+'<h3>'+esc(p?.title||'Credential provenance')+'</h3>'+
    (rec.revocation?revocationNotice(rec.revocation,esc,walletLine):'')+
    (p?'<p>'+esc(p.category)+' · '+esc(p.organization)+'</p><p>'+esc(p.description)+'</p>':'<p>Upload the holder’s proof file to match its private details.</p>')+
    details(rec)+tail(rec)+'</article>';
}

export async function showEvidence(button,transactionHash){
  const target=button.closest('[data-record]').querySelector('.chain-evidence');
  button.disabled=true;
  target.textContent='Reading block and transaction…';
  try{
    const receipt=await api('evidence',{digest:button.dataset.evidence,transactionHash});
    if(!receipt)throw Error('The issuing transaction is unavailable from this registry.');
    const explorer=esc(config.network.explorerUrl);
    const links='<a class="button" href="'+explorer+'/block/'+receipt.blockNumber+'" target="_blank" rel="noopener noreferrer">Open block '+receipt.blockNumber+'</a><a class="button" href="'+explorer+'/tx/'+receipt.transactionHash+'" target="_blank" rel="noopener noreferrer">Open transaction</a>';
    target.innerHTML='<h4>'+esc(config.network.name)+'</h4><dl><dt>Block</dt><dd>'+receipt.blockNumber+'</dd><dt>Block hash</dt><dd class="mono">'+esc(receipt.blockHash)+'</dd><dt>Transaction</dt><dd class="mono">'+esc(receipt.transactionHash)+'</dd></dl><div class="actions">'+links+'</div>';
    button.hidden=true;
  }catch(e){target.textContent=e.message;button.disabled=false}
}

function bind(root){
  const find=digest=>shown.find(r=>r.digest===digest);
  root.querySelectorAll('[data-evidence]').forEach(b=>b.onclick=()=>showEvidence(b));
  root.querySelectorAll('[data-print]').forEach(b=>b.onclick=()=>previewCertificate(find(b.dataset.print),esc,showPdf));
  root.querySelectorAll('[data-pdf]').forEach(a=>a.onclick=e=>{if(e.ctrlKey||e.metaKey||e.shiftKey||e.button)return;e.preventDefault();void showPdf(a.dataset.pdf)});
  root.querySelectorAll('[data-share]').forEach(b=>b.onclick=async()=>{
    const link=new URL('/',location.origin);link.searchParams.set('credential',b.dataset.share);link.hash='verify';
    try{await navigator.clipboard.writeText(link.href);status('Verification link copied.')}
    catch{status('Verification link: '+link.href)}
  });
  root.querySelectorAll('[data-download]').forEach(b=>b.onclick=()=>{
    const r=find(b.dataset.download);
    const a=document.createElement('a'),url=URL.createObjectURL(new Blob([JSON.stringify(r.proof,null,2)],{type:'application/json'}));
    a.href=url;a.download='CredChain-'+r.digest.slice(2,14)+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  });
  root.querySelectorAll('[data-attach]').forEach(b=>b.onclick=()=>attachPdf(find(b.dataset.attach)));
  root.querySelectorAll('[data-revoke]').forEach(b=>b.onclick=()=>openRevoke(find(b.dataset.revoke)));
}

export function display(records,title,more=''){
  shown=records;
  $('#results').innerHTML=panel('<h2>'+esc(title)+'</h2>'+records.map(card).join('')+more);
  bind($('#results'));
}

// Re-reads one record after an action and redraws only that card.
async function refresh(rec){
  const next=await record(rec.digest,rec.proof);
  shown=shown.map(r=>r.digest===rec.digest?next:r);
  const el=document.querySelector('[data-record="'+rec.digest+'"]');
  if(el){el.outerHTML=card(next);bind(document.querySelector('[data-record="'+rec.digest+'"]'))}
  return next;
}
function actionArea(rec){return document.querySelector('[data-record="'+rec.digest+'"] .record-action')}

// Attaches a certificate PDF to a credential that was issued without one.
function attachPdf(rec){
  const input=document.createElement('input');
  input.type='file';input.accept='application/pdf,.pdf';
  input.onchange=async()=>{
    const area=actionArea(rec),file=input.files[0];
    if(!file)return;
    const note=(text,error)=>status(text,error,area);
    try{
      if(file.size>maxPdfBytes)throw Error('Choose a PDF under 2 MB.');
      const bytes=await file.arrayBuffer();
      if(new TextDecoder().decode(bytes.slice(0,5))!=='%PDF-')throw Error('The certificate must be a PDF file.');
      const hash=await sha256(bytes);
      note('Uploading certificate PDF…');
      if(await uploadPdf(rec.digest,bytes)!==hash)throw Error('The uploaded PDF hash did not match. Try again.');
      note('Confirm the certificate PDF hash in MetaMask…');
      await send(docs,'attachDocument',[rec.digest,hash]);
      await refresh(rec);
      status('Certificate PDF attached.');
    }catch(e){note(e.shortMessage||e.message,true)}
  };
  input.click();
}

function openRevoke(rec){
  const area=actionArea(rec);
  area.innerHTML=revokeForm(rec.digest);
  area.querySelector('[data-cancel]').onclick=()=>{area.innerHTML=''};
  wire(area.querySelector('form'),'submit',async e=>{
    const reason=Number(new FormData(e.target).get('reason'));
    status('Confirm the revocation in MetaMask…',false,area);
    try{await send(revs,'revoke',[rec.digest,reason])}
    catch(err){status(err.shortMessage||err.message,true,area);return}
    await refresh(rec);
    status('Credential revoked.');
  });
}

// Finds the credential a certificate PDF belongs to by its fingerprint. The file never leaves the browser;
// the server only receives the SHA-256 hash, and the chain confirms every match.
export async function findByPdf(file){
  if(!file?.size)throw Error('Choose the certificate PDF.');
  if(file.size>maxPdfBytes)throw Error('This file is larger than any CredChain certificate, so it cannot match one.');
  const bytes=await file.arrayBuffer();
  if(new TextDecoder().decode(bytes.slice(0,5))!=='%PDF-')throw Error('That file is not a PDF.');
  const {digests}=await api('find-document',{sha256:await sha256(bytes)});
  if(!digests.length)throw Error('No credential has this exact PDF. An edited, printed or re-saved copy will not match; ask the holder for the original file or their verification link.');
  display(await Promise.all(digests.map(d=>record(d))),'Verification result');
  return 'This PDF is the exact file whose fingerprint was recorded on the chain for '+(digests.length===1?'this credential':'these credentials')+'.';
}

export async function portfolio(wallet,page=0){
  wallet=getAddress(wallet);
  const count=Number(await creds.count(wallet));
  if(!count){display([],await students.enrolled(wallet)?'Enrolled student · no credentials yet':'No credentials for this wallet');return}
  const start=page*10,ids=await Promise.all(Array.from({length:Math.min(10,count-start)},(_,i)=>creds.at(wallet,count-1-start-i)));
  const rows=await Promise.all(ids.map(x=>record(x)));
  display(rows,'Portfolio · '+count+' credential'+(count===1?'':'s'),'<div class="actions">'+(page?'<button id="prev">Previous</button>':'')+(start+10<count?'<button id="next">Next</button>':'')+'</div>');
  wire('#next','click',()=>portfolio(wallet,page+1));
  wire('#prev','click',()=>portfolio(wallet,page-1));
}
