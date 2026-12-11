// Page router. Each workspace lives in its own module.
import {$,esc,short,data,field,submit,panel,status,wire,api,accountDetails,config,state,hooks,creds,docs,revs,hashProof,walletLine,walletName,updateRoleNavigation,saveSession} from '/core.js';
import {authView,resumeSignIn} from '/auth.js';
import {record,display,showEvidence,showPdf,portfolio,findByPdf} from '/records.js';
import {issuePage} from '/issue.js';
import {registerPage,reviewPage} from '/review.js';
import {verifyBatch} from '/batch.js';
import {openTranscript,readProofFile} from '/transcript.js';
import '/experience.js';

const pages={
  register:['','Register','Apply for student enrollment or issuer access.'],
  verify:['','Verify a credential','Check academic records against the registry and trace them to the issuing wallet.'],
  portfolio:['','My portfolio','Manage your enrollment and download proofs to share with evaluators.'],
  issue:['','Issue a credential','Record a course, internship or certification for an enrolled student.'],
  review:['','Review applications','Check identities and evidence before granting registry permissions.']
};
let tab='digest';

const hero=(page,eyebrow,title,sub)=>'<section class="hero" data-page="'+page+'"><div><h1>'+title+'</h1><p>'+sub+'</p></div></section>';

function verifyForm(){
  const names={digest:'Credential ID',...(docs?{pdf:'Certificate PDF'}:{}),wallet:'Student wallet',file:'Proof file',batch:'Batch check'};
  const note=tab==='pdf'?'<p class="form-note">The file is fingerprinted in your browser and is not uploaded. Only the original PDF matches; an edited, printed or re-saved copy will not.</p>':'';
  const input=tab==='pdf'?field('Certificate PDF','pdf','type="file" accept="application/pdf,.pdf"')
    :tab==='batch'?'<label>Credential IDs<textarea name="ids" required maxlength="4000" placeholder="Paste up to 50 IDs, one per line"></textarea></label>'
    :tab==='file'?field('Credential proof or transcript bundle','file','type="file" accept=".json,application/json"')
    :field(names[tab],'query','spellcheck="false" placeholder="'+(tab==='wallet'?'0x… student address':'0x… credential digest')+'"');
  return panel('<h2>Look up a record</h2><div class="tabs">'+Object.entries(names).map(([k,n])=>'<button class="'+(tab===k?'on':'')+'" data-tab="'+k+'" aria-label="'+n+'" aria-pressed="'+(tab===k)+'">'+n+'</button>').join('')+'</div><form id="lookup"><div class="row">'+input+submit('Verify')+'</div>'+note+'</form>');
}

async function verifyPage(body,gen){
  body.innerHTML='<div class="verify-layout">'+verifyForm()+'<section class="ledger"><h2>Registry details</h2><dl><dt>Network</dt><dd>'+esc(config.network.name)+'</dd><dt>Chain ID</dt><dd>'+config.chainId+'</dd><dt>Credential registry</dt><dd title="'+esc(creds.target)+'">'+short(creds.target)+'</dd></dl></section></div>';
  document.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>{tab=b.dataset.tab;render()});
  wire('#lookup','submit',async e=>{
    $('#results').innerHTML='';status('Reading registry…');
    const v=data(e.target);
    let note='';
    if(tab==='pdf')note=await findByPdf(v.pdf);
    else if(tab==='batch')await verifyBatch(v.ids,creds,esc,revs);
    else if(tab==='wallet')await portfolio(v.query.trim());
    else if(tab==='file'){const verified=await readProofFile(v.file,record,hashProof);display(verified.rows,verified.title)}
    else display([await record(v.query.trim())],'Verification result');
    status(note);
  });
  const url=new URL(location.href),params=new URLSearchParams(url.search),incoming=params.get('credential');
  if(!incoming)return;
  // pdf=1 and evidence=1 act once; drop them so later re-renders do not reopen the viewer.
  if(url.searchParams.has('pdf')||url.searchParams.has('evidence')){
    url.searchParams.delete('pdf');url.searchParams.delete('evidence');
    history.replaceState(null,'',url);
  }
  try{
    const row=await record(incoming);
    if(gen!==state.generation)return;
    display([row],'Verification result');
    if(params.get('evidence')==='1')void showEvidence($('[data-evidence]'));
    if(params.get('pdf')==='1'){if(row.pdf)void showPdf(row.digest);else status('No certificate PDF is attached to this credential.',true)}
  }catch(e){if(gen===state.generation)status(e.message,true)}
}

async function portfolioPage(body,profile,gen){
  const {student:enrolled,issuer,administrator:admin}=state.roles,wallet=state.auth.wallet;
  body.innerHTML=panel('<h2>'+esc(profile?.name||'Wallet profile')+'</h2><p class="mono">'+esc(wallet)+'</p><span class="tag">'+(admin?'Administrator':enrolled?'Enrolled student':issuer?'Authorized issuer':profile?'Application on file':'Unregistered')+'</span>');
  if(!enrolled&&!issuer&&!admin)body.insertAdjacentHTML('beforeend','<p><a href="#register">'+(profile?'Check registration status':'Register for registry access')+'</a></p>');
  body.querySelector('.panel').classList.add('wallet-card');
  await portfolio(wallet);
  if(gen!==state.generation||!await creds.count(wallet))return;
  body.querySelector('.wallet-card').insertAdjacentHTML('beforeend','<div class="actions"><button id="buildTranscript">Build transcript</button></div>');
  wire('#buildTranscript','click',async()=>{
    const count=Number(await creds.count(wallet)),rows=[];
    for(let end=count;end>0;end-=5){
      if(gen!==state.generation||state.auth?.wallet!==wallet)return;
      status('Checking portfolio proofs · '+rows.length+' of '+count);
      rows.push(...await Promise.all(Array.from({length:Math.min(end,5)},(_,i)=>creds.at(wallet,end-i-1).then(digest=>record(digest)))));
    }
    if(gen===state.generation&&state.auth?.wallet===wallet){status('');openTranscript(rows,walletLine(wallet),esc)}
  });
}

async function render(){
  const gen=++state.generation;
  let route=location.hash.slice(1)||'verify';
  if(!Object.hasOwn(pages,route)){location.hash='verify';return}
  let profile=null,roles={},accountError;
  if(state.auth){
    try{({profile,roles}=await accountDetails())}catch(error){accountError=error}
  }
  if(gen!==state.generation)return;
  state.roles=roles;
  updateRoleNavigation(roles);
  if(state.auth){
    state.ownName=profile?.name||null;
    $('#account').textContent=walletName(state.auth.wallet)||short(state.auth.wallet);
  }
  let redirectMessage='';
  if(route==='issue'&&!roles.issuer){
    route=roles.student?'portfolio':'register';
    redirectMessage='Issuance is available to approved issuers.';
  }else if(route==='register'&&(roles.student||roles.issuer)){
    route=roles.issuer?'issue':'portfolio';
  }
  if(location.hash&&location.hash!=='#'+route)history.replaceState(null,'','#'+route);
  document.querySelectorAll('nav a').forEach(a=>{
    const active=a.hash==='#'+route;
    a.classList.toggle('active',active);
    if(active)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');
  });
  $('#main').innerHTML=hero(route,...pages[route])+'<div id="body"></div><p id="status" role="status"></p><div id="results" aria-live="polite"></div>';
  const body=$('#body');
  if(redirectMessage)status(redirectMessage);
  if(route==='verify')return verifyPage(body,gen);
  if(!state.auth){
    body.innerHTML=panel('<h2>Connect your workspace</h2><p>'+(route==='register'?'Sign in and connect MetaMask to register.':'Sign in to access your wallet’s records and permissions.')+'</p><button class="primary" id="open">Open workspace</button>');
    wire('#open','click',authView);
    return;
  }
  if(accountError){status(accountError.shortMessage||accountError.message,true);return}
  try{
    if(route==='register')return registerPage(body,profile);
    if(route==='portfolio')return await portfolioPage(body,profile,gen);
    if(route==='review'){
      if(!roles.administrator)throw Error('Sign in with the administrator wallet to review applications.');
      return await reviewPage(body);
    }
    issuePage(body,profile);
  }catch(e){if(gen===state.generation)status(e.shortMessage||e.message,true)}
}

hooks.render=render;
saveSession(state.auth);
$('#network').textContent=config.network.name;
$('#account').onclick=authView;
$('#close').onclick=()=>$('#dialog').close();
window.addEventListener('hashchange',render);
await render();
await resumeSignIn();
// While the tab is open, check now and then whether access changed, so an approval shows up without a click.
setInterval(()=>{if(state.auth&&document.visibilityState==='visible')accountDetails().catch(()=>{})},30000);
