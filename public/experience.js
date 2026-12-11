import {rosette} from '/rosette.js';
const install=document.querySelector('#install'),help=document.querySelector('#installHelp');
let pending;
const standalone=()=>matchMedia('(display-mode: standalone)').matches||navigator.standalone===true;
install.hidden=standalone();
window.addEventListener('beforeinstallprompt',e=>{e.preventDefault();pending=e});
window.addEventListener('appinstalled',()=>{pending=null;install.hidden=true;help.close()});
install.onclick=async()=>{
 if(pending){const ev=pending;pending=null;await ev.prompt();await ev.userChoice}
 else help.showModal();
};
document.querySelector('#installClose').onclick=()=>help.close();
if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>{});
export function previewCertificate(rec,escape,openPdf){
 const dialog=document.querySelector('#certificate'),p=rec.proof;
 const detail=(name,value)=>'<dt>'+name+'</dt><dd class="mono">'+escape(value)+'</dd>';
 dialog.querySelector('article').innerHTML='<div class="cert-mark">'+rosette(rec.digest)+'</div>'+(rec.revocation?'<div class="revoked-stamp" role="alert">Revoked · '+escape(rec.revocation.reason)+'</div>':'')+'<div class="eyebrow">CredChain · '+escape(p.category)+'</div><h2>'+escape(p.title)+'</h2><h3>'+escape(p.organization)+'</h3><p>'+escape(p.description)+'</p><dl>'+detail('Student wallet',rec.studentLabel)+detail('Issued',rec.issued)+detail('Issuer wallet',rec.issuerLabel)+detail('Chain ID',p.chainId)+detail('Registry',p.registry)+detail('Credential ID',rec.digest)+'</dl><footer class="cert-foot"><span>Scan the code to open this credential’s verification page, or check it with its ID and the original CredChain proof file.</span><img class="cert-qr" src="/qr/'+rec.digest+'.svg" width="104" height="104" alt="QR code that opens this credential’s verification page"></footer>'+(rec.pdf?'<div class="actions pdf-link"><a class="button primary" href="/?credential='+rec.digest+'&amp;pdf=1#verify">Open certificate PDF</a></div>':'');
 const link=dialog.querySelector('.pdf-link a');
 if(link)link.onclick=e=>{if(e.ctrlKey||e.metaKey||e.shiftKey||e.button)return;e.preventDefault();dialog.close();openPdf(rec.digest)};
 dialog.showModal();
}
// Theme switch: follows the system until the visitor picks one, then remembers it on this device.
const themeButton=document.querySelector('#theme'),dark=matchMedia('(prefers-color-scheme: dark)');
const isDark=()=>(document.documentElement.dataset.theme||(dark.matches?'dark':'light'))==='dark';
const showTheme=()=>{const on=isDark();themeButton.textContent=on?'Light':'Dark';themeButton.setAttribute('aria-label',on?'Switch to light mode':'Switch to dark mode')};
themeButton.onclick=()=>{const next=isDark()?'light':'dark';document.documentElement.dataset.theme=next;try{localStorage.setItem('cc-theme',next)}catch{}showTheme()};
dark.addEventListener('change',showTheme);
showTheme();
document.querySelector('#printCertificate').onclick=()=>window.print();
document.querySelector('#closeCertificate').onclick=()=>document.querySelector('#certificate').close();

