import { createRequire } from 'node:module';

const qrcode=createRequire(import.meta.url)('qrcode-generator');

// Draws a QR code as SVG: dark modules on white with the standard four-module quiet zone,
// so phone cameras read it on screen and on paper in either theme.
export function qrSvg(text){
  const code=qrcode(0,'M');
  code.addData(text);
  code.make();
  const count=code.getModuleCount(),quiet=4,size=count+quiet*2;
  let path='';
  for(let row=0;row<count;row++)for(let col=0;col<count;col++){
    if(code.isDark(row,col))path+='M'+(col+quiet)+' '+(row+quiet)+'h1v1h-1z';
  }
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '+size+' '+size+'" shape-rendering="crispEdges"><rect width="'+size+'" height="'+size+'" fill="#fff"/><path fill="#0e1512" d="'+path+'"/></svg>';
}
