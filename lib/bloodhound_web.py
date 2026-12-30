"""Pagine SLWeb di BloodHound: elenco delle raccolte e grafo interattivo."""
from __future__ import annotations

import html

_CSS = """<style>
.bh [hidden]{display:none!important}
.bh{max-width:1500px;margin:0 auto;padding:24px 24px 60px}
.bh h2{font-size:15px;margin:26px 0 10px}
.bh p{line-height:1.6;font-size:13px;color:var(--text2);max-width:90ch}
.bh input,.bh select{background:var(--bg);border:1px solid var(--border);border-radius:4px;
padding:7px 10px;color:var(--text);font:inherit;font-size:13px;min-width:0}
.bh input:focus,.bh select:focus{border-color:var(--accent);outline:none}
.bh-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}
.bh-form label{display:grid;gap:4px;font-size:12px;color:var(--text2)}
.bh pre{background:var(--code-bg);border:1px solid var(--border);border-radius:6px;padding:12px 14px;
margin:8px 0;font-size:12.5px;line-height:1.6;white-space:pre-wrap;overflow-wrap:anywhere}
.bh-cmd{position:relative}.bh-cmd pre{padding-right:84px}
.bh-cmd .copy-btn{position:absolute;top:8px;right:8px}
.bh details summary{cursor:pointer;color:var(--text2);font-size:13px}
.bh-drop{border:1px dashed var(--border);border-radius:6px;padding:26px;text-align:center;color:var(--text2);
font-size:13px;cursor:pointer;display:block}
.bh-drop:hover,.bh-drop.over,.bh-drop:focus-within{border-color:var(--accent);color:var(--text)}
.bh-drop input{position:absolute;opacity:0;width:1px;height:1px}
.bh-msg{min-height:20px;margin:8px 0;font-size:13px;color:var(--text2)}.bh-msg.err{color:var(--red)}
.bh-scroll{overflow-x:auto;border:1px solid var(--border);border-radius:6px}
.bh-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px}
.bh-find{position:relative;flex:1;min-width:220px;max-width:420px}.bh-find input{width:100%}
.bh-hits{position:absolute;z-index:15;left:0;right:0;top:100%;background:var(--surface);max-height:320px;
overflow:auto;border:1px solid var(--border);border-radius:0 0 6px 6px}
.bh-link{display:flex;gap:8px;align-items:baseline;width:100%;text-align:left;background:none;border:0;
padding:6px 10px;color:var(--text);font:inherit;font-size:13px;cursor:pointer;overflow-wrap:anywhere}
.bh-link:hover,.bh-link:focus-visible,.bh-link.sel{background:var(--hover);outline:none}
.bh-link small{color:var(--text2)}
.bh-tag{font-size:10px;font-weight:700;border-radius:3px;padding:1px 5px;color:#0d1117;flex-shrink:0}
.bh-tab{font:inherit;font-size:12px;padding:6px 11px;border-radius:4px;cursor:pointer;background:var(--surface);
border:1px solid var(--border);color:var(--text2)}
.bh-tab:hover,.bh-tab:focus-visible{border-color:var(--accent);outline:none}
.bh-tab.sel{background:var(--accent);border-color:var(--accent);color:var(--bg);font-weight:700}
.bh-main{display:grid;grid-template-columns:minmax(0,1fr) 360px;gap:12px}
.bh-canvas{position:relative;border:1px solid var(--border);border-radius:6px;background:var(--code-bg);
height:min(68vh,680px);min-height:380px;overflow:hidden}
.bh-canvas svg{width:100%;height:100%;display:block;cursor:grab;touch-action:none}
.bh-canvas svg.drag{cursor:grabbing}
.bh-zoom{position:absolute;right:8px;bottom:8px;display:flex;gap:4px}
.bh-side{border:1px solid var(--border);border-radius:6px;background:var(--surface);padding:12px 14px;
height:min(68vh,680px);min-height:380px;overflow:auto;font-size:13px}
.bh-side h3{font-size:14px;margin:0 0 8px;overflow-wrap:anywhere}
.bh-side h4{font-size:13px;margin:14px 0 4px;color:var(--accent)}
.bh-side p{margin:4px 0 8px}
.bh-side dl{display:grid;grid-template-columns:max-content 1fr;gap:3px 10px;font-size:12px;margin:10px 0}
.bh-side dt{color:var(--text2)}.bh-side dd{margin:0;overflow-wrap:anywhere;min-width:0}
.bh-acts{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}
.bh-note{color:var(--yellow)!important}
.bh .bh-sum{max-width:none;font-size:14px;margin:0 0 10px;color:var(--text)}
.bh-node{cursor:pointer;outline:none}
.bh-node rect{fill:var(--surface);stroke-width:1.5}
.bh-node:hover rect,.bh-node:focus-visible rect{fill:var(--hover)}
.bh-node.start rect{stroke-width:3}.bh-node.crit rect:first-of-type{stroke:var(--red);stroke-width:3}
.bh-node.pick rect{fill:var(--hover)}.bh-node.off{opacity:.55}
.bh-node text{fill:var(--text);font-size:12px}.bh-node .k{font-size:9px;font-weight:700;fill:#0d1117}
.bh-edge{cursor:pointer;outline:none}.bh-edge path{fill:none;stroke:var(--text2);stroke-width:1.3;opacity:.6}
.bh-edge .hit{stroke:transparent;stroke-width:14;opacity:1}
.bh-edge text{fill:var(--text2);font-size:10.5px;text-anchor:middle;paint-order:stroke;
stroke:var(--code-bg);stroke-width:4px}
.bh-edge:hover path:not(.hit),.bh-edge:focus-visible path:not(.hit),.bh-edge.pick path:not(.hit){stroke:var(--accent);opacity:1;stroke-width:2}
.bh-edge:hover text,.bh-edge.pick text{fill:var(--accent)}
@media(max-width:900px){.bh{padding:12px 12px 60px}.bh-main{grid-template-columns:minmax(0,1fr)}.bh-side{height:auto;min-height:0}}
</style>"""

_JS_LIST = r"""
(function(){
'use strict';
var $=function(id){return document.getElementById(id);};
// Stesso criterio di shlex.quote. La password resta in questa pagina.
function q(v){return /^[\w@%+=:,.\/-]+$/.test(v)?v:"'"+v.replace(/'/g,"'\\''")+"'";}
function build(){
  var v=function(id,fallback){var x=$(id).value.trim();return x?q(x):fallback;};
  var pass=$('bh-p').value;
  $('bh-cmd').textContent='bloodhound-python -d '+v('bh-d','<dominio>')+' -u '+v('bh-u','<utente>')+
    ' -p '+(pass?"'"+pass.replace(/'/g,"'\\''")+"'":"'<password>'")+' -ns '+v('bh-ns','<IP_DC>')+' -c all --zip';
  $('bh-send').textContent='curl -F "file=@$(ls -t *bloodhound.zip | head -n1)" '+location.origin+'/api/bloodhound/upload';
}
['bh-d','bh-u','bh-p','bh-ns'].forEach(function(id){$(id).addEventListener('input',build);});
build();
document.querySelectorAll('[data-from]').forEach(function(b){
  b.addEventListener('click',function(){slCopy($(b.dataset.from).textContent);});
});
function send(files){
  if(!files.length)return;
  var form=new FormData(), msg=$('bh-msg');
  Array.from(files).forEach(function(f){form.append('file',f);});
  msg.className='bh-msg'; msg.textContent='Importazione in corso…';
  fetch('/api/bloodhound/upload',{method:'POST',body:form}).then(function(r){return r.json();}).then(function(d){
    if(!d.ok)throw new Error(d.error);
    location.href='/bloodhound/'+d.id;
  }).catch(function(e){msg.className='bh-msg err'; msg.textContent=e.message; $('bh-file').value='';});
}
$('bh-file').addEventListener('change',function(){send(this.files);});
var drop=$('bh-drop');
['dragover','dragleave','drop'].forEach(function(n){drop.addEventListener(n,function(e){
  e.preventDefault(); drop.classList.toggle('over',n==='dragover');
  if(n==='drop')send(e.dataTransfer.files);
});});
document.querySelectorAll('.bh-del').forEach(function(b){b.addEventListener('click',function(){
  if(!confirm('Eliminare la raccolta #'+b.dataset.id+' ('+b.dataset.name+')?'))return;
  fetch('/api/bloodhound/delete',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({id:b.dataset.id})}).then(function(r){return r.json();}).then(function(d){
    if(d.ok)location.reload(); else alert(d.error);
  }).catch(function(e){alert(e.message);});
});});
})();
"""

# Nomi, descrizioni e attributi arrivano dal dominio analizzato: solo textContent.
_JS_GRAPH = r"""
(function(){
'use strict';
var API='/api/bloodhound/'+document.getElementById('bh').dataset.id, NS='http://www.w3.org/2000/svg';
var $=function(id){return document.getElementById(id);};
var COLORS={User:'#3fb950',Group:'#e3b341',Computer:'#ff7b72',Domain:'#39c5cf',GPO:'#bc8cff',OU:'#ffa657',
  Container:'#9da7b3'};
var SHORT={User:'UTENTE',Group:'GRUPPO',Computer:'PC',Domain:'DOMINIO',Container:'CARTELLA',CertTemplate:'TEMPLATE'};
var W=210,H=36;
var state={mode:'reach',node:'',to:''}, info=null, data=null, box=null, down=false, request=0;

function el(tag,cls,text){
  var n=document.createElement(tag); if(cls)n.className=cls;
  if(text!==undefined&&text!==null)n.textContent=String(text); return n;
}
function svg(tag,attrs,text){
  var n=document.createElementNS(NS,tag);
  Object.keys(attrs||{}).forEach(function(k){n.setAttribute(k,attrs[k]);});
  if(text!==undefined)n.textContent=text; return n;
}
function color(t){return COLORS[t]||'#79c0ff';}
function get(path,params){
  var p=new URLSearchParams(params||{}).toString();
  return fetch(API+path+(p?'?'+p:''),{cache:'no-store'}).then(function(r){
    return r.json().then(function(d){if(!r.ok)throw new Error(d.error||'HTTP '+r.status);return d;});});
}
function fail(e){$('bh-sum').textContent='Errore: '+e.message;}
function tag(type){
  var t=el('span','bh-tag',SHORT[type]||type.toUpperCase()); t.style.background=color(type); return t;
}
function link(node,extra,onclick){
  var b=el('button','bh-link'); b.type='button'; b.appendChild(tag(node.type));
  var s=el('span',null,node.name+' '); if(extra)s.appendChild(el('small',null,extra));
  b.appendChild(s); b.addEventListener('click',onclick||function(){go({node:node.id});}); return b;
}

// ── Stato e URL ──
function go(change,keep){
  Object.keys(change).forEach(function(k){state[k]=change[k];});
  if(!keep){
    var p=new URLSearchParams();
    if(state.node){p.set('mode',state.mode);p.set('node',state.node);if(state.to&&state.mode==='path')p.set('to',state.to);}
    history.pushState(null,'',location.pathname+(p.toString()?'?'+p:''));
  }
  load();
}
function readUrl(){
  var p=new URLSearchParams(location.search), m=p.get('mode');
  state={mode:['reach','path','inbound','direct'].indexOf(m)>=0?m:'reach',node:p.get('node')||'',to:p.get('to')||''};
}
function load(){
  document.querySelectorAll('[data-mode]').forEach(function(b){
    var on=!!state.node&&b.dataset.mode===state.mode;
    b.classList.toggle('sel',on); b.setAttribute('aria-pressed',on); b.disabled=!state.node;
  });
  $('bh-to').hidden=state.mode!=='path'||!state.node;
  $('bh-graph').hidden=!state.node; $('bh-start').hidden=!!state.node;
  if(!state.node){$('bh-sum').textContent='Cerca l\u2019utente che hai compromesso, oppure parti da uno degli elenchi.';return;}
  var mine=++request;
  get('/graph',state).then(function(d){
    if(mine!==request)return;
    data=d; draw(); summary(); target(); showNode(state.node);
  }).catch(function(e){if(mine===request)fail(e);});
}
function target(){
  var sel=$('bh-to'), first=el('option',null,'Qualsiasi obiettivo critico'); first.value='';
  var list=info.goals.slice();
  if(state.to&&!list.some(function(g){return g.id===state.to;}))list.push(data.goal||{id:state.to,name:state.to});
  sel.replaceChildren.apply(sel,[first].concat(list.map(function(g){
    var o=el('option',null,g.name); o.value=g.id; return o;})));
  sel.value=state.to;
}
function name(id){var n=data.nodes.find(function(x){return x.id===id;});return n?n.name:id;}
function summary(){
  var who=name(data.start), t;
  if(state.mode==='reach'){
    t=data.controlled?who+' può arrivare a controllare '+(data.controlled===1?'1 oggetto':data.controlled+' oggetti')+
      (data.critical?', compreso un obiettivo critico (bordo rosso).':', ma nessun obiettivo critico.')
      :'Con questi dati '+who+' non controlla altri oggetti.';
  }else if(state.mode==='path'){
    var goal=data.goal?data.goal.name:'un obiettivo critico';
    t=data.already?who+' è già l\u2019obiettivo.':data.length
      ?who+' arriva a '+goal+' in '+(data.length===1?'1 passo':data.length+' passi')+'. Sono mostrati tutti i percorsi più brevi.'
      :'Nessun percorso da '+who+' a '+goal+' in questi dati.';
  }else if(state.mode==='inbound')
    t=data.nodes.length>1?'Chi può arrivare a controllare '+who+'.':'Nessuno, in questi dati, controlla '+who+'.';
  else t='Relazioni dirette di '+who+': le frecce in entrata sono i permessi di altri su di lui, quelle in uscita i suoi.';
  if((state.mode==='reach'&&!data.critical||state.mode==='path'&&!data.length&&!data.already)&&!info.adcs)
    t+=' I certificati (ADCS) non fanno parte di questi dati: controllali con certipy find -vulnerable.';
  if(data.hidden)t+=' Altri '+data.hidden+' oggetti non sono disegnati.';
  $('bh-sum').textContent=t;
}

// ── Disegno: colonne per distanza dal punto di partenza ──
function layout(){
  var cols={}, pos={};
  data.nodes.forEach(function(n){(cols[n.layer]=cols[n.layer]||[]).push(n);});
  var keys=Object.keys(cols).map(Number).sort(function(a,b){return a-b;});
  var near={};
  data.edges.forEach(function(e){(near[e.from]=near[e.from]||[]).push(e.to);(near[e.to]=near[e.to]||[]).push(e.from);});
  function place(){keys.forEach(function(k){cols[k].forEach(function(n,i){pos[n.id]=i-(cols[k].length-1)/2;});});}
  place();
  // Ogni nodo si avvicina alla media dei vicini: meno incroci tra gli archi.
  for(var pass=0;pass<8;pass++){
    (pass%2?keys.slice().reverse():keys).forEach(function(k){
      var score=new Map(cols[k].map(function(n){
        var l=(near[n.id]||[]).filter(function(x){return pos[x]!==undefined;});
        return [n.id,l.length?l.reduce(function(s,x){return s+pos[x];},0)/l.length:pos[n.id]];}));
      cols[k].sort(function(a,b){return score.get(a.id)-score.get(b.id);});
      place();
    });
  }
  // In orizzontale o in verticale, secondo quale riempie meglio il riquadro.
  var most=Math.max.apply(null,keys.map(function(k){return cols[k].length;})), n=keys.length;
  var r=$('bh-svg').getBoundingClientRect();
  var across=Math.min(r.width/(n*(W+150)),r.height/(most*(H+14)));
  var below=Math.min(r.width/(most*(W+18)),r.height/(n*(H+62)));
  down=below>across;
  var out={};
  keys.forEach(function(k,i){cols[k].forEach(function(n){
    out[n.id]=down?{x:pos[n.id]*(W+18),y:i*(H+62)}:{x:i*(W+150),y:pos[n.id]*(H+14)};});});
  return out;
}
function draw(){
  var pos=layout(), root=$('bh-svg'), g=svg('g');
  root.replaceChildren();
  var defs=svg('defs'), m=svg('marker',{id:'bh-arrow',viewBox:'0 0 8 8',refX:8,refY:4,markerWidth:7,markerHeight:7,orient:'auto-start-reverse'});
  m.appendChild(svg('path',{d:'M0 0L8 4L0 8z',fill:'#8b949e'})); defs.appendChild(m); root.appendChild(defs);
  data.edges.forEach(function(e){
    var a=pos[e.from], b=pos[e.to], back=down?b.y<a.y:b.x<a.x;
    // Relazioni opposte tra gli stessi due nodi: linee separate.
    var off=back?9:0, x1,y1,x2,y2,c1,c2;
    if(down){
      x1=a.x+W/2+off; x2=b.x+W/2+off; y1=a.y+(back?0:H); y2=b.y+(back?H:-7);
      c1=[x1,(y1+y2)/2]; c2=[x2,(y1+y2)/2];
    }else{
      x1=a.x+(back?0:W); x2=b.x+(back?W:0); y1=a.y+H/2+off; y2=b.y+H/2+off;
      c1=[(x1+x2)/2,y1]; c2=[(x1+x2)/2,y2];
    }
    var d='M'+x1+' '+y1+'C'+c1.join(' ')+' '+c2.join(' ')+' '+x2+' '+y2;
    var n=svg('g',{'class':'bh-edge',tabindex:0,role:'button','aria-label':name(e.from)+' '+e.rights.join(', ')+' '+name(e.to)});
    n.appendChild(svg('path',{d:d,'marker-end':'url(#bh-arrow)'})); n.appendChild(svg('path',{d:d,'class':'hit'}));
    // L'etichetta sta vicino al lato con meno archi sovrapposti.
    var t=.5+(e.from===data.start?.08:e.to===data.start?-.08:0), u=1-t;
    var lx=u*u*u*x1+3*u*u*t*c1[0]+3*u*t*t*c2[0]+t*t*t*x2, ly=u*u*u*y1+3*u*u*t*c1[1]+3*u*t*t*c2[1]+t*t*t*y2;
    n.appendChild(svg('text',{x:lx,y:ly+(back?12:-4)},e.rights[0]+(e.rights.length>1?' +'+(e.rights.length-1):'')));
    press(n,function(){pick(n);showEdge(e);}); g.appendChild(n);
  });
  data.nodes.forEach(function(d){
    var p=pos[d.id], c=color(d.type), label=d.name.split('@')[0];
    var n=svg('g',{'class':'bh-node'+(d.id===data.start?' start':'')+(d.critical?' crit':'')+(d.disabled?' off':''),
      transform:'translate('+p.x+' '+p.y+')',tabindex:0,role:'button','aria-label':d.name,'data-id':d.id});
    n.appendChild(svg('title',{},d.name+(d.disabled?' (disabilitato)':'')));
    n.appendChild(svg('rect',{width:W,height:H,rx:6,stroke:c}));
    var k=SHORT[d.type]||d.type.toUpperCase(), kw=Math.min(k.length*6+8,70);
    n.appendChild(svg('rect',{x:6,y:-7,width:kw,height:13,rx:3,stroke:'none',style:'fill:'+c}));
    n.appendChild(svg('text',{x:10,y:3,'class':'k'},k.slice(0,11)));
    n.appendChild(svg('text',{x:10,y:24},label.length>26?label.slice(0,25)+'…':label));
    press(n,function(){pick(n);showNode(d.id);}); g.appendChild(n);
  });
  root.appendChild(g); fit();
}
function press(n,fn){
  n.addEventListener('click',function(){if(!moved)fn();});
  n.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();fn();}});
}
function pick(n){document.querySelectorAll('#bh-svg .pick').forEach(function(x){x.classList.remove('pick');});n.classList.add('pick');}
function apply(){$('bh-svg').setAttribute('viewBox',[box.x,box.y,box.w,box.h].join(' '));}
function fit(){
  var root=$('bh-svg'), g=root.querySelector('g:last-of-type'), r=root.getBoundingClientRect();
  if(!g||!r.width)return;
  g=root.lastElementChild; var b=g.getBBox(), pad=46;
  // Mai più grande del naturale: un nodo solo non deve riempire lo schermo.
  var s=Math.max((b.width+pad*2)/r.width,(b.height+pad*2)/r.height,.8);
  box={w:r.width*s,h:r.height*s}; box.x=b.x+b.width/2-box.w/2; box.y=b.y+b.height/2-box.h/2; apply();
}
function zoom(f,cx,cy){
  if(!box)return; if(cx===undefined){cx=box.x+box.w/2;cy=box.y+box.h/2;}
  box={x:cx-(cx-box.x)*f,y:cy-(cy-box.y)*f,w:box.w*f,h:box.h*f}; apply();
}
var held=null, moved=false, area=$('bh-svg');
area.addEventListener('wheel',function(e){
  if(!box)return; e.preventDefault(); var r=area.getBoundingClientRect();
  zoom(e.deltaY>0?1.15:1/1.15,box.x+(e.clientX-r.left)/r.width*box.w,box.y+(e.clientY-r.top)/r.height*box.h);
},{passive:false});
area.addEventListener('pointerdown',function(e){held={x:e.clientX,y:e.clientY};moved=false;});
window.addEventListener('pointermove',function(e){
  if(!held||!box)return; var dx=e.clientX-held.x, dy=e.clientY-held.y;
  if(!moved&&Math.abs(dx)+Math.abs(dy)<5)return;
  moved=true; area.classList.add('drag'); var s=box.w/area.getBoundingClientRect().width;
  box.x-=dx*s; box.y-=dy*s; held={x:e.clientX,y:e.clientY}; apply();
});
['pointerup','pointercancel'].forEach(function(n){window.addEventListener(n,function(){held=null;area.classList.remove('drag');});});

// ── Pannello laterale ──
var LABELS={samaccountname:'Account',distinguishedname:'DN',description:'Descrizione',enabled:'Attivo',
  admincount:'Protetto (AdminSDHolder)',hasspn:'Ha un SPN',serviceprincipalnames:'SPN',dontreqpreauth:'AS-REP roastable',
  passwordnotreqd:'Password non obbligatoria',pwdneverexpires:'Password senza scadenza',unconstraineddelegation:'Delega non vincolata',
  allowedtodelegate:'Delega verso',operatingsystem:'Sistema',lastlogontimestamp:'Ultimo accesso',pwdlastset:'Password cambiata il'};
function value(k,v){
  if(v===true)return 'sì'; if(v===false)return 'no';
  if(k==='lastlogontimestamp'||k==='pwdlastset')return v>0?new Date(v*1000).toLocaleDateString('it-IT'):'mai';
  return Array.isArray(v)?v.join('\n'):v;
}
var panel=0;
function showNode(id){
  var mine=++panel;
  get('/node',{node:id}).then(function(n){
    if(mine!==panel)return;
    var side=$('bh-side'), h=el('h3',null,n.name+' '); h.appendChild(tag(n.type)); side.replaceChildren(h);
    if(n.note)side.appendChild(el('p','bh-note',n.note));
    var acts=el('div','bh-acts');
    [['Cosa controlla',{mode:'reach',node:id}],['Chi lo controlla',{mode:'inbound',node:id}],
     ['Relazioni dirette',{mode:'direct',node:id}]].forEach(function(a){
      var b=el('button','bh-tab',a[0]); b.type='button'; b.addEventListener('click',function(){go(a[1]);}); acts.appendChild(b);});
    if(state.node&&id!==state.node){
      var b=el('button','bh-tab','Percorso fino a qui'); b.type='button';
      b.addEventListener('click',function(){go({mode:'path',to:id});}); acts.appendChild(b);
    }
    side.appendChild(acts);
    var dl=el('dl'); Object.keys(n.props).forEach(function(k){
      if(n.props[k]===false&&k!=='enabled')return;
      dl.appendChild(el('dt',null,LABELS[k]||k)); dl.appendChild(el('dd',null,value(k,n.props[k])));});
    dl.appendChild(el('dt',null,'ID')); dl.appendChild(el('dd',null,n.id)); side.appendChild(dl);
    if(data&&data.edges.length){
      var d=el('details'), list=el('div'); d.appendChild(el('summary',null,'Elenco delle relazioni ('+data.edges.length+')'));
      data.edges.forEach(function(e){
        var b=el('button','bh-link',name(e.from)+' → '+e.rights.join(', ')+' → '+name(e.to)); b.type='button';
        b.addEventListener('click',function(){showEdge(e);}); list.appendChild(b);});
      d.appendChild(list); side.appendChild(d);
    }
  }).catch(fail);
}
function showEdge(e){
  var mine=++panel;
  get('/edge',{from:e.from,to:e.to}).then(function(d){
    if(mine!==panel)return;
    var side=$('bh-side'); side.replaceChildren(el('h3',null,name(e.from)+' → '+name(e.to)));
    d.rights.forEach(function(r){
      side.appendChild(el('h4',null,r.right)); side.appendChild(el('p',null,r.text+(r.inherited?' (ereditato)':'')));
      r.commands.forEach(function(c){
        side.appendChild(el('p',null,c.label+':')); var w=el('div','bh-cmd'); w.appendChild(el('pre',null,c.command));
        var b=el('button','copy-btn','copia'); b.type='button'; b.addEventListener('click',function(){slCopy(c.command);});
        w.appendChild(b); side.appendChild(w);});
    });
  }).catch(fail);
}

// ── Ricerca ed elenchi ──
var typing=null, hits=$('bh-hits'), input=$('bh-q'), asked=0;
input.addEventListener('input',function(){
  clearTimeout(typing); var v=input.value.trim(); if(!v){asked++;hits.hidden=true;return;}
  typing=setTimeout(function(){
    var mine=++asked;
    get('/search',{q:v}).then(function(d){
      if(mine!==asked)return;
      hits.replaceChildren.apply(hits,d.results.length?d.results.map(function(n){
        return link(n,n.disabled?'disabilitato':'',function(){hits.hidden=true;input.value='';go({node:n.id});});
      }):[el('p','bh-link','Nessun oggetto trovato')]);
      hits.hidden=false;
    }).catch(fail);
  },180);
});
input.addEventListener('keydown',function(e){
  if(e.key==='Escape')hits.hidden=true;
  if(e.key==='Enter'){var b=hits.querySelector('button');if(!hits.hidden&&b)b.click();}
});
document.addEventListener('click',function(e){if(!e.target.closest('.bh-find'))hits.hidden=true;});
document.querySelectorAll('[data-mode]').forEach(function(b){b.addEventListener('click',function(){go({mode:b.dataset.mode});});});
$('bh-to').addEventListener('change',function(){go({to:this.value});});
$('bh-home').addEventListener('click',function(){go({node:'',to:'',mode:'reach'});});
$('bh-in').addEventListener('click',function(){zoom(1/1.3);});
$('bh-out').addEventListener('click',function(){zoom(1.3);});
$('bh-fit').addEventListener('click',fit);
window.addEventListener('resize',function(){if(data&&state.node)fit();});
window.addEventListener('popstate',function(){readUrl();load();});

get('').then(function(d){
  info=d; var start=$('bh-start');
  d.findings.forEach(function(f){
    var x=el('details'); x.open=f.total<=8; x.appendChild(el('summary',null,f.label+' ('+f.total+')'));
    f.items.forEach(function(i){x.appendChild(link(i,i.text+(i.disabled?' · disabilitato':'')));});
    start.appendChild(x);
  });
  if(!d.findings.length)start.appendChild(el('p',null,'Nessun elemento particolare da segnalare.'));
  readUrl(); load();
}).catch(fail);
})();
"""


def page_list(collections: list[dict]) -> str:
    rows = "".join(
        f'<tr><td><a href="/bloodhound/{c["id"]}">#{c["id"]}</a></td>'
        f'<td><a href="/bloodhound/{c["id"]}">{html.escape(_title(c))}</a></td>'
        f'<td>{c["counts"].get("User", 0)}</td><td>{c["counts"].get("Group", 0)}</td>'
        f'<td>{c["counts"].get("Computer", 0)}</td><td>{html.escape(c["created_at"][:16].replace("T", " "))}</td>'
        f'<td><button class="btn btn-danger bh-del" type="button" data-id="{c["id"]}" '
        f'data-name="{html.escape(_title(c))}" aria-label="Elimina la raccolta #{c["id"]}">Elimina</button></td></tr>'
        for c in collections)
    table = (f'<div class="bh-scroll"><table class="log-table"><thead><tr><th>#ID</th><th>Dominio</th><th>Utenti</th>'
             f'<th>Gruppi</th><th>Computer</th><th>Data</th><th></th></tr></thead><tbody>{rows}</tbody></table></div>'
             if rows else '<p>Ancora nessuna: carica il primo zip.</p>')
    return f"""{_CSS}<div class="bh">
<div class="breadcrumb"><a href="/">Home</a> <span>/</span> BloodHound</div>
<div class="page-title">BloodHound</div>
<p>Vedi come grafo i dati di <code>bloodhound-python</code>, senza installare BloodHound.</p>

<h2>1. Raccogli i dati</h2>
<div class="bh-form">
<label>Dominio<input id="bh-d" placeholder="dominio.htb" autocomplete="off" spellcheck="false"></label>
<label>Utente<input id="bh-u" placeholder="utente" autocomplete="off" spellcheck="false"></label>
<label>Password<input id="bh-p" placeholder="password" autocomplete="off" spellcheck="false"></label>
<label>IP del domain controller<input id="bh-ns" placeholder="10.129.0.1" autocomplete="off" spellcheck="false"></label>
</div>
<div class="bh-cmd"><pre id="bh-cmd"></pre><button class="copy-btn" type="button" data-from="bh-cmd">copia</button></div>
<details><summary>Se il comando non funziona</summary>
<p>Non installato: <code>pipx install bloodhound</code><br>
Errori DNS o timeout: aggiungi <code>--dns-tcp</code><br>
Il DC non viene trovato: aggiungi <code>-dc dc01.dominio.htb</code> (il nome deve essere in <code>/etc/hosts</code>)<br>
<code>Clock skew too great</code>: sincronizza l'ora con <code>sudo ntpdate &lt;IP_DC&gt;</code></p></details>

<h2>2. Carica il risultato</h2>
<label class="bh-drop" id="bh-drop"><input type="file" id="bh-file" multiple accept=".zip,.json">
Trascina qui lo zip o i file .json, oppure clicca per sceglierli</label>
<div class="bh-msg" id="bh-msg" role="status"></div>
<p>Oppure dal terminale, nella cartella in cui hai lanciato la raccolta:</p>
<div class="bh-cmd"><pre id="bh-send"></pre><button class="copy-btn" type="button" data-from="bh-send">copia</button></div>

<h2>Raccolte salvate</h2>
{table}
</div><script>{_JS_LIST}</script>"""


def _title(meta: dict) -> str:
    return ", ".join(meta["domains"]) or "dominio non incluso"


def page_graph(meta: dict) -> str:
    skipped = (f'<p>File ignorati: {html.escape(", ".join(meta["skipped"][:10]))}</p>'
               if meta.get("skipped") else "")
    return f"""{_CSS}<div class="bh" id="bh" data-id="{meta["id"]}">
<div class="breadcrumb"><a href="/">Home</a> <span>/</span> <a href="/bloodhound">BloodHound</a> <span>/</span> #{meta["id"]} {html.escape(_title(meta))}</div>
<div class="bh-bar">
<div class="bh-find"><input id="bh-q" placeholder="Cerca utente, gruppo, computer…" aria-label="Cerca un oggetto" autocomplete="off" spellcheck="false"><div class="bh-hits" id="bh-hits" hidden></div></div>
<button class="bh-tab" type="button" data-mode="reach">Cosa controlla</button>
<button class="bh-tab" type="button" data-mode="path">Percorso verso…</button>
<select id="bh-to" aria-label="Obiettivo" hidden></select>
<button class="bh-tab" type="button" data-mode="inbound">Chi lo controlla</button>
<button class="bh-tab" type="button" data-mode="direct">Relazioni dirette</button>
<button class="bh-tab" type="button" id="bh-home">Elenchi</button>
</div>
<p class="bh-sum" id="bh-sum" role="status">Caricamento…</p>
<div id="bh-start" hidden>{skipped}</div>
<div class="bh-main" id="bh-graph" hidden>
<div class="bh-canvas"><svg id="bh-svg" aria-label="Grafo delle relazioni"></svg>
<div class="bh-zoom"><button class="bh-tab" type="button" id="bh-in" aria-label="Ingrandisci">+</button>
<button class="bh-tab" type="button" id="bh-out" aria-label="Riduci">−</button>
<button class="bh-tab" type="button" id="bh-fit">Adatta</button></div></div>
<div class="bh-side" id="bh-side"></div>
</div>
</div><script>{_JS_GRAPH}</script>"""
