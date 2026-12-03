"""Interactive HTML rendering (Cytoscape.js, preset positions, no physics) + dashboard index."""
import json, html
from pathlib import Path
from ag_views import COLORS, GRAY, CAT_COLOR, DANGEROUS

VENDOR = Path(__file__).parent / "vendor" / "cytoscape.min.js"

NAV = [("index.html", "Dashboard"), ("ad_overview.html", "AD Overview"), ("group_membership.html", "Membership"),
       ("dangerous_acls.html", "Dangerous ACLs"), ("adcs_graph.html", "ADCS"), ("computer_access.html", "Computers"),
       ("principal_investigation.html", "Investigate"), ("attack_paths.html", "Attack paths")]

BANNER = ("Authoritative graph loaded from unified_graph_validation2/. Evidence graph only: configuration relationships are observed or derived; exploitability is never assumed.")


def classify(e):
    if e["derived"]:
        return "Derived relationship (computed from observed direct memberships)"
    if e["category"] == "acl" and e["attributes"].get("right") in DANGEROUS:
        return "Potential attack relationship (observed ACL; exploitability unverified)"
    return "Observed configuration"


def edge_detail(G, e):
    s, t = G.nodes[e["source_id"]], G.nodes[e["target_id"]]
    return {"edge_id": e["edge_id"], "edge_type": e["edge_type"], "relationship_state": e["relationship_state"],
            "classification": classify(e),
            "exploitability": "assessed" if e["exploitability_assessed"] else "NOT assessed (observed configuration only)",
            "source": {"id": s["node_id"], "label": s["label"], "type": s["node_type"]},
            "target": {"id": t["node_id"], "label": t["label"], "type": t["node_type"]},
            "source_files": e["source_files"] or ["(not stored on edge record; trace via source_record_id)"],
            "source_record_id": e["source_record_id"], "attributes": e["attributes"], "evidence": e["evidence"]}


def node_payload(n):
    ident = n["identifiers"]
    s = " ".join(str(x) for x in [n["name"], n["label"], n["node_id"], *ident.values()] if x).lower()
    return {"id": n["node_id"], "label": n["label"], "type": n["node_type"], "search": s,
            "flag": bool(n["flags"].get("unconstrained_delegation"))}


def render_page(G, view, pos, out_path, mode="static", all_edges=None):
    if mode == "static":
        nodes = [dict(node_payload(n), x=pos[n["node_id"]][0], y=pos[n["node_id"]][1]) for n in view["nodes"]]
        edges = view["edges"]
        eids = {m for e in edges for m in e["members"]}
        raw = {e["edge_id"]: e for e in view["raw"] if e["edge_id"] in eids}
        nd = {n["node_id"]: n for n in view["nodes"]}
    else:
        nodes = [node_payload(n) for n in G.nodes.values()]
        edges = all_edges
        raw = {e["edge_id"]: e for e in G.edges}
        nd = G.nodes
    edetails = {}
    for ve in edges:
        edetails[ve["id"]] = {"category": ve["category"], "derived": ve["derived"], "types": ve["types"],
                              "members": [edge_detail(G, raw[m]) for m in ve["members"]]}
    data = {"mode": mode, "view": dict({k: view[k] for k in ("id", "title", "desc", "notes", "show_labels")}, derived_default=view.get("derived_default", True)),
            "nodes": nodes, "edges": [{k: v for k, v in e.items() if k != "members"} for e in edges],
            "node_details": {nid: n for nid, n in nd.items()}, "edge_details": edetails,
            "colors": COLORS, "gray": GRAY, "cat_colors": CAT_COLOR,
            "nav": [("../index.html" if h == "index.html" else h, t) for h, t in NAV], "banner": BANNER}
    page = (TEMPLATE.replace("__TITLE__", html.escape(view["title"]))
            .replace("__CYTO__", VENDOR.read_text(encoding="utf-8"))
            .replace("__DATA__", json.dumps(data, default=str).replace("</", "<\\/")))
    Path(out_path).write_text(page, encoding="utf-8")


TEMPLATE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__ — GOAD attack graph</title>
<style>
:root{--bg:#f4f5f7;--panel:#fff;--line:#d8dce2;--ink:#17202a;--mute:#5b6675;--acc:#1e40af;--warn:#fff7e0;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--panel:#1c2027;--line:#323944;--ink:#e6e9ee;--mute:#9aa4b2;--acc:#8fb0ff;--warn:#2b2614;color-scheme:dark}}
*{box-sizing:border-box}html,body{height:100%;margin:0}
body{font:13px/1.45 "Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;background:var(--bg);color:var(--ink);display:flex;flex-direction:column}
header{display:flex;align-items:center;gap:6px;padding:8px 12px;background:var(--panel);border-bottom:1px solid var(--line);flex-wrap:wrap}
header a{color:var(--mute);text-decoration:none;padding:4px 9px;border-radius:5px}
header a:hover{background:var(--bg)}header a.cur{color:var(--acc);font-weight:600;background:var(--bg)}
.banner{background:var(--warn);border-bottom:1px solid var(--line);padding:4px 12px;font-size:12px;color:var(--mute)}
main{flex:1;display:grid;grid-template-columns:270px 1fr 390px;min-height:0}
aside{background:var(--panel);overflow:auto;padding:12px;border-right:1px solid var(--line)}
#panel{border-right:0;border-left:1px solid var(--line)}
#cy{position:relative;background:var(--bg);min-width:0}
h1{font-size:16px;margin:0 0 2px}h2{font-size:12px;margin:14px 0 5px;color:var(--mute);font-weight:600}
p.d{margin:0 0 6px;color:var(--mute)}
label.c{display:flex;align-items:center;gap:6px;padding:1px 0;cursor:pointer}
.sw{width:12px;height:12px;border-radius:3px;border:1px solid #1f2937;flex:none}
.ln{width:22px;height:0;border-top:2px solid;flex:none}
input[type=search]{width:100%;padding:6px 8px;border:1px solid var(--line);border-radius:5px;background:var(--bg);color:var(--ink)}
button{padding:5px 9px;border:1px solid var(--line);background:var(--panel);color:var(--ink);border-radius:5px;cursor:pointer;margin:2px 3px 2px 0}
button:hover{border-color:var(--acc)}
.scroll{max-height:200px;overflow:auto;border:1px solid var(--line);border-radius:5px;padding:4px 6px}
ul.n{margin:4px 0 0 16px;padding:0;color:var(--mute)}
.kv{display:grid;grid-template-columns:118px 1fr;gap:2px 8px;margin:6px 0}.kv b{color:var(--mute);font-weight:600}
.kv span{word-break:break-all}
pre{background:var(--bg);border:1px solid var(--line);padding:6px;border-radius:5px;white-space:pre-wrap;word-break:break-all;font:11px/1.4 ui-monospace,Consolas,monospace;max-height:340px;overflow:auto;margin:4px 0}
details{border:1px solid var(--line);border-radius:6px;margin:6px 0;padding:4px 8px}summary{cursor:pointer;font-weight:600}
.tag{display:inline-block;padding:1px 7px;border-radius:9px;background:var(--bg);border:1px solid var(--line);font-size:11px;margin-right:4px}
#results div{padding:4px 6px;cursor:pointer;border-bottom:1px solid var(--line)}#results div:hover{background:var(--bg)}
#empty{position:absolute;inset:0;display:none;align-items:center;justify-content:center;color:var(--mute);text-align:center;pointer-events:none;padding:30px}
@media (max-width:1000px){main{grid-template-columns:1fr}aside{max-height:40vh}}
</style></head><body>
<header id="nav"></header><div class="banner" id="banner"></div>
<main>
<aside id="side">
 <h1 id="vt"></h1><p class="d" id="vd"></p>
 <input type="search" id="q" placeholder="Search name, SID, DN, sAMAccountName…" autocomplete="off">
 <div id="results"></div>
 <div id="invbox" style="display:none">
  <h2>Investigation</h2>
  <button id="b2">Show 2nd hop (limited)</button><button id="bmore">More neighbours</button><button id="breset">Reset</button>
  <p class="d" id="invinfo"></p>
 </div>
 <h2>View</h2>
 <label class="c"><input type="checkbox" id="fl"> Edge labels (otherwise on hover)</label>
 <label class="c"><input type="checkbox" id="fd" checked> Derived relationships</label>
 <label class="c"><input type="checkbox" id="fi" checked> Hide isolated nodes</label>
 <button id="bfit">Fit</button><button id="bpng">Export PNG</button>
 <h2>Node types</h2><div id="nt"></div>
 <h2>Relationship types</h2><div id="et" class="scroll"></div>
 <h2>Legend — nodes</h2><div id="lg"></div>
 <h2>Legend — edges</h2><div id="le"></div>
 <p class="d" style="margin-top:6px">Edge colours encode relationship category, not severity or exploitability.
 Double border = unconstrained delegation observed (no target in evidence).</p>
 <h2>Notes</h2><ul class="n" id="notes"></ul>
</aside>
<div id="cy"><div id="empty">Search for a user, group, computer, SID or DN to start.<br>Only the selected principal's direct relationships are drawn.</div></div>
<aside id="panel"><h2>Details</h2><div id="det"><p class="d">Click a node or edge to inspect it and its evidence.</p></div></aside>
</main>
<script id="data" type="application/json">__DATA__</script>
<script>__CYTO__</script>
<script>
(function(){
const D=JSON.parse(document.getElementById('data').textContent);
const $=id=>document.getElementById(id);
const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const col=t=>D.colors[t]||D.gray, DARK=new Set(['computer','group','gpo','ou']);
const txt=t=>(DARK.has(t)||!D.colors[t])?'#111827':'#fff';
const NODE_NAMES={user:'User',computer:'Computer',group:'Group',cert_template:'Certificate template',enterprise_ca:'Enterprise CA',ou:'OU',gpo:'GPO',domain:'Domain',container:'Container',local_group:'Local group',well_known_principal:'Well-known principal',principal_reference:'Principal reference',ad_object:'Other AD object'};
const INV=D.mode==='investigate';
$('nav').innerHTML=D.nav.map(([h,t])=>`<a href="${h}" class="${h.replace('.html','')===D.view.id?'cur':''}">${t}</a>`).join('');
$('banner').textContent=D.banner;$('vt').textContent=D.view.title;$('vd').textContent=D.view.desc;
$('notes').innerHTML=D.view.notes.map(n=>`<li>${esc(n)}</li>`).join('');
// legend
const present=new Set(D.nodes.map(n=>n.type));
$('lg').innerHTML=['user','computer','group','cert_template','enterprise_ca','ou','gpo'].concat(['__other']).map(t=>t==='__other'?`<label class="c"><span class="sw" style="background:${D.gray}"></span>Other AD objects</label>`:`<label class="c"><span class="sw" style="background:${col(t)}"></span>${NODE_NAMES[t]}</label>`).join('');
const CATN={acl:'ACL right',membership:'Group membership',admin:'AdminTo',rdp:'CanRDP',contains:'Contains',adcs_template_perm:'Template permission',adcs_publish:'Publishes template',adcs_ca_perm:'CA permission',gpo_perm:'GPO permission',local_group:'Local group member',gplink:'GPLink / OU link',other:'Other'};
const cats=[...new Set(D.edges.map(e=>e.category))];
$('le').innerHTML=cats.map(c=>`<label class="c"><span class="ln" style="border-color:${D.cat_colors[c]||'#64748b'}"></span>${CATN[c]||c}</label>`).join('')+
 `<label class="c"><span class="ln" style="border-top-style:dashed;border-color:#64748b"></span>Derived (dashed)</label>`;
// state / filters
const S={types:{},nodeTypes:{},limit:40};
const allTypes=[...new Set(D.edges.flatMap(e=>e.types))].sort();
allTypes.forEach(t=>S.types[t]=true);
[...new Set(D.nodes.map(n=>n.type))].sort().forEach(t=>S.nodeTypes[t]=true);
$('nt').innerHTML=Object.keys(S.nodeTypes).map(t=>`<label class="c"><input type="checkbox" data-nt="${esc(t)}" checked><span class="sw" style="background:${col(t)}"></span>${esc(NODE_NAMES[t]||t)}</label>`).join('');
$('et').innerHTML=allTypes.map(t=>`<label class="c"><input type="checkbox" data-et="${esc(t)}" checked>${esc(t)}</label>`).join('');
$('fl').checked=D.view.show_labels;$('fd').checked=D.view.derived_default!==false;
// cytoscape
const cy=window.__cy=cytoscape({container:$('cy'),elements:[],layout:{name:'preset'},wheelSensitivity:0.25,minZoom:0.04,maxZoom:3,boxSelectionEnabled:false,
 style:[
 {selector:'node',style:{'shape':'round-rectangle','background-color':e=>col(e.data('type')),'label':'data(label)','color':e=>txt(e.data('type')),'font-size':12,'text-valign':'center','text-halign':'center','width':'label','height':32,'padding':'10px','border-width':1,'border-color':'#1f2937','font-family':'Segoe UI, Arial, sans-serif'}},
 {selector:'node[?flag]',style:{'border-width':4,'border-style':'double'}},
 {selector:'node.hit',style:{'border-width':4,'border-color':'#f97316'}},
 {selector:'node.center',style:{'border-width':4,'border-color':'#111827'}},
 {selector:'node:selected',style:{'overlay-color':'#1e40af','overlay-opacity':0.2,'overlay-padding':6}},
 {selector:'edge',style:{'curve-style':'bezier','control-point-step-size':46,'width':1.6,'line-color':e=>D.cat_colors[e.data('category')]||'#64748b','target-arrow-color':e=>D.cat_colors[e.data('category')]||'#64748b','target-arrow-shape':'triangle','arrow-scale':1,'font-size':9,'color':'#17202a','text-wrap':'wrap','text-background-color':'#fff','text-background-opacity':0.9,'text-background-padding':2,'text-rotation':'autorotate','font-family':'Segoe UI, Arial, sans-serif'}},
 {selector:'edge[?derived]',style:{'line-style':'dashed'}},
 {selector:'edge.lbl, edge.hover',style:{'label':'data(label)'}},
 {selector:'edge.hover',style:{'width':3,'z-index':99}},
 {selector:'edge:selected',style:{'width':3.5,'overlay-color':'#1e40af','overlay-opacity':0.2}},
 {selector:'.hidden',style:{'display':'none'}}]});
cy.autoungrabify(true);          // positions are fixed; the canvas can still be panned and zoomed
cy.on('mouseover','edge',e=>e.target.addClass('hover'));cy.on('mouseout','edge',e=>e.target.removeClass('hover'));
const nodeEl=n=>({group:'nodes',data:{id:n.id,label:n.label,type:n.type,flag:n.flag},position:{x:n.x,y:n.y}});
const edgeEl=e=>({group:'edges',data:{id:e.id,source:e.source,target:e.target,label:e.label,category:e.category,derived:e.derived,types:e.types}});
const byId={};D.nodes.forEach(n=>byId[n.id]=n);
const edgePass=e=>e.types.some(t=>S.types[t])&&(!e.derived||$('fd').checked)&&S.nodeTypes[byId[e.source].type]&&S.nodeTypes[byId[e.target].type];
function applyFilters(){
 const hideIso=$('fi').checked;
 cy.batch(()=>{
  cy.edges().forEach(e=>e.toggleClass('hidden',!edgePass(e.data())));
  cy.nodes().forEach(n=>{let v=S.nodeTypes[n.data('type')];
   if(v&&hideIso&&!n.hasClass('center')) v=n.connectedEdges().some(e=>!e.hasClass('hidden'));
   n.toggleClass('hidden',!v);});
  cy.edges().forEach(e=>{if(e.source().hasClass('hidden')||e.target().hasClass('hidden'))e.addClass('hidden');});
  cy.edges().toggleClass('lbl',$('fl').checked);
 });
}
// ---------- details panel
const kv=(k,v)=>`<b>${esc(k)}</b><span>${v}</span>`;
function nodePanel(id){
 const n=D.node_details[id];if(!n)return;const P=n.properties||{};
 let h=`<h1>${esc(n.label)}</h1><span class="tag">${esc(NODE_NAMES[n.node_type]||n.node_type)}</span>`;
 if(n.flags&&n.flags.unconstrained_delegation)h+=`<span class="tag">unconstrained delegation observed · no target in evidence · not assessed</span>`;
 h+=`<div class="kv">${kv('Name',esc(n.name))}${kv('Node ID',esc(n.node_id))}`+Object.entries(n.identifiers).filter(([k,v])=>v).map(([k,v])=>kv(k,esc(v))).join('')+`</div>`;
 if(INV)h+=`<button data-act="expand" data-id="${esc(id)}">Expand this node</button><button data-act="center" data-id="${esc(id)}">Make centre</button>`;
 h+=`<details><summary>Properties (${Object.keys(P).length})</summary><pre>${esc(JSON.stringify(P,null,2))}</pre></details>`;
 h+=`<details><summary>Node evidence</summary><pre>${esc(JSON.stringify(n.evidence,null,2))}</pre></details>`;
 $('det').innerHTML=h;
}
function edgePanel(id){
 const d=D.edge_details[id];const e=D.edges.find(x=>x.id===id);if(!d)return;
 const s=byId[e.source],t=byId[e.target];
 let h=`<h1>${esc(s.label)} → ${esc(t.label)}</h1><span class="tag">${esc(CATN[d.category]||d.category)}</span>${d.derived?'<span class="tag">derived</span>':''}<span class="tag">${d.members.length} underlying record(s)</span>`;
 d.members.forEach((m,i)=>{
  h+=`<details ${d.members.length<=3?'open':''}><summary>${esc(m.edge_type)}</summary><div class="kv">`+
   kv('Source',esc(m.source.label)+' <i>('+esc(m.source.type)+')</i><br>'+esc(m.source.id))+
   kv('Target',esc(m.target.label)+' <i>('+esc(m.target.type)+')</i><br>'+esc(m.target.id))+
   kv('Relationship type',esc(m.edge_type))+kv('Relationship state',esc(m.relationship_state))+
   kv('Classification',esc(m.classification))+kv('Exploitability',esc(m.exploitability))+
   kv('Edge ID',esc(m.edge_id))+kv('Source record ID',esc(m.source_record_id))+
   kv('Source file(s)',m.source_files.map(esc).join('<br>'))+`</div>`+
   `<b>Attributes</b><pre>${esc(JSON.stringify(m.attributes,null,2))}</pre><b>Evidence (complete)</b><pre>${esc(JSON.stringify(m.evidence,null,2))}</pre></details>`;});
 $('det').innerHTML=h;
}
cy.on('tap','node',e=>nodePanel(e.target.id()));
cy.on('tap','edge',e=>edgePanel(e.target.id()));
cy.on('tap',e=>{if(e.target===cy){/* keep panel */}});
// ---------- search
const searchIndex=D.nodes;
function doSearch(q){
 q=q.trim().toLowerCase();cy.nodes().removeClass('hit');
 if(!q){$('results').innerHTML='';return;}
 const m=searchIndex.filter(n=>n.search.includes(q)).sort((a,b)=>a.label.localeCompare(b.label));
 if(INV){
  $('results').innerHTML=m.slice(0,15).map(n=>`<div data-id="${esc(n.id)}"><span class="sw" style="background:${col(n.type)};display:inline-block"></span> ${esc(n.label)} <span class="tag">${esc(n.type)}</span></div>`).join('')+(m.length>15?`<p class="d">${m.length-15} more — refine the search</p>`:'')||'<p class="d">No match</p>';
  $('results').querySelectorAll('div').forEach(d=>d.onclick=()=>{setCenter(d.dataset.id);$('results').innerHTML='';});
 }else{
  const ids=m.map(n=>n.id);ids.forEach(i=>cy.getElementById(i).addClass('hit'));
  $('results').innerHTML=`<p class="d">${ids.length} match(es) highlighted in this view</p>`;
  if(ids.length)cy.animate({fit:{eles:cy.getElementById(ids[0]),padding:260},duration:250});
 }
}
$('q').addEventListener('input',e=>doSearch(e.target.value));
// ---------- filters wiring
document.addEventListener('change',ev=>{
 const t=ev.target;
 if(t.dataset.nt){S.nodeTypes[t.dataset.nt]=t.checked;}
 else if(t.dataset.et){S.types[t.dataset.et]=t.checked;}
 else if(!['fl','fd','fi'].includes(t.id))return;
 INV?renderInv():applyFilters();
});
$('bfit').onclick=()=>cy.fit(cy.elements(':visible'),40);
$('bfit').title='Fit whole graph (may be small for large views)';
$('bpng').onclick=()=>{const a=document.createElement('a');a.href=cy.png({full:true,scale:2,bg:'#ffffff'});a.download=D.view.id+'.png';a.click();};
function readableFit(){ // fit, but never open below a readable zoom; anchor at top-left of the graph
 cy.fit(undefined,40);
 if(cy.zoom()<0.62){const bb=cy.elements(':visible').boundingBox();cy.zoom(0.62);
  cy.pan({x:40-bb.x1*0.62+ (cy.width()>0?0:0),y:40-bb.y1*0.62});}
}
// ---------- static views
if(!INV){
 cy.add(D.nodes.map(nodeEl));cy.add(D.edges.map(edgeEl));
 applyFilters();readableFit();
}
// ---------- investigation mode (deterministic columns; existing nodes never move)
const ST={center:null,expanded:new Set(),pos:new Map(),cnt:{},limit:40,hop2:false};
const OUT={},INN={};
if(INV){D.edges.forEach(e=>{(OUT[e.source]=OUT[e.source]||[]).push(e);(INN[e.target]=INN[e.target]||[]).push(e);});
 $('invbox').style.display='block';$('empty').style.display='flex';
 $('det').addEventListener('click',ev=>{const b=ev.target.closest('button[data-act]');if(!b)return;b.dataset.act==='expand'?window.__expand(b.dataset.id):window.__center(b.dataset.id);});}
const COLW=480,ROWH=58;
function slot(c){const k=ST.cnt[c]=(ST.cnt[c]||0);ST.cnt[c]++;return k===0?0:(k%2===1?(k+1)/2:-(k/2))*ROWH;}
function place(id,c){if(!ST.pos.has(id))ST.pos.set(id,{x:c*COLW,y:slot(c),c});}
function cand(id,sideOnly){ // neighbours via filtered edges
 const r=[];
 (INN[id]||[]).filter(edgePass).forEach(e=>r.push({n:e.source,e,dir:'in'}));
 (OUT[id]||[]).filter(edgePass).forEach(e=>r.push({n:e.target,e,dir:'out'}));
 return r;
}
function setCenter(id){ST.center=id;ST.expanded=new Set();ST.pos=new Map();ST.cnt={};ST.limit=40;ST.hop2=false;ST.pos.set(id,{x:0,y:0,c:0});ST.cnt[0]=1;renderInv();}
window.__center=setCenter;
window.__expand=id=>{if(!ST.pos.has(id))return;ST.expanded.add(id);renderInv();};
function renderInv(){
 if(!ST.center){cy.elements().remove();return;}
 const c=ST.center,seen=new Set([c]);
 const left=[],right=[];
 cand(c).forEach(x=>{if(seen.has(x.n))return;seen.add(x.n);(x.dir==='in'?left:right).push(x.n);});
 const sortf=(a,b)=>byId[a].label.localeCompare(byId[b].label);left.sort(sortf);right.sort(sortf);
 left.slice(0,ST.limit).forEach(n=>place(n,-1));right.slice(0,ST.limit).forEach(n=>place(n,1));
 const hidden=Math.max(0,left.length-ST.limit)+Math.max(0,right.length-ST.limit);
 if(ST.hop2){left.slice(0,ST.limit).concat(right.slice(0,ST.limit)).forEach(n=>ST.expanded.add(n));}
 const lim2=ST.hop2?12:25;
 ST.expanded.forEach(x=>{const p=ST.pos.get(x);if(!p)return;const s=p.c<0?-1:1;
  let k=0;cand(x).forEach(q=>{if(k>=lim2||ST.pos.has(q.n))return;place(q.n,p.c===0?s:p.c+s);k++;});});
 // edges to draw: those touching the centre or an expanded node, endpoints both placed
 const touch=new Set([c,...ST.expanded]);
 const es=D.edges.filter(e=>edgePass(e)&&touch.has(e.source)||edgePass(e)&&touch.has(e.target)).filter(e=>ST.pos.has(e.source)&&ST.pos.has(e.target));
 const nodes=new Set();es.forEach(e=>{nodes.add(e.source);nodes.add(e.target);});nodes.add(c);
 cy.batch(()=>{cy.elements().remove();
  cy.add([...nodes].map(id=>{const p=ST.pos.get(id),n=byId[id];return nodeEl({id,label:n.label,type:n.type,flag:n.flag,x:p.x,y:p.y});}));
  cy.add(es.map(edgeEl));cy.getElementById(c).addClass('center');
  cy.edges().toggleClass('lbl',$('fl').checked);});
 $('empty').style.display='none';
 $('invinfo').textContent=`${nodes.size} nodes · ${es.length} edges drawn · ${hidden} neighbour(s) of the centre not shown (use “More neighbours”).`;
 if(!ST.fitted||ST.fitted!==c){cy.fit(undefined,50);ST.fitted=c;}
 nodePanel(c);
}
if(INV){
 cy.on('dbltap','node',e=>window.__expand(e.target.id()));
 $('b2').onclick=()=>{ST.hop2=!ST.hop2;$('b2').textContent=ST.hop2?'Hide 2nd hop':'Show 2nd hop (limited)';if(!ST.hop2)ST.expanded=new Set();renderInv();};
 $('bmore').onclick=()=>{ST.limit+=40;renderInv();};
 $('breset').onclick=()=>{ST.center=null;cy.elements().remove();$('empty').style.display='flex';$('invinfo').textContent='';$('det').innerHTML='<p class="d">Click a node or edge to inspect it and its evidence.</p>';};
 const f=new URLSearchParams(location.search).get('focus');if(f&&byId[f])setCenter(f);
}
})();
</script></body></html>"""
