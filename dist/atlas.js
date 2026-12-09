"use strict";

const el = id => document.getElementById(id);
const map = el("viewport");
const labelLayer = el("map-nodes");
const canvas = el("drawing");
const ctx = canvas.getContext("2d");
const inspector = el("inspector");
const scene = {x:0,y:0,w:1140,h:760};
const positioned = {
  machine:{x:39,y:85,w:633,h:630}, users:{x:716,y:85,w:384,h:310}, live:{x:716,y:429,w:384,h:286},
  system:{x:70,y:221,w:270,h:187}, software:{x:362,y:221,w:279,h:187},
  sam:{x:70,y:434,w:160,h:107}, security:{x:248,y:434,w:200,h:107}, default:{x:466,y:434,w:175,h:107},
  compat:{x:70,y:574,w:571,h:107},
  profile:{x:741,y:236,w:156,h:128}, usrclass:{x:915,y:236,w:159,h:128},
  hkcu:{x:743,y:542,w:150,h:59}, hkcr:{x:914,y:542,w:159,h:59},
  hkcc:{x:743,y:623,w:150,h:60}, hardware:{x:914,y:623,w:159,h:60}
};
const palette = {
  machine:{region:"#d5e1ef",fill:"#e9eff8",line:"#617b95",text:"#2e5069"},
  users:{region:"#d4e7db",fill:"#eaf4eb",line:"#729486",text:"#3b6459"},
  live:{region:"#f1e4ca",fill:"#faf0dc",line:"#a48a5b",text:"#6a5331"},
  compat:{region:"#e7def0",fill:"#f4edf6",line:"#9b82a7",text:"#664974"}
};
const pathsTree = [
  {id:"machine",label:"HKEY_LOCAL_MACHINE",items:["system","software","sam","security","hardware"]},
  {id:"users",label:"HKEY_USERS",items:["default","profile","usrclass"]},
  {id:"hkcu",label:"HKEY_CURRENT_USER"},{id:"hkcr",label:"HKEY_CLASSES_ROOT"},
  {id:"hkcc",label:"HKEY_CURRENT_CONFIG"},{id:"compat",label:"Application compatibility"},
  {id:"live",label:"Live views",items:[]}
];
const filesTree = [
  {id:"machine",label:"Machine hives",items:["system","software","sam","security","default"]},
  {id:"users",label:"User hives"},{id:"compat",label:"Application compatibility"},{id:"live",label:"Live views"}
];
const levels = {region:"Territory",group:"Collection",hive:"Hive",key:"Key",alias:"Live view",value:"Value"};
const nav = {selected:null,bytes:false,tree:"paths",page:"atlas",topic:"organization",tour:-1};
const opened = {paths:new Set(["machine","users","compat"]),files:new Set(["machine","users","compat"])};
const rects = Object.create(null);
const shownLabels = new Map();
const pointers = new Map();
const camera = {x:570,y:380,z:1};
let valueCard,visible = [],raf = 0,dragged = false,dragDistance = 0,suppressClick = 0,initialized = false;

function make(tag,text,className) {
  const n = document.createElement(tag);
  if (text !== undefined && text !== null) n.textContent = text;
  if (className) n.className = className;
  return n;
}
function action(text,id,className = "outline") {
  const btn = make("button",text,className);
  btn.type = "button";
  if (id) btn.dataset.choose = id;
  return btn;
}
function detailsList(pairs) {
  const list = make("dl",null,"kv");
  for (const [label,value,isCode] of pairs) {
    if (!value && value !== 0) continue;
    const row = make("div");
    const dd = make("dd");
    if (isCode) dd.append(make("code",String(value)));
    else dd.textContent = value;
    row.append(make("dt",label),dd);
    list.append(row);
  }
  return list;
}
function sourceList(keys) {
  const list = make("div",null,"sources");
  for (const key of [...new Set(keys)]) {
    const [title,url] = references[key];
    const link = make("a",title);
    link.href = url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    list.append(link);
  }
  return list;
}
function relatedList(items) {
  const group = make("div",null,"compact-list");
  for (const [id,label] of items) {
    const btn = action(entries[id].name,id,"");
    btn.append(make("small",label));
    group.append(btn);
  }
  return group;
}
function section(title,...content) {
  const s = make("section");
  s.append(make("h3",title),...content);
  return s;
}
function parents(id) {
  const result = [];
  for (let cursor = id; cursor; cursor = entries[cursor].parent) result.unshift(cursor);
  return result;
}
function entryPath(id) {
  const path = [];
  for (let cursor = id; cursor; cursor = entries[cursor].parent) {
    const item = entries[cursor];
    if (item.path) return [item.path,...path].join("\\");
    path.unshift(item.name);
  }
  return path.join("\\");
}
function nearestHive(id) {
  return parents(id).toReversed().map(key => entries[key]).find(item => item.kind === "hive");
}
function toneFor(id) {
  const chain = parents(id);
  return palette[chain.includes("compat") ? "compat" : chain[0]];
}
function normalHex(number,width = 2) {
  return number.toString(16).toUpperCase().padStart(width,"0");
}
function encode(type,value) {
  if (type === "REG_BINARY") return Uint8Array.from(value);
  if (type === "REG_DWORD" || type === "REG_QWORD") {
    const bytes = new Uint8Array(type === "REG_DWORD" ? 4 : 8);
    const buffer = new DataView(bytes.buffer);
    if (type === "REG_DWORD") buffer.setUint32(0,Number(value),true);
    else buffer.setBigUint64(0,BigInt(value),true);
    return bytes;
  }
  const text = type === "REG_MULTI_SZ" ? value.join("\0")+"\0\0" : String(value)+"\0";
  const raw = new Uint8Array(text.length*2);
  const buffer = new DataView(raw.buffer);
  for (let i=0;i<text.length;i++) buffer.setUint16(i*2,text.charCodeAt(i),true);
  return raw;
}
function hexBlock(bytes) {
  const lines = [];
  for (let i=0;i<bytes.length;i+=16) {
    const segment = [...bytes.slice(i,i+16)];
    const hex = segment.map(n => normalHex(n)).join(" ");
    const ascii = segment.map(n => n>=32 && n<=126 ? String.fromCharCode(n) : ".").join("");
    lines.push(normalHex(i,4)+"  "+hex+"  "+ascii);
  }
  const block = make("pre",lines.join("\n"),"hex");
  block.setAttribute("aria-label","Hexadecimal bytes with payload-relative offsets");
  block.tabIndex = 0;
  return block;
}
function decoded(item) {
  if (item.type === "REG_DWORD" || item.type === "REG_QWORD") return String(item.data)+" (0x"+normalHex(BigInt(item.data)) + ")";
  if (Array.isArray(item.data)) return item.data.join(", ");
  return String(item.data);
}

function readTreeItem(item) {
  if (typeof item === "string") return {id:item,items:entries[item].children};
  return {items:entries[item.id].children,...item};
}
function findTreePath(id,tree) {
  for (const candidate of tree) {
    const {id:key,items} = readTreeItem(candidate);
    if (key === id) return [key];
    const nested = findTreePath(id,items);
    if (nested.length) return [key,...nested];
  }
  return [];
}
function treeModel() {
  return nav.tree === "files" ? filesTree : pathsTree;
}
function buildTree(follow = false) {
  const root = el("tree");
  const open = opened[nav.tree];
  const data = treeModel();
  const focus = root.contains(document.activeElement) ? document.activeElement.dataset.treeLabel : null;
  if (follow && nav.selected) {
    findTreePath(nav.selected,data).forEach(id => open.add(id));
  }

  function addItems(items) {
    const list = make("ul");
    for (const key of items) {
      const {id,label,items:children} = readTreeItem(key);
      const item = entries[id];
      const li = make("li");
      const row = make("div",null,"tree-row");
      row.dataset.selected = String(id === nav.selected);
      if (children.length) {
        const expanded = open.has(id);
        const toggle = action(expanded ? "▾" : "▸",null,"tree-twisty");
        toggle.dataset.treeToggle = id;
        toggle.tabIndex = -1;
        toggle.setAttribute("aria-label",(expanded ? "Collapse " : "Expand ")+(label || item.name));
        toggle.setAttribute("aria-expanded",String(expanded));
        row.append(toggle);
      } else row.append(make("span",null,"tree-spacer"));
      const labelNode = action(label || item.name,id,"tree-label");
      labelNode.dataset.treeLabel = id;
      labelNode.dataset.kind = item.kind;
      if (id === nav.selected) labelNode.setAttribute("aria-current","location");
      row.append(labelNode);
      li.append(row);
      if (children.length && open.has(id)) li.append(addItems(children));
      list.append(li);
    }
    return list;
  }
  root.replaceChildren(addItems(data));
  el("tree-paths").setAttribute("aria-pressed",String(nav.tree === "paths"));
  el("tree-files").setAttribute("aria-pressed",String(nav.tree === "files"));
  if (focus) root.querySelector('[data-tree-label="'+focus+'"]')?.focus({preventScroll:true});
  if (follow && nav.selected) root.querySelector('[aria-current="location"]')?.scrollIntoView({block:"nearest"});
}
function renderTrail() {
  const trail = el("trail");
  trail.replaceChildren();
  const home = action("Registry atlas",null,"");
  home.dataset.fit = "true";
  trail.append(home);
  for (const id of parents(nav.selected)) {
    const item = entries[id];
    const chip = action(item.name,id,"");
    if (id === nav.selected) chip.setAttribute("aria-current","location");
    trail.append(make("span","/"),chip);
  }
  if (nav.bytes) trail.append(make("span","/"),make("span","Bytes"));
  trail.scrollLeft = trail.scrollWidth;
  el("show-level").disabled = nav.selected === null;
}

function layoutEntries() {
  function visit(id,bounds,depth) {
    rects[id] = {...bounds,depth};
    const children = entries[id].children;
    if (!children.length) return;
    const {x,y,w,h} = bounds;
    // Nested boxes occupy the same map coordinates at every scale.
    if (children.length === 1 && !positioned[children[0]]) {
      visit(children[0],{x:x+w*.19,y:y+h*.33,w:w*.62,h:h*.54},depth+1);
      return;
    }
    const count = children.length;
    const cols = count<=2 ? count : count===4 ? 2 : count>=5 ? 3 : w/h>1.24 ? 3 : 2;
    const rows = Math.ceil(count/cols);
    const left = w*.067;
    const top = h*.31;
    const gap = Math.min(w,h)*.051;
    const cellWidth = (w-left*2-gap*(cols-1))/cols;
    const cellHeight = (h-top-h*.105-gap*(rows-1))/rows;
    children.forEach((child,i) => visit(child,positioned[child] || {
      x:x+left+(i%cols)*(cellWidth+gap), y:y+top+Math.floor(i/cols)*(cellHeight+gap),w:cellWidth,h:cellHeight
    },depth+1));
  }
  for (const id of ["machine","users","live"]) visit(id,positioned[id],0);
}
function clip(n,min,max) {
  return Math.max(min,Math.min(max,n));
}
function midpoint() {
  return {x:map.clientWidth/2,y:map.clientHeight/2};
}
function projected(rect) {
  const half = midpoint();
  return {x:half.x+(rect.x-camera.x)*camera.z,y:half.y+(rect.y-camera.y)*camera.z,w:rect.w*camera.z,h:rect.h*camera.z};
}
function screenToWorld(x,y) {
  const half = midpoint();
  return {x:camera.x+(x-half.x)/camera.z,y:camera.y+(y-half.y)/camera.z};
}
function fitScale(rect,margin) {
  return Math.max(.035,Math.min((map.clientWidth-margin)/rect.w,(map.clientHeight-margin)/rect.h));
}
function minimum() {
  return fitScale(scene,map.clientWidth<520 ? 15 : 22);
}
const maxScale = 29000;
function setCamera(x,y,z) {
  camera.x = clip(x,-20,scene.w+20);
  camera.y = clip(y,-20,scene.h+20);
  camera.z = clip(z,minimum(),maxScale);
  queueDraw();
}
function fitAtlas() {
  setCamera(scene.w/2,scene.h/2,minimum());
}
function focusEntry(id,bytes = false) {
  const rect = rects[id];
  if (!rect) return fitAtlas();
  const pad = map.clientWidth<520 ? 24 : 80;
  setCamera(rect.x+rect.w/2,rect.y+rect.h/2,fitScale(rect,pad)*(bytes ? 1.17 : 1));
}
function changeZoom(x,y,z,nextX = x,nextY = y) {
  const p = screenToWorld(x,y);
  const half = midpoint();
  if (z <= minimum() && z < camera.z) return fitAtlas();
  const scale = clip(z,minimum(),maxScale);
  setCamera(p.x-(nextX-half.x)/scale,p.y-(nextY-half.y)/scale,scale);
}
function controlZoom(multiplier) {
  const p = midpoint();
  changeZoom(p.x,p.y,camera.z*multiplier);
}
function intersects(a,width,height) {
  return a.x+a.w>=0 && a.y+a.h>=0 && a.x<=width && a.y<=height;
}
function inside(rect,x,y) {
  return x>=rect.x && x<=rect.x+rect.w && y>=rect.y && y<=rect.y+rect.h;
}
function boundary(context,rect,region) {
  const {x,y,w,h} = rect;
  const edge = Math.min(region ? 18 : 8,w*.09,h*.13);
  context.beginPath();
  context.moveTo(x+edge,y);
  context.lineTo(x+w-edge,y);
  context.lineTo(x+w,y+edge);
  context.lineTo(x+w,y+h-edge);
  context.lineTo(x+w-edge,y+h);
  context.lineTo(x+edge,y+h);
  context.lineTo(x,y+h-edge);
  context.lineTo(x,y+edge);
  context.closePath();
}
function drawPaper(width,height) {
  ctx.fillStyle = "#dce9e9";
  ctx.fillRect(0,0,width,height);
  const gap = 29;
  const p = projected({x:0,y:0,w:0,h:0});
  ctx.strokeStyle = "#89aca62e";
  ctx.lineWidth = 1;
  ctx.beginPath();
  for (let x=p.x%gap;x<width;x+=gap) {
    if (x<0) continue;
    ctx.moveTo(x,0);
    ctx.lineTo(x,height);
  }
  for (let y=p.y%gap;y<height;y+=gap) {
    if (y<0) continue;
    ctx.moveTo(0,y);
    ctx.lineTo(width,y);
  }
  ctx.stroke();
  if (camera.z<=minimum()*1.49) {
    const origin = projected({x:44,y:32,w:0,h:0});
    ctx.font = "600 "+(width>550 ? "14" : "11")+"px system-ui";
    ctx.fillStyle = "#47636b";
    ctx.fillText("Windows Registry",origin.x,origin.y+8);
  }
}
function drawCell(item,p,highlight) {
  const tone = toneFor(item.id);
  const isRegion = item.kind === "region" || item.id === "compat";
  boundary(ctx,p,isRegion);
  ctx.fillStyle = highlight === item.id ? "#f9e4ab" : isRegion ? tone.region : tone.fill;
  ctx.fill();
  ctx.lineWidth = highlight === item.id ? 2.8 : isRegion ? 1.85 : 1.0;
  ctx.strokeStyle = highlight === item.id ? "#956624" : tone.line;
  ctx.stroke();
  if (isRegion && p.w>155 && p.h>150 && p.w<2800) {
    ctx.save();
    ctx.globalAlpha = .24;
    boundary(ctx,{x:p.x+7,y:p.y+7,w:p.w-14,h:p.h-14},true);
    ctx.stroke();
    ctx.restore();
    const y = p.y + Math.min(p.h*.24,100);
    ctx.strokeStyle = tone.line+"70";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(p.x+17,y);
    ctx.lineTo(p.x+p.w-17,y);
    ctx.stroke();
  }
}
function drawRelations(present,highlight) {
  if (!nav.selected || !entries[nav.selected].links?.length || !present.has(highlight)) return;
  const from = present.get(highlight);
  ctx.setLineDash([6,5]);
  ctx.lineWidth = 1.9;
  ctx.strokeStyle = "#626d65";
  ctx.fillStyle = "#626d65";
  for (const [id] of entries[nav.selected].links) {
    const toId = parents(id).toReversed().find(key => present.has(key));
    if (!toId || toId === highlight) continue;
    const to = present.get(toId);
    // Use branch centers so a relationship remains in place when its endpoints collapse.
    const sx = from.x+from.w/2, sy = from.y+from.h/2, tx = to.x+to.w/2, ty = to.y+to.h/2;
    const dx = tx-sx,dy = ty-sy;
    const bound = (r) => Math.min(r.w/2/Math.max(1,Math.abs(dx)),r.h/2/Math.max(1,Math.abs(dy)),.39);
    const start = bound(from),finish = bound(to);
    ctx.beginPath();
    ctx.moveTo(sx+dx*start,sy+dy*start);
    ctx.lineTo(tx-dx*finish,ty-dy*finish);
    ctx.stroke();
    ctx.beginPath();
    ctx.arc(tx-dx*finish,ty-dy*finish,3,0,Math.PI*2);
    ctx.fill();
  }
  ctx.setLineDash([]);
}
function paintLabel(id,p,highlight,width,height) {
  const item = entries[id];
  const isRegion = item.kind === "region";
  if (p.y+13<0 || p.x+7<0 || p.y+18>height || p.x+8>width || p.w<47 || p.h<23) return;
  let label = shownLabels.get(id);
  if (!label) {
    label = action(item.name,id,"map-label");
    label.dataset.kind = item.kind;
    label.setAttribute("aria-label",item.name+", "+(item.mapKind || levels[item.kind]));
    if (item.hint) label.append(make("small",item.hint));
    labelLayer.append(label);
    shownLabels.set(id,label);
  }
  const displayFont = isRegion ? clip(p.w*.082,18,36) : clip(p.w*.083,11,20);
  label.style.fontSize = displayFont+"px";
  label.style.left = p.x+Math.min(p.w*.043,22)+"px";
  label.style.top = p.y+Math.min(p.h*.067,22)+"px";
  label.style.width = Math.max(38,Math.min(p.w*.94,width-p.x-5,isRegion ? 345 : 348))+"px";
  label.style.maxHeight = Math.max(22,Math.min(p.h*.86,isRegion ? 82 : 72))+"px";
  label.dataset.selected = String(highlight === id);
  const small = label.querySelector("small");
  if (small) small.hidden = p.w<138 || p.h<67;
  return true;
}
function renderValueCard(id,p,showBytes) {
  if (!valueCard) {
    valueCard = make("div",null,"map-value");
    labelLayer.append(valueCard);
  }
  const width = Math.min(475,p.w-22,map.clientWidth-26);
  const left = clip(p.x+p.w/2-width/2,10,map.clientWidth-width-10);
  const top = clip(p.y+p.h*.27,48,Math.max(48,map.clientHeight-192));
  valueCard.style.left = left+"px";
  valueCard.style.top = top+"px";
  valueCard.style.width = width+"px";
  const item = entries[id];
  const key = id+"@"+showBytes;
  if (valueCard.dataset.card === key) return;
  valueCard.dataset.card = key;
  valueCard.replaceChildren(make("h3",showBytes ? "Reference payload" : item.type),make("p",decoded(item)));
  if (showBytes) valueCard.append(byteInspector(item));
  else {
    const bytes = action("Show raw bytes",null,"outline");
    bytes.dataset.bytes = id;
    valueCard.append(bytes);
  }
}
function byteInspector(item) {
  const bytes = encode(item.type,item.data);
  const frame = make("div");
  const strip = make("div",null,"byte-strip");
  const readout = make("p",null,"byte-offset");
  readout.setAttribute("aria-live","polite");
  const raw = hexBlock(bytes);
  const selectors = [...bytes.slice(0,16)].map((value,index) => {
    const cell = action(normalHex(value),null,"byte");
    cell.setAttribute("aria-label","Byte at offset "+normalHex(index,4)+": "+normalHex(value));
    cell.setAttribute("aria-pressed","false");
    cell.addEventListener("click",() => selectByte(index));
    return cell;
  });
  function selectByte(index) {
    selectors.forEach((cell,i) => cell.setAttribute("aria-pressed",String(i===index)));
    const value = bytes[index];
    const decimal = value.toString(10);
    const binary = value.toString(2).padStart(8,"0");
    readout.textContent = "+0x"+normalHex(index,4)+"   0x"+normalHex(value)+"   "+decimal+" decimal   "+binary;
  }
  strip.append(...selectors);
  frame.append(strip,readout,raw);
  if (selectors.length) selectByte(0);
  return frame;
}
function clearValueCard() {
  valueCard?.remove();
  valueCard = null;
}
function drawMinimap() {
  const screen = el("mini");
  const c = screen.getContext("2d");
  const sx = screen.width/scene.w,sy = screen.height/scene.h;
  c.clearRect(0,0,screen.width,screen.height);
  for (const id of ["machine","users","live","compat"]) {
    const r = rects[id],tone = toneFor(id);
    c.fillStyle = tone.region;
    c.strokeStyle = tone.line;
    const x = r.x*sx,y = r.y*sy,w = r.w*sx,h = r.h*sy;
    c.fillRect(x,y,w,h);
    c.strokeRect(x,y,w,h);
  }
  const topLeft = screenToWorld(0,0);
  const bottomRight = screenToWorld(map.clientWidth,map.clientHeight);
  const x = clip(topLeft.x*sx,1,screen.width-3),y = clip(topLeft.y*sy,1,screen.height-3);
  c.strokeStyle = "#18495c";
  c.lineWidth = 1.3;
  c.strokeRect(x,y,Math.max(4,clip(bottomRight.x*sx,2,screen.width-1)-x),Math.max(4,clip(bottomRight.y*sy,2,screen.height-1)-y));
}
function queueDraw() {
  if (!raf) raf = requestAnimationFrame(draw);
}
function draw() {
  raf = 0;
  const width = map.clientWidth,height = map.clientHeight;
  if (nav.page !== "atlas" || width<1 || height<1) return;
  const dpr = Math.min(window.devicePixelRatio || 1,2);
  if (canvas.width !== Math.round(width*dpr) || canvas.height !== Math.round(height*dpr)) {
    canvas.width = Math.round(width*dpr);
    canvas.height = Math.round(height*dpr);
  }
  ctx.setTransform(dpr,0,0,dpr,0,0);
  drawPaper(width,height);
  const present = new Map();
  const selectedPath = parents(nav.selected);
  const overview = camera.z <= minimum()*1.25;
  for (const [id,rect] of Object.entries(rects)) {
    const p = projected(rect);
    if (!intersects(p,width,height) || p.h<13 || p.w<29) continue;
    const parent = entries[id].parent;
    if (rect.depth>1 && id !== nav.selected) {
      if ((overview && !selectedPath.includes(id)) || p.h<38 || p.w<70) continue;
      const parentSize = projected(rects[parent]);
      if (parentSize.h<141 && parent !== nav.selected) continue;
    }
    present.set(id,p);
  }
  const highlight = selectedPath.toReversed().find(id => present.has(id));
  for (const [id,p] of present) drawCell(entries[id],p,highlight);
  drawRelations(present,highlight);
  const maintain = new Set();
  for (const [id,p] of present) if (paintLabel(id,p,highlight,width,height)) maintain.add(id);
  for (const [id,label] of shownLabels) {
    if (!maintain.has(id)) {
      label.remove();
      shownLabels.delete(id);
    }
  }
  visible = [...present.entries()].toReversed();
  const center = midpoint();
  const focused = present.get(nav.selected);
  const value = entries[nav.selected]?.kind === "value" && focused?.w>=210 && focused.h>=100
    ? [nav.selected,focused]
    : visible.find(([id,p]) => entries[id].kind === "value" && p.w>=315 && p.h>=175 && inside(p,center.x,center.y));
  if (value) renderValueCard(value[0],value[1],(value[0] === nav.selected && nav.bytes) || value[1].w>width*1.16);
  else clearValueCard();
  const key = visible.find(([,p]) => inside(p,center.x,center.y)&&p.w>width*.35&&p.h>height*.25)?.[0];
  el("scale").textContent = camera.z<=minimum()*1.1 ? "Whole registry" : nav.bytes && value?.[0]===nav.selected ? "Bytes" : key ? entries[key].mapKind || levels[entries[key].kind] : "Registry map";
  el("minus").disabled = camera.z<=minimum()*1.004;
  el("plus").disabled = camera.z>=maxScale*.999;
  drawMinimap();
}

function tourBox() {
  const step = walkthrough[nav.tour];
  const box = make("div",null,"tour");
  box.append(make("p","SYSTEM route  "+(nav.tour+1)+" / "+walkthrough.length,"annotation"),make("h3",step.title),make("p",step.text));
  const controls = make("div",null,"tour-navigation");
  for (const [name,stepName] of [["Back","previous"],[nav.tour === walkthrough.length-1 ? "Finish" : "Next","next"],["Close","close"]]) {
    const btn = action(name,null,stepName==="next" ? "solid" : "outline");
    btn.dataset.tour = stepName;
    btn.disabled = stepName==="previous" && nav.tour===0;
    controls.append(btn);
  }
  box.append(controls);
  return box;
}
function renderInspector() {
  const active = nav.selected && entries[nav.selected];
  inspector.replaceChildren();
  if (nav.tour>=0) inspector.append(tourBox());
  if (!active) {
    inspector.append(
      make("h1","Find your way in"),
      make("p","Choose a key in the tree or a place on the map. Both views follow your selection."),
      section("Explore the map",relatedList([
        ["system","Control sets, services and devices"],["amcache","Application compatibility inventory"],["profile","User settings and shell activity"]
      ]))
    );
    const tour = action("Try the SYSTEM route",null,"solid");
    tour.dataset.tour = "start";
    const block = make("div",null,"inspector-actions");
    block.append(tour);
    inspector.append(block);
    return;
  }
  const title = make("h1",active.name,active.kind === "value" ? "symbol" : "");
  inspector.append(make("p",active.mapKind || levels[active.kind],"tag"),title,make("p",active.description));
  const hive = nearestHive(active.id);
  const file = active.file || hive?.file;
  if (active.kind === "value") {
    const bytes = encode(active.type,active.data);
    inspector.append(section("Reference value",detailsList([
      ["Type",active.type,true],["Decoded data",decoded(active),true],["Byte length",bytes.length]
    ])));
    const openBytes = action(nav.bytes ? "Show value" : "Show raw bytes",null,"outline");
    openBytes.dataset.bytes = active.id;
    openBytes.dataset.swap = "true";
    if (nav.bytes) {
      inspector.append(section("Raw bytes",make("p","Offsets are relative to the start of this example payload.","annotation"),hexBlock(bytes),openBytes));
    } else inspector.append(section("Encoding",openBytes));
  }
  inspector.append(section("Location",detailsList([
    [active.kind === "value" ? "Key and value" : "Reference path",entryPath(active.id),true],
    ["Backing file",file,true]
  ])));
  if (active.links?.length) inspector.append(section("Connections",relatedList(active.links)));
  if (active.caution) inspector.append(section("Interpretation",make("p",active.caution,"evidence")));
  if (active.children.length) {
    const all = active.children.map(id => [id,entries[id].hint || levels[entries[id].kind]]);
    inspector.append(section(active.kind === "key" ? "Subkeys and values" : "Explore this area",relatedList(all)));
  }
  inspector.append(section("Sources",sourceList(active.refs || ["hives","structure"])));
}
function renderGuide() {
  const topic = guides.find(x => x.id === nav.topic) || guides[0];
  const navItems = guides.map(guide => {
    const btn = action(guide.title,null,"");
    btn.dataset.topic = guide.id;
    if (guide.id === topic.id) btn.setAttribute("aria-current","page");
    return btn;
  });
  el("guide-nav").replaceChildren(...navItems);
  const body = el("guide-content");
  body.replaceChildren(make("h1",topic.title),...topic.text.map(text => make("p",text)));
  if (topic.rows) {
    const table = make("table");
    const head = make("thead");
    const labels = make("tr");
    for (const title of ["Type","How to read it"]) {
      const th = make("th",title);
      th.scope = "col";
      labels.append(th);
    }
    head.append(labels);
    const rows = make("tbody");
    for (const [name,detail] of topic.rows) {
      const row = make("tr");
      const symbol = make("td");
      symbol.append(make("code",name));
      row.append(symbol,make("td",detail));
      rows.append(row);
    }
    table.append(head,rows);
    body.append(table);
  }
  if (topic.links) body.append(make("h2","Explore on the map"),relatedList(topic.links.map(id => [id,entries[id].hint || levels[entries[id].kind]])));
  if (topic.practice) {
    const button = action("Open the exercise",null,"solid");
    button.dataset.page = "practice";
    const wrap = make("div",null,"inspector-actions");
    wrap.append(button);
    body.append(wrap);
  }
  body.append(sourceList(topic.refs));
}
function updateHash(hash) {
  if (location.hash !== hash) history.pushState(null,"",hash);
}
function page(id,hash = true) {
  if (!["atlas","case","guide","practice"].includes(id)) return;
  nav.page = id;
  for (const name of ["atlas","case","guide","practice"]) el(name+"-page").hidden = name!==id;
  for (const link of document.querySelectorAll(".primary a")) {
    if (link.dataset.page === id) link.setAttribute("aria-current","page");
    else link.removeAttribute("aria-current");
  }
  document.querySelector(".mast .search").hidden = id === "case";
  if (id === "guide") renderGuide();
  if (id === "atlas") queueDraw();
  if (hash) updateHash(id === "guide" ? "#guide/"+nav.topic : id === "atlas" && nav.selected ? "#atlas/"+nav.selected+(nav.bytes ? "/bytes" : "") : "#"+id);
}
function choose(id,bytes = false,hash = true,fromTour = false) {
  if (!Object.hasOwn(entries,id)) return;
  if (!fromTour) nav.tour = -1;
  nav.selected = id;
  nav.bytes = Boolean(bytes && entries[id].kind === "value");
  if (nav.page !== "atlas") page("atlas",false);
  if (hash) updateHash("#atlas/"+id+(nav.bytes ? "/bytes" : ""));
  el("atlas-page").classList.remove("compact-inspector");
  buildTree(true);
  renderTrail();
  renderInspector();
  inspector.scrollTop = 0;
  focusEntry(id,nav.bytes);
}
function resetAtlas(hash = true) {
  nav.selected = null;
  nav.bytes = false;
  nav.tour = -1;
  page("atlas",false);
  if (hash) updateHash("#atlas");
  buildTree();
  renderTrail();
  renderInspector();
  fitAtlas();
}
function route() {
  const [next,id,mode] = location.hash.slice(1).split("/");
  if (next === "guide") {
    nav.topic = guides.some(g => g.id === id) ? id : "organization";
    page("guide",false);
  } else if (next === "practice" || next === "case") page(next,false);
  else if (Object.hasOwn(entries,id)) choose(id,mode === "bytes",false);
  else resetAtlas(false);
}
function tour(direction) {
  if (direction==="close" || (direction==="next" && nav.tour===walkthrough.length-1)) {
    nav.tour = -1;
    renderInspector();
    return;
  }
  nav.tour = direction==="start" ? 0 : clip(nav.tour+(direction==="next" ? 1 : -1),0,walkthrough.length-1);
  const step = walkthrough[nav.tour];
  choose(step.id,step.bytes,true,true);
  if (window.matchMedia("(max-width: 890px)").matches) el("inspector").scrollIntoView({block:"nearest"});
}
function switchTree(mode) {
  nav.tree = mode;
  buildTree(true);
}
function toggleTree(id,set) {
  const open = opened[nav.tree];
  if (set === true || set === undefined && !open.has(id)) open.add(id);
  else open.delete(id);
  buildTree();
}

const find = el("find");
const matches = el("matches");
function search() {
  const tokens = find.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  matches.replaceChildren();
  matches.hidden = !tokens.length;
  if (!tokens.length) return;
  const results = Object.values(entries).map(item => ({
    item,title:item.name,subtitle:entryPath(item.id),context:[item.description,item.hint,item.file,item.type].filter(Boolean).join(" ")
  })).concat(guides.map(topic => ({topic,title:topic.title,subtitle:"Field guide",context:topic.text.join(" ")})));
  const ranked = results.map(result => {
    const name = result.title.toLowerCase(),path = result.subtitle.toLowerCase(),context = result.context.toLowerCase();
    const aliased = path.replace(/^hklm/,"hkey_local_machine").replace(/^hku(?=\\)/,"hkey_users");
    const matched = tokens.every(token => [name,path,aliased,context].some(term => term.includes(token)));
    const score = tokens.reduce((sum,t) => sum+(name===t ? 12 : name.includes(t) ? 7 : path.includes(t)||aliased.includes(t) ? 4 : 1),0);
    return {...result,matched,score};
  }).filter(r => r.matched).sort((a,b)=>b.score-a.score).slice(0,10);
  for (const result of ranked) {
    const button = action(result.title,result.item?.id,"");
    if (result.topic) button.dataset.topic = result.topic.id;
    button.dataset.result = "true";
    button.append(make("small",result.subtitle));
    matches.append(button);
  }
  if (!ranked.length) matches.append(make("p","No matching paths or topics."));
}

let practiceValue = null;
function renderPractice(message,exported) {
  const block = el("practice-result");
  block.replaceChildren(make("p",message || "The practice key starts empty."));
  el("practice-write").textContent = practiceValue===null ? "Create value" : "Set value";
  el("practice-export").disabled = practiceValue===null;
  el("practice-delete").disabled = practiceValue===null;
  if (practiceValue!==null) {
    block.append(detailsList([
      ["Type","REG_DWORD",true],
      ["Decoded value",decoded({type:"REG_DWORD",data:practiceValue}),true]
    ]),hexBlock(encode("REG_DWORD",practiceValue)));
  }
  if (exported) {
    const copyText = make("textarea");
    copyText.value = exported;
    copyText.readOnly = true;
    copyText.setAttribute("aria-label","Registry export text");
    const save = make("a","Download .reg example","outline");
    save.download = "RegistryMapLab.reg";
    save.href = "data:application/octet-stream;charset=utf-16le;base64,"+btoa(
      String.fromCharCode(255,254,...encode("REG_SZ",exported).slice(0,-2))
    );
    block.append(copyText,save);
  }
}
el("practice-form").addEventListener("submit",event => {
  event.preventDefault();
  const value = el("practice-value").value.trim();
  const parsed = /^(?:[0-9]+|0x[0-9a-f]+)$/i.test(value) ? Number(value) : NaN;
  if (!Number.isInteger(parsed) || parsed<0 || parsed>0xFFFFFFFF) {
    renderPractice("Enter a decimal or hexadecimal value within the REG_DWORD range.");
    return;
  }
  const created = practiceValue===null;
  practiceValue = parsed;
  renderPractice(created ? "Created SampleNumber." : "Updated SampleNumber.");
});
el("practice-query").addEventListener("click",() => renderPractice(practiceValue===null ? "The practice key contains no SampleNumber value." : "Read SampleNumber."));
el("practice-export").addEventListener("click",() => {
  if (practiceValue===null) return;
  const exported = 'Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\RegistryMapLab]\r\n"SampleNumber"=dword:'+normalHex(practiceValue,8).toLowerCase()+"\r\n";
  renderPractice("Export text for the practice key.",exported);
});
el("practice-delete").addEventListener("click",() => {
  practiceValue = null;
  renderPractice("Removed SampleNumber. The simulated key remains.");
});
el("practice-reset").addEventListener("click",() => {
  practiceValue = null;
  el("practice-value").value = "42";
  renderPractice("Reset the practice exercise.");
});

function eventPoint(event) {
  const rect = map.getBoundingClientRect();
  return {x:event.clientX-rect.left,y:event.clientY-rect.top};
}
function mean(a,b) {
  return {x:(a.x+b.x)/2,y:(a.y+b.y)/2};
}
function gap(a,b) {
  return Math.hypot(a.x-b.x,a.y-b.y);
}
map.addEventListener("wheel",event => {
  if (event.target.closest(".map-value .hex")) return;
  event.preventDefault();
  const cursor = eventPoint(event);
  const delta = event.deltaY*(event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? map.clientHeight : 1);
  changeZoom(cursor.x,cursor.y,camera.z*Math.exp(-clip(delta,-360,360)*.002));
},{passive:false});
map.addEventListener("pointerdown",event => {
  if (event.button!==0 || event.target.closest(".navigator,.map-value")) return;
  if (!pointers.size) {
    dragged = false;
    dragDistance = 0;
  }
  pointers.set(event.pointerId,eventPoint(event));
});
map.addEventListener("pointermove",event => {
  if (!pointers.has(event.pointerId)) return;
  const before = [...pointers.values()];
  const prev = pointers.get(event.pointerId);
  const current = eventPoint(event);
  pointers.set(event.pointerId,current);
  dragDistance += gap(prev,current);
  if (pointers.size===1 && dragDistance<6 && !dragged) return;
  if (!map.hasPointerCapture(event.pointerId)) map.setPointerCapture(event.pointerId);
  dragged = true;
  map.classList.add("dragging");
  if (pointers.size===2) {
    const after = [...pointers.values()];
    const a = mean(...before),b = mean(...after);
    const scale = Math.max(10,gap(...after))/Math.max(10,gap(...before));
    changeZoom(a.x,a.y,camera.z*scale,b.x,b.y);
  } else if (pointers.size===1) setCamera(camera.x-(current.x-prev.x)/camera.z,camera.y-(current.y-prev.y)/camera.z,camera.z);
});
function release(event) {
  if (!pointers.delete(event.pointerId) || pointers.size) return;
  map.classList.remove("dragging");
  if (dragged) suppressClick = performance.now()+175;
}
for (const event of ["pointerup","pointercancel","lostpointercapture"]) map.addEventListener(event,release);
map.addEventListener("pointerleave",event => {
  if (!map.hasPointerCapture(event.pointerId)) release(event);
});
map.addEventListener("click",event => {
  const interactive = event.target.closest("button,a,.map-value");
  if (event.detail && performance.now()<suppressClick && !event.target.closest(".navigator")) {
    event.preventDefault();
    event.stopPropagation();
    return;
  }
  if (interactive || event.target!==map) return;
  const p = eventPoint(event);
  const hit = visible.find(([,r]) => inside(r,p.x,p.y));
  if (hit) choose(hit[0]);
},true);
map.addEventListener("keydown",event => {
  if (event.target!==map) return;
  const directions = {ArrowUp:[0,-90],ArrowDown:[0,90],ArrowLeft:[-90,0],ArrowRight:[90,0]};
  if (Object.hasOwn(directions,event.key)) {
    const [dx,dy] = directions[event.key];
    setCamera(camera.x+dx/camera.z,camera.y+dy/camera.z,camera.z);
  } else if (event.key==="+" || event.key==="=") controlZoom(1.35);
  else if (event.key==="-") controlZoom(1/1.35);
  else if (event.key==="0") fitAtlas();
  else return;
  event.preventDefault();
});
el("plus").addEventListener("click",() => controlZoom(1.35));
el("minus").addEventListener("click",() => controlZoom(1/1.35));
el("fit").addEventListener("click",fitAtlas);
el("show-level").addEventListener("click",() => focusEntry(nav.selected,nav.bytes));
el("minimap").addEventListener("click",event => {
  if (!event.detail) return fitAtlas();
  const tile = el("mini").getBoundingClientRect();
  const x = scene.w*(event.clientX-tile.left)/tile.width;
  const y = scene.h*(event.clientY-tile.top)/tile.height;
  setCamera(x,y,Math.max(camera.z,minimum()*1.67));
});
el("tree-paths").addEventListener("click",() => switchTree("paths"));
el("tree-files").addEventListener("click",() => switchTree("files"));
el("open-tree").addEventListener("click",() => {
  el("atlas-page").classList.add("show-tree");
  el("close-tree").focus();
});
el("close-tree").addEventListener("click",() => {
  el("atlas-page").classList.remove("show-tree");
  el("open-tree").focus();
});
el("toggle-details").addEventListener("click",() => {
  el("atlas-page").classList.add("compact-inspector");
  el("open-details").focus();
});
el("open-details").addEventListener("click",() => {
  el("atlas-page").classList.remove("compact-inspector");
  inspector.focus({preventScroll:true});
  if (window.matchMedia("(max-width: 890px)").matches) inspector.scrollIntoView({block:"start"});
});
el("tree").addEventListener("keydown",event => {
  const id = event.target.dataset.treeLabel;
  if (!id) return;
  if (event.key==="ArrowRight" || event.key==="ArrowLeft") {
    const twisty = event.target.previousElementSibling;
    if (twisty?.dataset.treeToggle) toggleTree(id,event.key==="ArrowRight");
    else if (event.key==="ArrowLeft") {
      event.target.closest("ul").parentElement.querySelector(":scope > .tree-row .tree-label")?.focus();
    }
    event.preventDefault();
  } else if (event.key==="ArrowDown" || event.key==="ArrowUp") {
    const buttons = [...el("tree").querySelectorAll(".tree-label")];
    buttons[clip(buttons.indexOf(event.target)+(event.key==="ArrowDown" ? 1 : -1),0,buttons.length-1)]?.focus();
    event.preventDefault();
  }
});
find.addEventListener("input",search);
find.addEventListener("focus",search);
find.addEventListener("keydown",event => {
  if (event.key==="Escape") matches.hidden = true;
  const first = matches.querySelector("button");
  if (matches.hidden || !first || !["Enter","ArrowDown"].includes(event.key)) return;
  event.preventDefault();
  if (event.key==="Enter") first.click();
  else first.focus();
});
matches.addEventListener("keydown",event => {
  if (event.key==="Escape") {
    find.focus();
    matches.hidden = true;
  }
});
document.addEventListener("keydown",event => {
  if (event.key==="/" && !event.target.closest("input,textarea") && !event.ctrlKey && !event.metaKey) {
    event.preventDefault();
    if (nav.page === "case") el("case-query").focus();
    else find.focus();
  }
  if (event.key==="Escape" && el("atlas-page").classList.contains("show-tree")) {
    el("atlas-page").classList.remove("show-tree");
    el("open-tree").focus();
  }
});
document.addEventListener("click",event => {
  if (!event.target.closest(".search")) matches.hidden = true;
  const button = event.target.closest("[data-choose],[data-topic],[data-page],[data-tree-toggle],[data-tour],[data-fit],[data-bytes]");
  if (!button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  const data = button.dataset;
  if (data.result) {
    find.value = "";
    matches.hidden = true;
  }
  if (data.fit) resetAtlas();
  else if (data.topic) {
    nav.topic = data.topic;
    page("guide");
  } else if (data.page) page(data.page);
  else if (data.treeToggle) toggleTree(data.treeToggle);
  else if (data.tour) tour(data.tour);
  else if (data.bytes) choose(data.bytes,!(data.swap && nav.bytes),true,nav.tour>=0);
  else if (data.choose) {
    choose(data.choose);
    if (data.treeLabel && el("atlas-page").classList.contains("show-tree")) {
      el("atlas-page").classList.remove("show-tree");
      map.focus({preventScroll:true});
    }
  }
});
window.addEventListener("popstate",route);
window.addEventListener("hashchange",route);
new ResizeObserver(() => {
  if (map.clientWidth<1 || map.clientHeight<1) return;
  if (!initialized) {
    initialized = true;
    if (nav.selected) focusEntry(nav.selected,nav.bytes);
    else fitAtlas();
  }
  queueDraw();
}).observe(map);

layoutEntries();
buildTree();
renderPractice();
route();
