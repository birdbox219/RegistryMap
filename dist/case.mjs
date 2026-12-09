import {workerSource,samples,fileLimit} from "./case-assets.mjs";

const workerURL = URL.createObjectURL(new Blob([workerSource],{type:"text/javascript"}));

const el = id => document.getElementById(id);
const tree = el("case-tree"), stage = el("case-stage"), map = el("case-map"), pane = el("case-inspector");
const sources = new Map();
const limit = 8;
const roles = ["SYSTEM","SOFTWARE","SAM","SECURITY","DEFAULT","NTUSER","UsrClass","Amcache","Other"];
const roleGroups = [
  ["Machine","machine",["SYSTEM","SOFTWARE","SAM","SECURITY","DEFAULT"]],
  ["Users","users",["NTUSER","UsrClass"]],
  ["Application inventory","inventory",["Amcache"]],
  ["Unassigned sources","",["Other"]]
];
const guidePaths = {
  SYSTEM:{guide:"control",label:"SYSTEM and control sets",paths:[["Select"]]},
  SOFTWARE:{guide:"version",label:"Windows version and software registration",paths:[["Microsoft","Windows NT","CurrentVersion"]]},
  NTUSER:{guide:"assist",label:"Per-user activity and UserAssist",paths:[["Software","Microsoft","Windows","CurrentVersion","Explorer","UserAssist"]]},
  UsrClass:{guide:"bagmru",label:"ShellBags in the user class hive",paths:[["Local Settings","Software","Microsoft","Windows","Shell","BagMRU"]]},
  Amcache:{guide:"amcache",label:"Amcache inventory schemas",paths:[["Root","InventoryApplicationFile"],["Root","File"]]}
};
let nextSource = 0, nextRequest = 0, active = null, ticket = 0, searchRun = 0, byteRun = 0;
let renderTimer = null, scopeSignature = "";
const hex = n => "0x"+n.toString(16).toUpperCase();
const size = n => n < 1024 ? n+" B" : n < 1024*1024 ? (n/1024).toFixed(1)+" KiB" : (n/(1024*1024)).toFixed(1)+" MiB";
const nameOf = item => item.kind==="value" && item.name==="" ? "(Default)" : item.name;
const point = (source,item) => ({source:source.id,kind:item.kind,ref:item.ref,parent:item.parent});
const same = (a,b) => a && b && a.source===b.source && a.kind===b.kind && a.ref===b.ref &&
  (a.kind==="key" || a.parent===b.parent);
const ready = source => source && source.root && !source.error;

function make(tag,text,className) {
  const node = document.createElement(tag);
  if (text!==null && text!==undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}
function button(text,fn,className = "outline") {
  const node = make("button",text,className);
  node.type = "button";
  if (fn) node.addEventListener("click",fn);
  return node;
}
function group(title,...children) {
  const section = make("section");
  section.append(make("h3",title),...children);
  return section;
}
function details(pairs) {
  const list = make("dl",null,"case-provenance");
  for (const [label,value] of pairs) {
    if (value===undefined || value===null || value==="") continue;
    const data = make("dd");
    data.append(make("code",String(value)));
    list.append(make("dt",label),data);
  }
  return list;
}
function link(text,url) {
  const a = make("a",text);
  a.href = url;
  return a;
}
function state(source) {
  if (source.error) return "Unavailable";
  if (!source.root) return "Reading file";
  if (source.status?.dirty) return "Base hive only";
  if (source.status?.partial) return "Partly readable";
  return "Readable base hive";
}
function warn(source) {
  return state(source)!=="Readable base hive" && state(source)!=="Reading file";
}
function storageHint(source) {
  if (source.synthetic) return "Synthetic sample";
  return source.confirmed ? "Role confirmed" : "Suggested role";
}
function scopeLabel(source) {
  return source.file.name+" · Source "+source.id;
}
function info(source) {
  return scopeLabel(source)+" · "+(source.role || "Unassigned");
}
function request(source,action,fields = {}) {
  if (!sources.has(source.id)) return Promise.reject(Error("The source was closed."));
  const id = ++nextRequest;
  return new Promise((resolve,reject) => {
    source.calls.set(id,{resolve,reject});
    try { source.worker.postMessage({id,action,...fields}); }
    catch(error) {
      source.calls.delete(id);
      reject(error);
    }
  });
}
function note(message) { el("case-live").textContent = message; }
function redrawSoon() {
  if (renderTimer) return;
  renderTimer = setTimeout(() => {
    renderTimer = null;
    renderTree();
    renderSummary();
    if (active?.summary && !pane.contains(document.activeElement)) renderInspector();
    if (!active) renderMap();
  },190);
}
function closeSource(source) {
  if (!sources.delete(source.id)) return;
  source.worker.terminate();
  for (const {reject} of source.calls.values()) reject(Error("The source was closed."));
  source.calls.clear();
  if (active?.source===source.id) home();
  else renderAll();
  if (!sources.size) closeResults();
}
function failSource(source,message) {
  source.error=message;
  for (const {reject} of source.calls.values()) reject(Error(message));
  source.calls.clear();
  source.worker.terminate();
  redrawSoon();
}
function openFiles(files,synthetic = false) {
  let skipped = 0;
  for (const file of files) {
    if (sources.size>=limit) { skipped++; continue; }
    let worker;
    try { worker = new Worker(workerURL); }
    catch { note("This browser could not start local hive analysis."); return; }
    const source = {id:++nextSource,file,worker,synthetic,role:"Other",calls:new Map(),branches:new Map(),opened:new Set()};
    sources.set(source.id,source);
    worker.addEventListener("message",event=>{
      const msg = event.data;
      if (msg.status) source.status=msg.status;
      if (msg.event==="index") {
        source.status=msg;
        redrawSoon();
        return;
      }
      if (msg.event==="digest") {
        source.hash=msg.hash;
        source.hashError=msg.error;
        redrawSoon();
        return;
      }
      const pending=source.calls.get(msg.id);
      if (!pending) return;
      source.calls.delete(msg.id);
      if (msg.error) pending.reject(Error(msg.error));
      else pending.resolve(msg.value);
    });
    worker.addEventListener("error",() => failSource(source,"The local reader stopped while processing this source."));
    request(source,"open",{file}).then(opened=>{
      Object.assign(source,opened,{role:opened.guess});
      if (source.role==="SYSTEM") request(source,"control").then(control=>{
        source.control=control;
        if (active?.source===source.id) renderInspector();
      }).catch(()=>{});
      redrawSoon();
    }).catch(error=>{
      if (sources.has(source.id)) failSource(source,error.message);
    });
  }
  note(skipped ? "Up to "+limit+" files can be open in this session." : "");
  renderAll();
}
function branchState(source,ref) {
  if (!source.branches.has(ref)) source.branches.set(ref,{key:null,value:null});
  return source.branches.get(ref);
}
async function loadPage(source,ref,kind,from = 0) {
  const branch = branchState(source,ref);
  const old = branch[kind];
  if (old?.loading && old.from===from) return;
  if (old?.rows && old.from===from) return;
  const marker = {from,loading:true};
  branch[kind]=marker;
  try {
    const result = await request(source,"list",{ref,mode:kind,from,length:80});
    if (branch[kind]===marker) branch[kind]={from,...result};
  } catch(error) {
    if (branch[kind]===marker) branch[kind]={from,error:error.message};
  }
  if (!sources.has(source.id)) return;
  renderTree();
  if (active?.source===source.id && active.ref===ref && active.kind==="key") renderMap();
}
function expand(source,ref,kind = "key") {
  source.opened.add(ref);
  if (!branchState(source,ref)[kind]) loadPage(source,ref,kind);
}

function showSummary(source,noFocus = false) {
  if (!sources.has(source.id)) return;
  ticket++;
  active={source:source.id,summary:true};
  renderAll();
  if (!noFocus) stage.scrollTop=0;
}

async function select(source,item,options = {}) {
  if (!ready(source)) return showSummary(source);
  const where = point(source,item), generation = ++ticket;
  active={...where,record:null,bytes:false,offset:0};
  renderAll();
  stage.scrollTop=0;
  if (options.fromTree && el("case-page").classList.contains("open-tree")) {
    el("case-page").classList.remove("open-tree");
    el("case-up").focus({preventScroll:true});
  }
  try {
    const record = await request(source,"inspect",{kind:where.kind,ref:where.ref,parent:where.parent});
    if (generation!==ticket) return;
    active.record=record;
    for (const part of record.trail) source.opened.add(part.ref);
    const keyRef = record.kind==="key" ? record.ref : record.parent;
    const readBoth = ref => { expand(source,ref); expand(source,ref,"value"); };
    if (record.kind==="value") {
      if (!branchState(source,keyRef).value) expand(source,keyRef,"value");
    } else readBoth(keyRef);
    renderAll();
    tree.querySelector("[aria-current='location']")?.scrollIntoView({block:"nearest"});
    if (options.bytes && record.kind==="value" && !record.unavailable) showBytes(0);
  } catch(error) {
    if (generation!==ticket) return;
    active.error=error.message;
    renderAll();
  }
}
function home() {
  ticket++; byteRun++; active=null; stage.scrollTop=0; renderAll();
}
function up() {
  const source=active && sources.get(active.source);
  const record=active?.record;
  if (!source || active.summary || !record) return home();
  if (active.bytes) {
    active.bytes=false;
    byteRun++;
    renderAll();
    return;
  }
  const parent=record.kind==="value" ? record.trail.at(-1) : record.trail.at(-2);
  if (parent) select(source,{kind:"key",ref:parent.ref});
  else home();
}

function pagination(page,selectPage) {
  if (!page?.rows || page.total<=80) return null;
  const box=make("div",null,"case-pagination");
  const previous=button("Previous",()=>selectPage(Math.max(0,page.from-80)),"quiet");
  previous.disabled=page.from===0;
  const next=button("Next",()=>selectPage(page.next),"quiet");
  next.disabled=page.next>=page.total;
  box.append(previous,make("span",(page.from+1)+"–"+Math.min(page.next,page.total)+" / "+page.total),next);
  return box;
}
function renderTree() {
  const currentFocus=document.activeElement;
  const focusId=tree.contains(currentFocus) ? currentFocus.dataset.treeFocus : null;
  const list=make("ul");
  let budget=650;
  const branchPath=active?.record?.trail || [];
  for (const source of sources.values()) {
    const visiblePath=active?.source===source.id ? branchPath : [];
    const used=new Set();
    const draw=(item,isRoot=false,depth=0)=>{
      budget--;
      const li=make("li");
      const row=make("div",null,"case-tree-row");
      const id=source.id+"-"+item.kind+"-"+item.ref;
      if (same(active,point(source,item)) ||
        (isRoot && active?.source===source.id && active.summary)) row.setAttribute("aria-current","location");
      const toOpen=item.kind==="key" && (item.subkeys || item.values || isRoot);
      const isOpen=source.opened.has(item.ref);
      const toggle=toOpen ? button(isOpen ? "▾" : "▸",()=>{
        if (isOpen) source.opened.delete(item.ref);
        else { expand(source,item.ref); expand(source,item.ref,"value"); }
        renderTree();
      },"tree-twisty") : make("span",null,"tree-spacer");
      if (toOpen) {
        toggle.setAttribute("aria-label",(isOpen ? "Collapse " : "Expand ")+(isRoot ? source.file.name : nameOf(item)));
        toggle.setAttribute("aria-expanded",String(isOpen));
      }
      const label=button(isRoot ? source.file.name : nameOf(item),()=>select(source,item,{fromTree:true}),"case-tree-label");
      label.dataset.treeFocus=id;
      if (isRoot) label.append(make("small",state(source)+" · Source "+source.id));
      row.append(toggle,make("span",null,"case-node-dot "+item.kind),label);
      if (isRoot) {
        const sourceInfo=button("Info",()=>showSummary(source),"quiet");
        sourceInfo.setAttribute("aria-label","Source details for "+source.file.name+" source "+source.id);
        row.append(sourceInfo);
      }
      li.append(row);
      if (!toOpen || !isOpen || depth>=55 || budget<=0 || used.has(item.ref)) return li;
      used.add(item.ref);
      const pages=branchState(source,item.ref);
      const expanded=make("ul");
      const pathIndex=visiblePath.findIndex(x=>x.ref===item.ref);
      const pinned=pathIndex>=0 && visiblePath[pathIndex+1];
      const keys=[...(pages.key?.rows || [])];
      if (pinned && !keys.some(x=>x.ref===pinned.ref)) keys.unshift({...pinned,kind:"key",parent:item.ref,subkeys:1});
      for (const next of keys) {
        if (budget<=0) break;
        expanded.append(draw(next,false,depth+1));
      }
      const activeValue=active?.kind==="value" && active.parent===item.ref && active.source===source.id ? active.record : null;
      const values=[...(pages.value?.rows || [])];
      if (activeValue && !values.some(value=>value.ref===activeValue.ref)) values.unshift(activeValue);
      if (values.length && budget>0) {
        const mode=make("li","Values","case-tree-mode");
        expanded.append(mode);
        for (const val of values) {
          if (budget<=0) break;
          expanded.append(draw(val,false,depth+1));
        }
      }
      for (const kind of ["key","value"]) {
        const page=pages[kind];
        if (page?.loading) expanded.append(make("li","Reading "+(kind==="key"?"subkeys":"values")+"…","case-tree-prompt"));
        const more=pagination(page,from=>loadPage(source,item.ref,kind,from));
        if (more) {
          const options=make("li");
          options.append(more);
          expanded.append(options);
        }
      }
      li.append(expanded);
      return li;
    };

    if (ready(source)) list.append(draw(source.root,true));
    else {
      const li=make("li");
      const row=make("div",null,"case-tree-row");
      const label=button(source.file.name,()=>showSummary(source),"case-tree-label");
      label.append(make("small",state(source)+" · Source "+source.id));
      row.append(make("span",null,"tree-spacer"),label);
      li.append(row);
      list.append(li);
    }
  }
  if (budget<=0) list.append(make("li","Open a branch on the map to browse its records.","case-tree-prompt"));
  tree.replaceChildren(list);
  if(focusId) {
    const next=[...tree.querySelectorAll("[data-tree-focus]")].find(n=>n.dataset.treeFocus===focusId);
    next?.focus({preventScroll:true});
  }
}
function renderTrail() {
  const trail=el("case-trail");
  trail.replaceChildren(button("Offline case",home,""));
  const source=active && sources.get(active.source);
  el("case-up").disabled=!source;
  if (!source) { el("case-scale").textContent="Whole case"; return; }
  trail.append(make("span","/"),button(source.file.name,()=>ready(source) ? select(source,source.root) : showSummary(source),""));
  const record=active.record;
  if (record) {
    for (const path of record.trail.slice(1)) trail.append(make("span","/"),button(path.name,()=>select(source,{ref:path.ref,kind:"key"}),""));
    if (record.kind==="value") trail.append(make("span","/"),button(nameOf(record),()=>select(source,record),""));
    if (active.bytes) trail.append(make("span","/"),make("span","Bytes"));
  }
  const last=trail.lastElementChild;
  last?.setAttribute("aria-current","location");
  trail.scrollLeft=trail.scrollWidth;
  el("case-scale").textContent=active.bytes ? "Bytes" : active.summary ? "Source" : record?.ref===source.root?.ref ? "Hive" : record?.kind==="value" ? "Value" : "Key";
}
function tile(title,caption,fn,kind="") {
  const node=button(null,fn,"case-tile "+kind);
  node.append(make("strong",title));
  if (caption) node.append(make("small",caption));
  return node;
}
function fileTile(source) {
  return tile(source.file.name,source.role+" · "+state(source)+" · Source "+source.id,
    ()=>ready(source) ? select(source,source.root) : showSummary(source));
}
function renderMap() {
  map.replaceChildren();
  const source=active && sources.get(active.source);
  if (!sources.size) {
    const intro=make("div",null,"case-empty");
    const actions=make("div",null,"case-actions");
    actions.append(button("Open hives",()=>el("case-file").click(),"solid"),button("Open sample case",sample));
    intro.append(make("div",null,"case-mark"),make("h1","Open an offline Registry case"),
      make("p","Choose or drop binary hive files. Explore their paths, values and original bytes in this browser."),
      actions,make("p","REGF 1.3–1.5 · Up to "+limit+" files · "+fileLimit/(1024*1024)+" MiB per file","annotation"));
    map.append(intro);
    return;
  }
  if (!source) {
    map.append(make("h1","Acquired hives","case-story"));
    const layout=make("div",null,"case-territories");
    for (const [title,color,groupRoles] of roleGroups) {
      const matching=[...sources.values()].filter(s=>groupRoles.includes(s.role));
      if (title==="Unassigned sources" && matching.length===0) continue;
      const area=make("div",null,"case-territory "+color);
      area.append(make("h2",title));
      const grid=make("div",null,"case-grid");
      if(matching.length) grid.append(...matching.map(fileTile));
      else {
        const absent=tile("No source supplied",null,null,"missing");
        absent.disabled=true;
        grid.append(absent);
      }
      area.append(grid);
      layout.append(area);
    }
    map.append(layout);
    return;
  }
  const record=active.record;
  const territory=make("div",null,"case-territory "+(roleGroups.find(group=>group[2].includes(source.role))?.[1]||""));
  territory.append(make("p",info(source),"case-record-kind"),make("h1",record && record.ref!==source.root?.ref ? nameOf(record) : source.file.name));
  if (active.summary) {
    territory.append(make("p",source.error || state(source),warn(source)?"case-warning":""));
    if (ready(source)) territory.append(button("Open hive root",()=>select(source,source.root),"solid"));
  } else if (!record) territory.append(make("p",active.error || "Reading the selected record…",active.error?"case-warning":""));
  else if (record.kind==="key") {
    for (const [kind,title,count] of [["key","Subkeys",record.subkeys],["value","Values",record.values]]) {
      const page=branchState(source,record.ref)[kind];
      const top=make("div",null,"case-section-title");
      top.append(make("h2",title+" · "+count));
      const more=pagination(page,from=>loadPage(source,record.ref,kind,from));
      if (more) top.append(more);
      territory.append(top);
      if (page?.error || page?.warnings?.length) territory.append(make("p",page.error || page.warnings[0],"case-warning"));
      const grid=make("div",null,"case-grid");
      if (page?.rows?.length) for (const item of page.rows) {
        grid.append(tile(nameOf(item),kind==="key" ? item.subkeys+" subkeys · "+item.values+" values" : item.typeLabel+" · "+size(item.length),()=>select(source,item),kind));
      }
      else if (!page?.error) grid.append(make("p",page?.loading || !page ? "Reading…" : "No readable "+title.toLowerCase()+"."));
      territory.append(grid);
    }
  } else {
    territory.append(make("p",record.typeLabel+" · "+size(record.length)));
    if (record.unavailable) territory.append(make("p",record.unavailable,"case-warning"));
    else if (active.bytes) territory.append(renderBytes(record));
    else {
      if(record.decoded?.text!==undefined) {
        territory.append(make("pre",record.decoded.text || "(empty string)","case-decoded"));
        if (record.decoded.number) territory.append(make("p",record.decoded.number));
      }
      if(record.decoded?.message) territory.append(make("p",record.decoded.message));
      if(record.decoded?.cut) territory.append(make("p","Decoded preview covers the first 4 KiB."));
      territory.append(button("View original bytes",()=>showBytes(0),"solid"));
    }
  }
  map.append(territory);
}

function renderInspector() {
  pane.replaceChildren();
  const source=active && sources.get(active.source);
  if (!source) {
    pane.append(make("h1","Evidence at every scale"),make("p","Select a hive or a record. Its path, file identity and offsets appear here."));
    if (sources.size) pane.append(group("Coverage",details([["Sources open",sources.size],["Readable hives",[...sources.values()].filter(ready).length]])));
    return;
  }
  const record=active.record;
  pane.append(make("p",state(source),"case-tag"+(warn(source)?" warn":"")),
    make("h1",record ? nameOf(record) : source.file.name));
  if(source.synthetic) pane.append(make("p","Synthetic sample","annotation"));
  if(source.error) pane.append(make("p",source.error,"case-warning"));
  if(record) {
    pane.append(group("Record",details([
      ["Hive-relative key",record.path],["Value name",record.kind==="value" ? nameOf(record) : null],
      ["Type",record.typeLabel],["Declared payload",record.kind==="value" ? size(record.length) : null],
      ["Record file offset",hex(record.recordOffset)],["Hive-relative cell",hex(record.ref)],
      ["Allocated cell length",size(record.recordLength)],["Key last write (UTC)",record.lastWrite],
      ["Raw FILETIME",record.rawLastWrite],["Storage",record.storage],
      ["Physical spans",record.spanCount]
    ])));
    if(record.invalidNameEncoding) pane.append(make("p","The record name has invalid UTF-16 data.","case-warning"));
    if(record.unavailable) pane.append(make("p",record.unavailable,"case-warning"));
    if(record.spans?.length) {
      const spans=record.spans.map(span=>hex(span.offset)+" · "+size(span.length)).join("\n");
      pane.append(group("Payload in the file",make("pre",spans,"case-decoded")));
      if(record.spanCount>record.spans.length) pane.append(make("p","First "+record.spans.length+" physical spans. Use the byte viewer to inspect any available payload position.","annotation"));
    }
  }
  const src=group("Source",details([
    ["File",source.file.name],["Source ID",source.id],["File size",size(source.file.size)],
    ["Hive format",source.metadata?.version],["SHA-256",source.hash || source.hashError || (!source.error ? "Calculating…" : null)],
    ["Sequence A / B",source.metadata?.sequence.join(" / ")],
    ["Header checksum",source.metadata ? source.metadata.checksumValid ? "Matches" : "Differs" : null],
    ["Search coverage",source.status ? source.status.indexState+" · "+source.status.indexCount.toLocaleString()+" records" : null]
  ]));
  if(ready(source) && active.summary) {
    const label=make("label","Hive role","case-list-label");
    label.htmlFor="case-role";
    const picker=make("select",null,"case-pick");
    picker.id="case-role";
    for (const role of roles) {
      const option=make("option",role);
      option.value=role;
      picker.append(option);
    }
    picker.value=source.role;
    picker.addEventListener("change",()=>{
      source.role=picker.value;
      source.confirmed=true;
      if(source.role==="SYSTEM" && !source.control) request(source,"control").then(c=>{
        source.control=c;
        if(active?.source===source.id) renderInspector();
      }).catch(()=>{});
      renderSummary();
      renderMap();
    });
    const annotation=make("p",storageHint(source),"annotation");
    const confirm=button("Confirm role",()=>{
      source.role=picker.value;
      source.confirmed=true;
      annotation.textContent=storageHint(source);
      confirm.disabled=true;
    },"quiet");
    confirm.disabled=source.confirmed || source.synthetic;
    const noteLabel=make("label","Profile or acquisition note","case-list-label");
    noteLabel.htmlFor="case-role-note";
    const input=make("input",null,"case-pick");
    input.id="case-role-note";
    input.maxLength=160;
    input.value=source.note || "";
    input.addEventListener("input",()=>{ source.note=input.value; });
    src.append(label,picker,annotation,confirm,noteLabel,input);
  }
  if(source.note && !active.summary) src.append(make("p",source.note));
  if(!active.summary) src.append(button("Source details",()=>showSummary(source),"quiet"));
  else src.append(button("Close this source",()=>closeSource(source),"quiet"));
  pane.append(src);
  if(source.status?.warnings.length) {
    const warnings=source.status.warnings.slice(0,4).map(message=>make("p",message,"case-warning"));
    if (source.status.dirty) warnings.unshift(make("p","This view comes from the base hive. Later changes can be present in its logs.","case-warning"));
    pane.append(group("Read status",...warnings));
  }
  if(source.control && source.role==="SYSTEM") {
    const c=source.control;
    const section=group("Control-set resolution",
      button("Open Select\\Current",()=>select(source,c.current,{bytes:true}),"quiet"),
      make("p","Select\\Current resolves the live alias to "+c.name+"."));
    if(c.target) section.append(button("Open "+c.name,()=>select(source,c.target),"outline"));
    else section.append(make("p","The numbered key was unavailable in this source."));
    pane.append(section);
  }
  const guide=guidePaths[source.role];
  if(guide && ready(source)) {
    const area=group("Reference",link(guide.label,"#atlas/"+guide.guide));
    const direct=button("Find this branch in the hive",async()=>{
      direct.disabled=true;
      try {
        for (const path of guide.paths) {
          const hit=await request(source,"resolve",{path});
          if (hit) { select(source,hit); return; }
        }
        note("The branch was unavailable in the readable base view.");
      } catch(error) { note(error.message); }
      finally { direct.disabled=false; }
    },"quiet");
    area.append(direct);
    pane.append(area);
  }
}

function renderSummary() {
  const scope=el("case-scope");
  const selected=scope.value;
  const loaded=[...sources.values()].filter(ready);
  const signature=loaded.map(s=>s.id).join(",");
  if (signature!==scopeSignature) {
    scopeSignature=signature;
    scope.replaceChildren(Object.assign(make("option","All open hives"),{value:""}),...loaded.map(s=>Object.assign(make("option",scopeLabel(s)),{value:String(s.id)})));
    if([...scope.options].some(item=>item.value===selected)) scope.value=selected;
  }
  el("case-search-area").hidden=!loaded.length;
  const indexing=loaded.some(s=>s.status?.indexState==="Building");
  el("case-source-note").textContent=loaded.length
    ? loaded.length+" readable · "+(indexing ? "Indexing" : loaded.some(s=>s.status?.indexState==="Partial index") ? "Some search coverage is partial" : "Search ready")
    : "Files stay in this browser session.";
}
function renderAll() { renderSummary(); renderTree(); renderTrail(); renderMap(); renderInspector(); }

function hexRows(bytes,payload) {
  const lines=[];
  for (let start=0;start<bytes.length;start+=16) {
    const items=bytes.slice(start,start+16);
    const words=items.map(x=>x.toString(16).padStart(2,"0").toUpperCase()).join(" ");
    lines.push((payload+start).toString(16).toUpperCase().padStart(6,"0")+"  "+words);
  }
  const pre=make("pre",lines.join("\n"),"hex");
  pre.tabIndex=0;
  return pre;
}
function renderBytes(record) {
  const content=make("div");
  const data=active.byteData;
  const actions=make("div",null,"case-actions");
  actions.append(button("Show decoded value",up,"quiet"));
  content.append(actions);
  if (active.byteError) content.append(make("p",active.byteError,"case-warning"));
  if (!data) {
    if (!active.byteError) content.append(make("p","Reading bytes…"));
    return content;
  }
  if (data.length===0) { content.append(make("p","Empty payload.")); return content; }
  const start=data.start;
  const end=Math.min(start+256,record.length);
  content.append(make("p","Payload bytes "+hex(start)+"–"+hex(end-1)+" of "+size(data.length)));
  const controls=make("div",null,"case-actions");
  const previous=button("Previous bytes",()=>showBytes(Math.max(0,start-256)));
  previous.disabled=start===0;
  const next=button("Next bytes",()=>showBytes(start+256));
  next.disabled=end>=record.length;
  controls.append(previous,next);
  content.append(controls);
  const form=make("form",null,"case-byte-jump");
  const label=make("label","Payload offset");
  label.htmlFor="case-byte-offset";
  const field=make("input");
  field.id="case-byte-offset";
  field.value=hex(start);
  field.maxLength=14;
  const go=button("Go");
  go.type="submit";
  form.addEventListener("submit",event=>{
    event.preventDefault();
    const text=field.value.trim();
    const value=/^(?:\d+|0x[0-9a-f]+)$/i.test(text) ? Number(text) : NaN;
    if (Number.isSafeInteger(value) && value>=0 && value<record.length) showBytes(value);
    else note("Enter a payload offset within "+size(record.length)+".");
  });
  form.append(label,field,go);
  content.append(form);
  const segments=make("ul",null,"case-segments");
  for (const segment of data.segments) {
    const item=make("li");
    item.append(make("p","File "+hex(segment.fileOffset)+" · Payload "+hex(segment.payloadOffset)),hexRows(segment.bytes,segment.payloadOffset));
    segments.append(item);
  }
  content.append(segments);
  return content;
}
async function showBytes(offset) {
  if (active?.record?.kind!=="value" || active.record.unavailable) return;
  const aim=active,run=++byteRun;
  aim.bytes=true;
  aim.byteData=null;
  aim.byteError=null;
  note("");
  renderTrail();
  renderMap();
  try {
    const bytes=await request(sources.get(aim.source),"bytes",{ref:aim.ref,start:offset});
    if(active!==aim || run!==byteRun || !aim.bytes) return;
    aim.byteData=bytes;
  } catch(error) {
    if(active!==aim || run!==byteRun || !aim.bytes) return;
    aim.byteError=error.message;
  }
  renderMap();
}

function closeResults() {
  searchRun++;
  el("case-results").hidden=true;
  for(const source of sources.values()) if(ready(source)) source.worker.postMessage({action:"cancel-search"});
}
async function searchCase(event) {
  event.preventDefault();
  const query=el("case-query").value.trim();
  if(!query) return closeResults();
  const chosen=el("case-scope").value;
  const lists=[...sources.values()].filter(source=>ready(source) && (!chosen || String(source.id)===chosen));
  const run=++searchRun;
  const target=el("case-results");
  const header=make("div",null,"case-results-head");
  const summary=make("p","Searching local results…");
  header.append(summary,button("Close results",closeResults,"quiet"));
  target.replaceChildren(header);
  target.hidden=false;
  const responses=await Promise.allSettled(lists.map(source=>request(source,"search",{query,data:el("case-data").checked})));
  if(run!==searchRun) return;
  let matched=0, checked=0, partial=false,failed=false;
  const groups=[];
  responses.forEach((response,i)=>{
    const source=lists[i];
    if (response.status==="rejected") { failed=true; return; }
    if(response.value.cancelled) return;
    const data=response.value;
    matched+=data.matched;
    checked+=data.indexedAtSearch;
    partial ||= data.status.indexState!=="Indexed" || data.indexedAtSearch<data.status.indexCount;
    groups.push({source,hits:data.hits});
  });
  summary.textContent=matched.toLocaleString()+" match"+(matched===1?"":"es")+" in "+checked.toLocaleString()+" indexed records."+((partial||failed) ? " Some coverage is incomplete." : "");
  const hitRows=groups.flatMap(g=>g.hits.map(hit=>({...g,hit}))).slice(0,200);
  if(el("case-data").checked) target.append(make("p","Value-data search covers the first 4 KiB of supported text and numeric payloads.","case-tree-prompt"));
  for (const {source,hit} of hitRows) {
    const result=button(hit.name,()=>{closeResults();select(source,hit);},"case-result");
    result.append(make("small",scopeLabel(source)+" · "+hit.path));
    target.append(result);
  }
  if (matched>hitRows.length) target.append(make("p","Showing "+hitRows.length+" results. Refine the search to see a smaller set.","case-tree-prompt"));
}

function sample() {
  if([...sources.values()].some(source=>source.synthetic)) { note("Sample files are already open in this case."); return; }
  const buttons=[el("case-sample"),...map.querySelectorAll("button")].filter(btn=>btn.textContent.includes("sample")||btn.textContent.includes("Sample"));
  buttons.forEach(btn=>{btn.disabled=true;});
  try {
    const files=samples.map(([name,base64]) => new File([
      Uint8Array.from(atob(base64),char => char.charCodeAt(0))
    ],name));
    openFiles(files,true);
  } catch(error) { note(error.message); }
  finally { buttons.forEach(btn=>{btn.disabled=false;}); }
}
const picker=el("case-file");
el("case-open").addEventListener("click",()=>picker.click());
el("case-sample").addEventListener("click",sample);
picker.addEventListener("change",()=>{openFiles([...picker.files]);picker.value="";});
el("case-up").addEventListener("click",up);
el("case-search-form").addEventListener("submit",searchCase);
el("case-open-tree").addEventListener("click",()=>{
  el("case-page").classList.add("open-tree");
  el("case-close-tree").focus();
});
el("case-close-tree").addEventListener("click",()=>{
  el("case-page").classList.remove("open-tree");
  el("case-open-tree").focus();
});
stage.addEventListener("dragover",event=>{
  if(!event.dataTransfer.types.includes("Files")) return;
  event.preventDefault();
  event.dataTransfer.dropEffect="copy";
  stage.classList.add("drag-target");
});
stage.addEventListener("dragleave",event=>{
  if(!stage.contains(event.relatedTarget)) stage.classList.remove("drag-target");
});
stage.addEventListener("drop",event=>{
  if(!event.dataTransfer.types.includes("Files")) return;
  event.preventDefault();
  stage.classList.remove("drag-target");
  openFiles([...event.dataTransfer.files]);
});
document.addEventListener("keydown",event=>{
  if(event.key==="Escape" && !el("case-page").hidden) {
    closeResults();
    el("case-page").classList.remove("open-tree");
  }
});
renderAll();
