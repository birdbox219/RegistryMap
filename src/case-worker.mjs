import {Regf,guessRole,typeName} from "./regf.mjs";
import {sha256} from "./vendor/noble/sha2.js";
import {bytesToHex} from "./vendor/noble/utils.js";

const PAGE = 64 * 1024;
const PAGE_LIMIT = 40;
const INDEX_BYTES = 18 * 1024 * 1024;
const INDEX_ROWS = 220_000;
const timer = () => new Promise(resolve=>setTimeout(resolve,0));
let file,hive;
let index = [];
let indexState = "Building";
let indexBytes = 0;
let searchTicket = 0;

class LocalFile {
  constructor(blob) {
    this.blob = blob;
    this.size = blob.size;
    this.reader = new FileReaderSync();
    this.cache = new Map();
  }

  read(offset,length) {
    if (length===0) return new Uint8Array();
    if (length>=PAGE/2) return this.direct(offset,length);
    const page = Math.floor(offset/PAGE);
    const within = offset%PAGE;
    if (within+length>PAGE) return this.direct(offset,length);
    let bytes = this.cache.get(page);
    if (!bytes) {
      bytes = this.direct(page*PAGE,Math.min(PAGE,this.size-page*PAGE));
      if (this.cache.size>=PAGE_LIMIT) this.cache.delete(this.cache.keys().next().value);
    } else this.cache.delete(page);
    this.cache.set(page,bytes);
    return bytes.subarray(within,within+length);
  }

  direct(offset,length) {
    return new Uint8Array(this.reader.readAsArrayBuffer(this.blob.slice(offset,offset+length)));
  }
}

const signal = (event,value) => self.postMessage({event,...value});
const readStatus = () => ({
  ...hive.status(),indexState,indexCount:index.length
});
function locate(item,parent) {
  const keyRef = item.kind==="key" ? item.ref : parent;
  const trail = hive.path(keyRef);
  const relative = trail.slice(1).map(x=>x.name).join("\\");
  return {...item,parent:keyRef,path:relative ? "\\"+relative : "\\",
    trail,...(item.kind==="value" ? {typeLabel:typeName(item.type)} : {})};
}
function inspect(message) {
  const record = message.kind==="value" ? hive.value(message.ref) : hive.key(message.ref);
  const info = locate(record,message.parent);
  if (record.kind==="key") return info;
  try {
    const payload = hive.payload(record);
    return {...info,storage:payload.storage,spanCount:payload.spans.length,
      spans:payload.spans.slice(0,8),decoded:hive.decode(record,payload)};
  } catch(error) {
    hive.warn(error.message);
    return {...info,unavailable:error.message};
  }
}

function list(message) {
  const key = hive.key(message.ref);
  const refs = hive.children(key);
  const values = message.mode==="value";
  const from = Math.max(0,message.from || 0);
  const length = Math.max(1,Math.min(250,message.length || 80));
  const source = values ? refs.values : refs.keys;
  const warnings = [...refs.warnings];
  const visible = [];
  for (const ref of source.slice(from,from+length)) {
    try {
      const item = values ? hive.value(ref) : hive.key(ref);
      if (!values && item.parent!==key.ref) throw Error("A child record points to a different parent.");
      visible.push({...item,parent:key.ref,...(values ? {typeLabel:typeName(item.type)} : {})});
    } catch(error) {
      hive.warn(error.message);
      if (warnings.length<8) warnings.push(error.message);
    }
  }
  return {rows:visible,total:source.length,next:from+length,warnings};
}
function bytes(message) {
  const record = hive.value(message.ref);
  const payload = hive.payload(record);
  const start = Math.min(record.length,Math.max(0,message.start));
  return {start,length:record.length,segments:hive.range(payload,start,Math.min(256,record.length-start))};
}
function resolve(path) {
  let key = hive.rootKey;
  for (const component of path.filter(Boolean).slice(0,64)) {
    key = hive.getChild(key,component);
    if (!key) return null;
  }
  return locate(key);
}
function controlSet() {
  const select = hive.getChild(hive.rootKey,"Select");
  if (!select) return null;
  for (const ref of hive.children(select).values) {
    try {
      const value = hive.value(ref);
      if (value.name.toUpperCase()!=="CURRENT" || value.type!==4 || value.length!==4) continue;
      const valueBytes = hive.range(hive.payload(value),0,4);
      const d = Uint8Array.from(valueBytes.flatMap(row=>row.bytes));
      const number = new DataView(d.buffer).getUint32(0,true);
      const name = "ControlSet"+String(number).padStart(3,"0");
      const target = hive.getChild(hive.rootKey,name);
      return {select:locate(select),current:locate(value,select.ref),name,target:target ? locate(target):null};
    } catch(error) {
      hive.warn(error.message);
    }
  }
  return null;
}

function keepRow(item,path,parent) {
  const caption = item.kind==="value" && !item.name ? "(Default)" : item.name;
  indexBytes += 116+2*(caption.length+path.length);
  if (index.length>=INDEX_ROWS || indexBytes>INDEX_BYTES) return false;
  index.push({kind:item.kind,ref:item.ref,parent,name:caption,path,type:item.type,length:item.length});
  return true;
}

async function indexHive() {
  const seen = new Set();
  const stack = [{ref:hive.root,parent:null,path:"\\",depth:0}];
  const started = performance.now();
  let visits = 0;
  let limited = false;
  while (stack.length && !limited) {
    const current = stack.pop();
    if (current.depth>512 || seen.has(current.ref)) {
      hive.warn("A repeated or excessively deep key was skipped during indexing.");
      continue;
    }
    seen.add(current.ref);
    try {
      const key = hive.key(current.ref);
      if (current.parent!==null && key.parent!==current.parent) throw Error("A child record points to a different parent.");
      const path = current.parent===null ? "\\" : current.path+(current.path==="\\" ? "" : "\\")+key.name;
      if (path.length>24_000) {
        hive.warn("A key path exceeded the indexing path-length budget.");
        continue;
      }
      if (!keepRow(key,path,key.ref)) { limited = true; break; }
      const entries = hive.children(key);
      for (const ref of entries.values) {
        try {
          if (!keepRow(hive.value(ref),path,key.ref)) { limited=true; break; }
        } catch(error) { hive.warn(error.message); }
        if (++visits%320===0) await timer();
      }
      if (stack.length+entries.keys.length>INDEX_ROWS) { limited=true; break; }
      for (let i=entries.keys.length-1;i>=0;i--) stack.push({ref:entries.keys[i],parent:key.ref,path,depth:current.depth+1});
    } catch(error) {
      hive.warn(error.message);
    }
    if (++visits%100===0) {
      if (performance.now()-started>90_000) { limited=true; break; }
      if (visits%500===0) signal("index",readStatus());
      await timer();
    }
  }
  indexState = limited || hive.partial ? "Partial index" : "Indexed";
  signal("index",readStatus());
}

async function lookup(message) {
  const ticket = ++searchTicket;
  const query = message.query.trim().toLowerCase();
  const limit = 80;
  const hits = [];
  let matched = 0;
  const end = index.length;
  for (let i=0;i<end;i++) {
    if (ticket!==searchTicket) return {cancelled:true};
    const row = index[i];
    let match = row.name.toLowerCase().includes(query) || row.path.toLowerCase().includes(query);
    if (!match && message.data && row.kind==="value" && [1,2,4,5,6,7,11].includes(row.type)) {
      try {
        const val = hive.value(row.ref);
        const decoded = hive.decode(val,hive.payload(val));
        match = Boolean(decoded.text?.toLowerCase().includes(query) || decoded.number?.toLowerCase().includes(query));
      } catch(error) { hive.warn(error.message); }
    }
    if (match) {
      matched++;
      if (hits.length<limit) hits.push(row);
    }
    if (i%400===399) await timer();
  }
  return {hits,matched,indexedAtSearch:end,status:readStatus()};
}

async function fingerprint() {
  const hash = sha256.create();
  for (let offset=0;offset<file.size;offset+=1024*1024) {
    const chunk = new Uint8Array(await file.slice(offset,offset+1024*1024).arrayBuffer());
    hash.update(chunk);
  }
  signal("digest",{hash:bytesToHex(hash.digest())});
}

self.addEventListener("message",async event => {
  const message = event.data;
  try {
    let value;
    if (message.action==="open") {
      file = message.file;
      hive = new Regf(new LocalFile(file));
      value = {metadata:hive.meta,guess:guessRole(file.name,hive),root:locate(hive.rootKey),status:readStatus()};
    } else if (message.action==="list") value = list(message);
    else if (message.action==="inspect") value = inspect(message);
    else if (message.action==="bytes") value = bytes(message);
    else if (message.action==="search") value = await lookup(message);
    else if (message.action==="resolve") value = resolve(message.path);
    else if (message.action==="control") value = controlSet();
    else if (message.action==="cancel-search") { searchTicket++; return; }
    else throw Error("Unrecognized local case command.");
    self.postMessage({id:message.id,value,...(hive ? {status:readStatus()} : {})});
    if (message.action==="open") {
      indexHive().catch(error => {hive.warn(error.message);indexState="Partial index";signal("index",readStatus());});
      fingerprint().catch(error => signal("digest",{error:error.message}));
    }
  } catch(error) {
    self.postMessage({id:message.id,error:error.message,...(hive ? {status:readStatus()} : {})});
  }
});
