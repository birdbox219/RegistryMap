// Read-only REGF 1.3–1.5 reader. Layout reference: libyal Windows NT Registry File format.
export const FILE_LIMIT = 512 * 1024 * 1024;
const BASE = 4096;
const MAX_LIST = 100_000;
const SEGMENT = 16_344;
const NO_CELL = 0xffffffff;
const utf16 = new TextDecoder("utf-16le",{ignoreBOM:true});
const strictUtf16 = new TextDecoder("utf-16le",{ignoreBOM:true,fatal:true});
const ascii = (data, index = 0, length = 2) =>
  String.fromCharCode(...data.subarray(index,index+length));
const view = data => new DataView(data.buffer,data.byteOffset,data.byteLength);
const hex = number => "0x"+number.toString(16).toUpperCase();
const uc = text => text.toUpperCase();
export const typeName = type => [
  "REG_NONE","REG_SZ","REG_EXPAND_SZ","REG_BINARY","REG_DWORD","REG_DWORD_BIG_ENDIAN",
  "REG_LINK","REG_MULTI_SZ","REG_RESOURCE_LIST","REG_FULL_RESOURCE_DESCRIPTOR",
  "REG_RESOURCE_REQUIREMENTS_LIST","REG_QWORD"
][type] ?? "Type "+hex(type);

class HiveError extends Error {}

function requireThat(condition,message) {
  if (!condition) throw new HiveError(message);
}

function labelName(data,compressed) {
  if (compressed) {
    // Compressed names store the low byte of each UTF-16 code unit.
    return {text:String.fromCharCode(...data),invalid:false};
  }
  try {
    return {text:strictUtf16.decode(data),invalid:false};
  } catch {
    return {text:utf16.decode(data),invalid:true};
  }
}

function filetime(number) {
  if (number===0n) return null;
  const millis = Number(number/10_000n-11_644_473_600_000n);
  const date = new Date(millis);
  if (!Number.isFinite(date.getTime())) return null;
  return date.toISOString().replace(/\.\d{3}Z$/,"."+String(number%10_000_000n).padStart(7,"0")+"Z");
}

function cacheSet(cache,limit,key,value) {
  if (cache.size>=limit) cache.delete(cache.keys().next().value);
  cache.set(key,value);
  return value;
}

export class Regf {
  constructor(source) {
    this.source = source;
    this.warnings = new Set();
    this.partial = false;
    this.bins = [];
    this.binMaps = new Map();
    this.keys = new Map();
    this.lists = new Map();
    this.parseHeader();
    this.readRoot();
  }

  warn(message) {
    this.partial = true;
    if (this.warnings.size<32) this.warnings.add(message);
  }

  read(offset,length) {
    requireThat(Number.isSafeInteger(offset) && Number.isSafeInteger(length) &&
      offset>=0 && length>=0 && offset+length<=this.source.size,"Read outside the acquired file.");
    const bytes = this.source.read(offset,length);
    requireThat(bytes.byteLength===length,"The source returned an incomplete read.");
    return bytes;
  }

  parseHeader() {
    const size = this.source.size;
    requireThat(size<=FILE_LIMIT,"File exceeds the 512 MiB limit for this release.");
    const prefix = this.read(0,Math.min(512,size));
    const magic = ascii(prefix,0,4);
    requireThat(magic==="regf",ascii(prefix,0,16).startsWith("SQLite format 3")
      ? "SQLite inventory database. Open a binary Registry hive for this workspace."
      : "Expected a binary REGF hive. Text .reg exports and disk images are separate formats.");
    requireThat(prefix.length===512,"The REGF base block is truncated.");
    const d = view(prefix);
    const u = at => d.getUint32(at,true);
    const major = u(20), minor = u(24), subtype = u(28);
    requireThat(subtype===0,"The header identifies a log or another non-primary Registry file. Open the primary hive. Log replay is pending.");
    requireThat(size>=BASE,"The REGF base block is truncated.");
    requireThat(major===1 && [3,4,5].includes(minor),"The REGF version "+major+"."+minor+" is outside the supported profiles.");
    const sequence = [u(4),u(8)];
    let checksum = 0;
    for (let at=0;at<508;at+=4) checksum = (checksum ^ u(at))>>>0;
    if (checksum===0xffffffff) checksum = 0xfffffffe;
    if (checksum===0) checksum = 1;
    const checksumValid = checksum===u(508);
    if (!checksumValid) this.warn("The REGF base-block checksum differs from the recorded checksum.");
    if (sequence[0]!==sequence[1]) this.warn("Header sequence numbers differ. Recent changes can be in transaction logs.");
    const dataSize = u(40);
    requireThat(dataSize>=BASE && dataSize%BASE===0,"Invalid hive-bin area length in the base block.");
    const end = BASE+dataSize;
    if (end>size) this.warn("The file ends before the declared hive-bin area ends.");
    for (let at=BASE; at<end && at+32<=size;) {
      const header = this.read(at,32);
      const fields = view(header);
      const length = fields.getUint32(8,true);
      if (ascii(header,0,4)!=="hbin" || fields.getUint32(4,true)!==at-BASE ||
          length<BASE || length%BASE!==0 || at+length>end) {
        this.warn("Hive-bin layout could not be verified at file offset "+hex(at)+".");
        break;
      }
      if (at+length>size) this.warn("Hive bin at file offset "+hex(at)+" is truncated.");
      this.bins.push({at,length,end:Math.min(at+length,size)});
      at += length;
    }
    this.root = u(36);
    this.meta = {version:major+"."+minor,minor,sequence,checksumValid,root:this.root,
      bins:this.bins.length,declaredBinBytes:dataSize,headerTime:filetime(d.getBigUint64(12,true)),
      headerName:utf16.decode(prefix.subarray(48,112)).replace(/\0.*$/s,"")};
  }

  readRoot() {
    this.rootKey = this.key(this.root);
    requireThat(this.rootKey.name.length>0,"The root key has an empty name.");
  }

  findBin(offset) {
    let lo = 0, hi = this.bins.length-1;
    while (lo<=hi) {
      const mid = (lo+hi)>>>1;
      const bin = this.bins[mid];
      if (offset<bin.at) hi = mid-1;
      else if (offset>=bin.end) lo = mid+1;
      else return bin;
    }
  }

  cell(ref,min = 0) {
    requireThat(Number.isInteger(ref) && ref>=32 && ref<NO_CELL && ref%8===0,"Invalid hive-relative cell reference "+hex(Number(ref))+".");
    const offset = BASE+ref;
    const bin = this.findBin(offset);
    requireThat(bin && offset>=bin.at+32,"Cell reference at "+hex(offset)+" lies outside a readable hive bin.");
    let map = this.binMaps.get(bin.at);
    if (!map) map = cacheSet(this.binMaps,16,bin.at,{scan:bin.at+32,boundaries:new Map()});
    let scan = map.scan;
    while (scan<=offset && scan+4<=bin.end) {
      requireThat(map.boundaries.size<500_000,"Cell scan limit reached in this hive bin.");
      const signed = view(this.read(scan,4)).getInt32(0,true);
      const length = Math.abs(signed);
      if (length<8 || length%8!==0 || scan+length>bin.end) {
        map.scan = bin.end;
        this.warn("A cell range could not be verified at file offset "+hex(scan)+".");
        break;
      }
      map.boundaries.set(scan,signed);
      scan += length;
      map.scan = scan;
    }
    const signed = map.boundaries.get(offset);
    requireThat(signed<0,"Reference at "+hex(offset)+" does not identify an allocated cell.");
    const length = -signed-4;
    requireThat(length>=min,"Allocated cell at "+hex(offset)+" is shorter than the record.");
    return {offset,body:offset+4,length,ref};
  }

  key(ref) {
    if (this.keys.has(ref)) return this.keys.get(ref);
    const record = this.cell(ref,76);
    const header = this.read(record.body,76);
    requireThat(ascii(header)==="nk","Expected a named key at "+hex(record.offset)+".");
    const d = view(header);
    const u = at => d.getUint32(at,true);
    const flags = d.getUint16(2,true), nameLength = d.getUint16(72,true);
    requireThat(nameLength<=record.length-76 && nameLength<=2048,"Key name exceeds its record at "+hex(record.offset)+".");
    const name = labelName(this.read(record.body+76,nameLength),Boolean(flags&0x20));
    const timestamp = d.getBigUint64(4,true);
    const key = {kind:"key",ref,recordOffset:record.offset,recordLength:record.length+4,name:name.text,
      invalidNameEncoding:name.invalid,flags,parent:u(16),subkeys:u(20),sublist:u(28),
      values:u(36),valuelist:u(40),lastWrite:filetime(timestamp),rawLastWrite:timestamp.toString()};
    if(name.invalid) this.warn("A key name has an invalid UTF-16 encoding at "+hex(record.offset)+".");
    return cacheSet(this.keys,2048,ref,key);
  }

  value(ref) {
    const record = this.cell(ref,20);
    const header = this.read(record.body,20);
    requireThat(ascii(header)==="vk","Expected a value record at "+hex(record.offset)+".");
    const d = view(header), nameLength = d.getUint16(2,true), size = d.getUint32(4,true);
    requireThat(nameLength<=record.length-20,"Value name exceeds its record at "+hex(record.offset)+".");
    const name = labelName(this.read(record.body+20,nameLength),Boolean(d.getUint16(16,true)&1));
    if(name.invalid) this.warn("A value name has an invalid UTF-16 encoding at "+hex(record.offset)+".");
    return {kind:"value",ref,recordOffset:record.offset,recordLength:record.length+4,name:name.text,
      invalidNameEncoding:name.invalid,type:d.getUint32(12,true),length:size&0x7fffffff,
      inline:Boolean(size&0x80000000),inlineOffset:record.body+8,dataRef:d.getUint32(8,true)};
  }

  children(key) {
    const cached = this.lists.get(key.ref);
    if (cached) return cached;
    const keys = [],values = [];
    const warnings = [];
    const note = message => {
      this.warn(message);
      if (warnings.length<8) warnings.push(message);
    };
    const seen = new Set();
    const seenKeys = new Set();
    function reject(message) { throw new HiveError(message); }
    const visit = (ref,depth) => {
      if (keys.length>=Math.min(key.subkeys,MAX_LIST)) return;
      try {
        if (depth>16 || seen.has(ref) || seen.size>=MAX_LIST) reject("Repeated or oversized subkey index at "+hex(BASE+ref)+".");
        seen.add(ref);
        const record = this.cell(ref,4);
        const header = this.read(record.body,4);
        const tag = ascii(header);
        if (!["li","lf","lh","ri"].includes(tag)) reject("Unrecognized subkey index at "+hex(record.offset)+".");
        const width = tag==="lf" || tag==="lh" ? 8 : 4;
        const n = view(header).getUint16(2,true);
        const count = Math.min(n,Math.floor((record.length-4)/width));
        if (count<n) note("Subkey index is shorter than its entry count at "+hex(record.offset)+".");
        const entries = view(this.read(record.body+4,count*width));
        for (let i=0;i<count && keys.length<Math.min(key.subkeys,MAX_LIST);i++) {
          const child = entries.getUint32(i*width,true);
          if (tag==="ri") visit(child,depth+1);
          else if (child===key.ref || seenKeys.has(child)) note("Repeated child-key reference near "+hex(record.offset)+".");
          else {
            seenKeys.add(child);
            keys.push(child);
          }
        }
      } catch(error) {
        note(error.message);
      }
    };
    if (key.subkeys) visit(key.sublist,0);
    if (keys.length!==key.subkeys) note("Some named subkeys are unavailable at "+hex(key.recordOffset)+".");
    if (key.values) {
      try {
        const record = this.cell(key.valuelist,4);
        const count = Math.min(key.values,Math.floor(record.length/4),MAX_LIST);
        if (count!==key.values) note("Some value references are unavailable at "+hex(key.recordOffset)+".");
        const refs = view(this.read(record.body,count*4));
        const seenValues = new Set();
        for (let i=0;i<count;i++) {
          const ref = refs.getUint32(i*4,true);
          if (!seenValues.has(ref)) values.push(ref);
          else note("Repeated value reference near "+hex(record.offset)+".");
          seenValues.add(ref);
        }
      } catch(error) {
        note(error.message);
      }
    }
    const lists = {keys,values,warnings};
    if (keys.length+values.length>16384) return lists;
    return cacheSet(this.lists,18,key.ref,lists);
  }

  path(ref) {
    const seen = new Set();
    const trail = [];
    let key = this.key(ref);
    for (;;) {
      requireThat(!seen.has(key.ref) && trail.length<512,"The key ancestry is circular or exceeds the traversal limit.");
      seen.add(key.ref);
      trail.unshift({ref:key.ref,name:key.name});
      if (key.ref===this.root) return trail;
      key = this.key(key.parent);
    }
  }

  getChild(key,name) {
    for (const ref of this.children(key).keys) {
      try {
        const child = this.key(ref);
        if (child.parent===key.ref && uc(child.name)===uc(name)) return child;
      } catch(error) { this.warn(error.message); }
    }
    return null;
  }

  payload(record) {
    if (!record.length) return {storage:"Empty",spans:[]};
    if (record.inline) {
      requireThat(record.length<=4,"The inline value declares more than four bytes.");
      return {storage:"Inline in value record",spans:[{offset:record.inlineOffset,length:record.length}]};
    }
    const cell = this.cell(record.dataRef,1);
    if (this.meta.minor>=5 && record.length>SEGMENT && cell.length>=8 && cell.length<record.length &&
      ascii(this.read(cell.body,2))==="db") {
      const header = view(this.read(cell.body,8));
      const count = header.getUint16(2,true);
      requireThat(count===Math.ceil(record.length/SEGMENT),"The segmented value count does not match the declared length.");
      const list = this.cell(header.getUint32(4,true),count*4);
      const entries = view(this.read(list.body,count*4));
      let remaining = record.length;
      const spans = [];
      const seen = new Set([record.ref,record.dataRef,list.ref]);
      for (let i=0;i<count;i++) {
        const ref = entries.getUint32(i*4,true);
        requireThat(!seen.has(ref),"The segmented value contains a repeated or self-referencing block.");
        seen.add(ref);
        const length = Math.min(SEGMENT,remaining);
        const segment = this.cell(ref,length);
        spans.push({offset:segment.body,length});
        remaining -= length;
      }
      return {storage:"Segmented payload",spans};
    }
    requireThat(record.length<=cell.length,"The data cell is shorter than the declared value length.");
    return {storage:"External data cell",spans:[{offset:cell.body,length:record.length}]};
  }

  range(payload,start,length) {
    const output = [];
    let cursor = 0, remaining = length;
    for (const span of payload.spans) {
      const beyond = cursor+span.length;
      if (beyond>start && remaining>0) {
        const delta = Math.max(0,start-cursor);
        const count = Math.min(remaining,span.length-delta);
        const offset = span.offset+delta;
        output.push({payloadOffset:cursor+delta,fileOffset:offset,bytes:Array.from(this.read(offset,count))});
        remaining -= count;
      }
      if (!remaining) break;
      cursor = beyond;
    }
    return output;
  }

  decode(record,payload,limit = 4096) {
    const length = Math.min(record.length,limit);
    const bytes = Uint8Array.from(this.range(payload,0,length).flatMap(row=>row.bytes));
    const d = view(bytes);
    const cut = length<record.length;
    switch (record.type) {
      case 4:
      case 5:
        return bytes.length===4 ? {text:String(d.getUint32(0,record.type===4)),number:hex(d.getUint32(0,record.type===4))}
          : {message:"A DWORD should have four bytes. Inspect the raw payload."};
      case 11:
        return bytes.length===8 ? {text:d.getBigUint64(0,true).toString(),number:hex(d.getBigUint64(0,true))}
          : {message:"A QWORD should have eight bytes. Inspect the raw payload."};
      case 1:
      case 2:
      case 6:
      case 7: {
        let text;
        let message;
        const complete = bytes.subarray(0,bytes.length-(bytes.length%2));
        try { text = strictUtf16.decode(complete); }
        catch { text = utf16.decode(complete); message = "Part of the text has an invalid UTF-16 sequence."; }
        if (bytes.length%2 && !cut) message = "The UTF-16 byte count is odd.";
        const terminator = record.type===7 ? "\0\0" : "\0";
        if (text.endsWith(terminator)) text = text.slice(0,-terminator.length);
        else if (!cut && text.length && !message) message = "The expected terminator is absent.";
        return {text:record.type===7 ? text.replaceAll("\0","\n") : text.replaceAll("\0","␀"),cut,message};
      }
      default:
        return {message:record.length ? "Inspect the original payload in the byte viewer." : "The value has an empty payload."};
    }
  }

  status() {
    return {partial:this.partial,dirty:this.meta.sequence[0]!==this.meta.sequence[1],warnings:[...this.warnings]};
  }
}

export function guessRole(filename,hive) {
  const root = hive.rootKey;
  const has = name => Boolean(hive.getChild(root,name));
  if (has("Select") && (has("ControlSet001") || /^SYSTEM(?:\.|$)/i.test(filename))) return "SYSTEM";
  if (has("Microsoft") && hive.getChild(hive.getChild(root,"Microsoft"),"Windows NT")) return "SOFTWARE";
  const inventory = has("Root") && ["InventoryApplication","InventoryApplicationFile","File","Programs"]
    .some(name=>hive.getChild(hive.getChild(root,"Root"),name));
  if (inventory) return "Amcache";
  for (const [pattern,role] of [
    [/^SYSTEM(?:\.|$)/i,"SYSTEM"],[/^SOFTWARE(?:\.|$)/i,"SOFTWARE"],[/^NTUSER(?:\.|$)/i,"NTUSER"],
    [/^USRCLASS(?:\.|$)/i,"UsrClass"],[/^AMCACHE(?:\.|$)/i,"Amcache"],[/^SAM(?:\.|$)/i,"SAM"],
    [/^SECURITY(?:\.|$)/i,"SECURITY"],[/^DEFAULT(?:\.|$)/i,"DEFAULT"]
  ]) if (pattern.test(filename)) return role;
  return "Other";
}
