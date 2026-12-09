"use strict";

const references = {
  hives:["Microsoft Registry hives","https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives"],
  roots:["Microsoft Predefined keys","https://learn.microsoft.com/en-us/windows/win32/sysinfo/predefined-keys"],
  structure:["Microsoft Registry structure","https://learn.microsoft.com/en-us/windows/win32/sysinfo/structure-of-the-registry"],
  types:["Microsoft Registry value types","https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-value-types"],
  classes:["Microsoft HKCR merged view","https://learn.microsoft.com/en-us/windows/win32/sysinfo/merged-view-of-hkey-classes-root"],
  redirect:["Microsoft WOW64 Registry redirector","https://learn.microsoft.com/en-us/windows/win32/winprog64/registry-redirector"],
  virtual:["Microsoft Registry virtualization","https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-virtualization"],
  access:["Microsoft key access rights","https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights"],
  format:["libregf REGF format","https://github.com/libyal/libregf/blob/main/documentation/Windows%20NT%20Registry%20File%20%28REGF%29%20format.asciidoc"],
  control:["Windows Registry Knowledge Base","https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Current-control-set.html"],
  windows:["Registry forensics paths","https://assets.tryhackme.com/cheatsheets/Windows%20Forensics%20Cheatsheet.pdf"],
  amcache:["ANSSI Amcache field guide","https://anssi-fr.github.io/dfir-ogre-documentation/built-in-plugins/services-and-applications/amcache_files/"],
  ampaper:["ANSSI Analysis of the Amcache","https://www.ssi.gouv.fr/uploads/2019/01/anssi-coriin_2019-analysis_amcache.pdf"],
  amparser:["AmcacheParser format notes","https://github.com/EricZimmerman/AmcacheParser/blob/master/README.md"],
  hash:["Microsoft forensic investigation guide","https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf#page=3"],
  assist:["ANSSI UserAssist","https://anssi-fr.github.io/dfir-ogre-documentation/built-in-plugins/services-and-applications/user_assist/"],
  shim:["ANSSI AppCompatCache","https://anssi-fr.github.io/dfir-ogre-documentation/built-in-plugins/services-and-applications/app_compat_cache/"],
  shellbags:["ANSSI ShellBags","https://anssi-fr.github.io/dfir-ogre-documentation/built-in-plugins/file-system/shellbags/"],
  amdriver:["ANSSI Amcache drivers","https://anssi-fr.github.io/dfir-ogre-documentation/built-in-plugins/services-and-applications/amcache_driver/"],
  reg:["Microsoft reg commands","https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg"],
  save:["Microsoft reg save","https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-save"],
  export:["Microsoft reg export","https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-export"]
};

const entries = Object.create(null);
function entry(id,parent,kind,name,description,options = {}) {
  const item = {id,parent,kind,name,description,children:[],...options};
  entries[id] = item;
  if (parent) entries[parent].children.push(id);
  return item;
}
function branch(id,parent,name,description,options) {
  return entry(id,parent,"key",name,description,options);
}
function example(id,parent,name,type,data,description,options = {}) {
  return entry(id,parent,"value",name,description,{type,data,...options});
}

entry("machine",null,"region","Machine","Explore machine-wide configuration, account and security hives, and the application compatibility inventory.",{hint:"System-wide settings",path:"HKEY_LOCAL_MACHINE",refs:["hives","roots"]});
entry("users",null,"region","Users","Follow a user profile into its configuration and class-registration data. On a live system, loaded user hives are visible under HKEY_USERS.",{hint:"Per-user settings",path:"HKEY_USERS",refs:["hives","roots"]});
entry("live",null,"region","Live views","Follow aliases, merged views and volatile information to the context that supplies them.",{hint:"Aliases and volatile data",path:"Windows runtime views",refs:["roots","classes"]});

entry("system","machine","hive","SYSTEM","Windows configuration such as control sets, services and enumerated devices.",{hint:"Services and hardware",path:"HKLM\\SYSTEM",file:"%SystemRoot%\\System32\\config\\SYSTEM",refs:["hives","control","windows"]});
entry("software","machine","hive","SOFTWARE","Machine-wide software settings, Windows version information, and program registrations.",{hint:"Windows and applications",path:"HKLM\\SOFTWARE",file:"%SystemRoot%\\System32\\config\\SOFTWARE",refs:["hives","windows","redirect"]});
entry("sam","machine","hive","SAM","Security Accounts Manager hive. Use this landmark for local account records and their local account identifiers.",{hint:"Local accounts",path:"HKLM\\SAM",file:"%SystemRoot%\\System32\\config\\SAM",refs:["hives","windows","access"]});
entry("security","machine","hive","SECURITY","Machine security policy and LSA-related data. The guide focuses on the policy and provenance of the hive.",{hint:"Local security policy",path:"HKLM\\SECURITY",file:"%SystemRoot%\\System32\\config\\SECURITY",refs:["hives","access"]});
entry("default","machine","hive","DEFAULT","The loaded HKEY_USERS\\.DEFAULT hive supplies settings for the system default context.",{hint:"System default profile",path:"HKU\\.DEFAULT",file:"%SystemRoot%\\System32\\config\\DEFAULT",refs:["hives","roots"]});
entry("compat","machine","group","Application compatibility","Open the Amcache files and program inventory. Look here for application-compatibility data and related forensic pivots.",{hint:"Amcache.hve and inventory databases",path:"Application compatibility files",refs:["amcache","amparser"]});
entry("profile","users","hive","NTUSER.DAT","The main settings hive for a user profile. Its loaded path depends on the user's SID.",{hint:"Profile preferences and activity",path:"HKU\\<SID>",file:"%USERPROFILE%\\NTUSER.DAT",refs:["hives","roots","windows"]});
entry("usrclass","users","hive","UsrClass.dat","Per-user class registrations and shell data. Inspect the class and shell views with the user's profile and the target build in mind.",{hint:"User classes and shell records",path:"HKU\\<SID>_Classes",file:"%LOCALAPPDATA%\\Microsoft\\Windows\\UsrClass.dat",refs:["hives","classes","windows"]});
entry("hkcu","live","alias","HKCU","HKEY_CURRENT_USER provides the current user's Registry view. Follow the profile route to see the backing hive in the loaded user context.",{hint:"Current user",path:"HKEY_CURRENT_USER",links:[["profile","Current user hive"]],refs:["roots","hives"]});
entry("hkcr","live","alias","HKCR","HKEY_CLASSES_ROOT merges machine and per-user class registrations. Follow both sources when interpreting a class entry.",{hint:"Merged class view",path:"HKEY_CLASSES_ROOT",links:[["classes","Machine classes"],["usrclass","Per-user classes"]],refs:["classes","roots"]});
entry("hkcc","live","alias","HKCC","HKEY_CURRENT_CONFIG exposes the current hardware profile of the local machine.",{hint:"Current hardware profile",path:"HKEY_CURRENT_CONFIG",links:[["control1","SYSTEM control set context"]],refs:["roots","control"]});
entry("hardware","live","alias","HARDWARE","A volatile machine Registry branch with information about hardware detected by Windows.",{hint:"Volatile hardware data",path:"HKLM\\HARDWARE",refs:["hives","roots"]});

branch("select","system","Select","The stored selector contains numbers for control sets. In this example, Current points to ControlSet001.",{hint:"Control-set selector",refs:["control"]});
example("current","select","Current","REG_DWORD",1,"This sample selects ControlSet001. In an offline SYSTEM hive, read Select\\Current to resolve the numbered control set for the captured state.",{links:[["control1","Selected control set"],["currentcontrol","Live alias"]],refs:["control","types"]});
example("default-control","select","Default","REG_DWORD",1,"The default control-set number stored by the selector in this example.",{refs:["control","types"]});
branch("control1","system","ControlSet001","A numbered control set in the SYSTEM hive. In this example it is selected by the value Current.",{hint:"Numbered control set",mapKind:"Branch",links:[["current","Selector value"]],refs:["control"]});
entry("currentcontrol","system","alias","CurrentControlSet","A live path for the selected control set. In the offline example, Select\\Current resolves to ControlSet001.",{hint:"Live selected view",links:[["current","Read the selector"],["control1","Example backing branch"]],refs:["control"]});
branch("services","control1","Services","The selected control set's service and driver configuration. A service registration records configuration and can be compared with separate evidence of runtime activity.",{hint:"Services and drivers",refs:["windows","control"]});
branch("example-service","services","SampleService","A fictional service record for practicing typed Registry values.",{refs:["types"]});
example("service-image","example-service","ImagePath","REG_EXPAND_SZ","%SystemRoot%\\System32\\sample-service.exe","An expandable string. Keep the stored text and use a known target environment when showing an expanded path.",{refs:["types"]});
example("service-start","example-service","Start","REG_DWORD",3,"A sample numeric service start configuration. Treat the value as configuration for the captured state.",{refs:["types","control"]});
branch("control-settings","control1","Control","Control settings within the selected control set.",{refs:["windows","control"]});
branch("session","control-settings","Session Manager","A branch for Session Manager configuration and compatibility data.",{refs:["windows"]});
branch("shim","session","AppCompatCache","The AppCompatCache artifact is also known as Shimcache. Its format and interpretation depend on the operating-system version.",{hint:"Shimcache",caution:"Treat a decoded record as compatibility data. Correlate with separately observed execution evidence.",refs:["windows","shim"]});
branch("enum","control1","Enum","Enumeration data for device instances, with branches for different device types.",{refs:["windows"]});
branch("usb","enum","USBSTOR","A device-instance landmark for USB storage. Correlate identifiers with other device records and acquisition context before constructing a timeline.",{hint:"USB storage history",refs:["windows"]});
branch("accounts","sam","Domains","The account-domain branch begins the path to local account records.",{refs:["windows"]});
branch("accountdomain","accounts","Account","The local account domain in this reference layout.",{refs:["windows"]});
branch("localusers","accountdomain","Users","Local account records keyed by local relative identifier. Recover user context from the correct machine and hive.",{refs:["windows","access"]});
branch("policy","security","Policy","A landmark for local security policy. Access depends on permissions and the acquisition context.",{refs:["access","hives"]});
branch("defaultsoftware","default","Software","Example settings territory for the system default context.",{refs:["roots"]});

branch("ms","software","Microsoft","System and application settings written by Microsoft components.",{refs:["windows"]});
branch("windowsnt","ms","Windows NT","A parent branch for Windows version configuration.",{refs:["windows"]});
branch("version","windowsnt","CurrentVersion","The Windows version landmark in SOFTWARE. Read build and display-version fields from this branch when available.",{hint:"Windows version",refs:["windows"]});
example("build","version","CurrentBuild","REG_SZ","26100","The sample build is stored as a string. Inspect its UTF-16LE encoding and trailing terminator.",{refs:["types","windows"]});
example("displayversion","version","DisplayVersion","REG_SZ","24H2","A sample display-version string.",{refs:["types","windows"]});
branch("win","ms","Windows","Windows component configuration.",{refs:["windows"]});
branch("winver","win","CurrentVersion","Machine-wide program registration and startup landmarks.",{refs:["windows","redirect"]});
branch("uninstall","winver","Uninstall","Installed-program registration lookup territory. Also check the applicable architecture and user views.",{hint:"Installed software",refs:["windows","redirect"]});
branch("machinerun","winver","Run","A machine startup configuration landmark. Compare a configured entry with independent runtime evidence.",{hint:"Machine startup",refs:["windows"]});
branch("classes","software","Classes","Machine component of the HKCR merged classes view.",{links:[["hkcr","Merged class view"],["usrclass","User classes"]],refs:["classes"]});
branch("wow","software","WOW6432Node","A physical-layout landmark for redirected x86 settings on applicable Windows configurations. Use the documented logical view and target architecture when comparing entries.",{hint:"Architecture-specific view",refs:["redirect"]});

branch("usersoftware","profile","Software","Per-user application and shell settings.",{refs:["hives","windows"]});
branch("userms","usersoftware","Microsoft","User settings for Microsoft applications and Windows components.",{refs:["windows"]});
branch("userwin","userms","Windows","Windows settings in a user profile.",{refs:["windows"]});
branch("userver","userwin","CurrentVersion","Per-user shell and startup settings.",{refs:["windows"]});
branch("explorer","userver","Explorer","File Explorer and shell activity landmarks. The meaning of each record depends on its artifact.",{refs:["windows"]});
branch("assist","explorer","UserAssist","Explorer user-interaction records. Decode the entry name and payload using the layout appropriate to the target version.",{hint:"Explorer activity",caution:"Interpret run count, focus duration, and last-run data using the target format. Other execution mechanisms can fall outside this artifact.",refs:["assist","windows"]});
branch("recent","explorer","RecentDocs","Per-user recent-document records. Record a timestamp according to the specific field and its context.",{hint:"Recent documents",refs:["windows"]});
branch("comdlg","explorer","ComDlg32","Open/Save dialog artifact family.",{refs:["windows"]});
branch("opensave","comdlg","OpenSavePidlMRU","Dialog MRU data can provide a path or identifier to cross-check with file system evidence.",{hint:"Open and save dialogs",refs:["windows"]});
branch("userrun","userver","Run","User startup configuration. An entry captures configuration at acquisition time.",{hint:"User startup",refs:["windows"]});
branch("localsettings","usrclass","Local Settings","A source of per-user shell configuration.",{refs:["windows"]});
branch("classsoftware","localsettings","Software","The path to shell settings in this hive.",{refs:["windows"]});
branch("classms","classsoftware","Microsoft","Continue toward the Windows shell branch.",{refs:["windows"]});
branch("classwindows","classms","Windows","Windows shell data beneath per-user Local Settings.",{refs:["windows"]});
branch("classshell","classwindows","Shell","Shell folder view records.",{refs:["windows"]});
branch("bagmru","classshell","BagMRU","ShellBags hierarchy and folder identity data. Correlate the decoded folder path with source and target context.",{hint:"ShellBags hierarchy",caution:"Treat resolved folder and view records as profile context. Correlate them with the file system or other activity sources to date a specific action.",refs:["shellbags","windows"]});
branch("bags","classshell","Bags","ShellBags view configuration records.",{hint:"ShellBags view data",refs:["shellbags","windows"]});

entry("amcache","compat","hive","Amcache.hve","Application compatibility and inventory artifact. It records software, files and drivers through schema-dependent paths.",{hint:"Programs, files and drivers",path:"Amcache.hve",file:"%SystemRoot%\\AppCompat\\Programs\\Amcache.hve",caution:"Use an inventory record as evidence that Windows recorded a file or program. Corroborate execution with other evidence where available.",refs:["amcache","ampaper","amparser"]});
branch("amroot","amcache","Root","Inspect the format actually present in the hive. Newer inventory keys and records from an older installation can coexist in upgraded hives.",{mapKind:"Branch",links:[["amdb","Related SQLite sources"]],refs:["amparser","ampaper"]});
branch("aminvapps","amroot","InventoryApplication","Application-level inventory. Match ProgramId with file records where both sides provide it.",{hint:"Application records",refs:["amcache","ampaper","amparser"]});
branch("amapp-record","aminvapps","Example Photo Editor","An illustrative application record. Its sample identifier matches the file example.",{refs:["amcache","amparser"]});
example("amapp-id","amapp-record","ProgramId","REG_SZ","example-photo-editor-id","Synthetic program identifier used to show the inventory join.",{links:[["amrecord","Matching file record"]],refs:["amcache","amparser"]});
branch("amfile","amroot","InventoryApplicationFile","File-level inventory can provide path, hash-related identifiers, program association, metadata and several kinds of timestamps.",{hint:"File records",caution:"Key last-write, PE link time and file modification time describe different events.",refs:["amcache","ampaper","hash"]});
branch("amrecord","amfile","example-editor.exe","An illustrative file record. Sample fields demonstrate the decoded Registry values and the cross-link to an application.",{links:[["amapp-record","Matching application"]],refs:["amcache","ampaper","hash"]});
example("ampath","amrecord","LowerCaseLongPath","REG_SZ","c:\\program files\\example editor\\example-editor.exe","The stored file path in this sample record.",{refs:["amcache","ampaper"]});
example("amfileid","amrecord","FileId","REG_SZ","000000112233445566778899aabbccddeeff00112233","A synthetic identifier. Preserve the original FileId and any derived digest. For applicable formats, the hash of a large file can cover only its first 30 MiB.",{refs:["amcache","hash"]});
example("amprogramid","amrecord","ProgramId","REG_SZ","example-photo-editor-id","Join on ProgramId when both the file and program records contain it.",{links:[["amapp-record","Program inventory record"]],refs:["amcache","amparser"]});
example("amsize","amrecord","Size","REG_QWORD","524288","The illustrative number is stored as a little-endian 64-bit value. Inspect the declared type in the actual hive.",{refs:["types","amcache"]});
branch("amdriver","amroot","InventoryDriverBinary","A driver inventory branch where the detected format exposes it. Compare records with acquired driver files and service configuration.",{hint:"Driver inventory",links:[["services","Service configuration"]],refs:["amdriver","amparser"]});
branch("amlegacyfile","amroot","File","Legacy per-file Amcache records grouped by volume and file entry. Legacy numbered fields require format-specific interpretation.",{hint:"Legacy file records",refs:["amparser","ampaper"]});
branch("amlegacyprograms","amroot","Programs","Legacy program inventory and its link to legacy file records.",{hint:"Legacy program records",refs:["amparser","ampaper"]});
entry("amdb","compat","group","Inventory databases","Certain newer Windows builds store related inventory in SQLite Inventory*.db files in the same directory. Inspect the file format actually acquired.",{hint:"Version-specific SQLite sources",path:"%SystemRoot%\\AppCompat\\Programs\\Inventory*.db",links:[["amcache","Registry hive source"]],refs:["amparser"]});

const guides = [
  {id:"organization",title:"How the Registry is organized",text:[
    "The Windows Registry has a logical hierarchy of named keys. A key can contain subkeys and named values. Use the Atlas to move between the namespace, the files that supply it, and the bytes used to encode a record.",
    "HKEY_LOCAL_MACHINE leads to system-wide configuration. HKEY_USERS provides loaded user contexts. A user's NTUSER.DAT and, where applicable, UsrClass.dat contribute data for that profile.",
    "HKEY_CLASSES_ROOT merges class registrations from machine and user locations. HKEY_CURRENT_USER and HKEY_CURRENT_CONFIG expose contextual views. The map labels those views and links to the available sources."
  ],links:["machine","users","live","hkcr"],refs:["hives","structure","roots","classes"]},
  {id:"types",title:"Value types and encodings",text:["Start with the value's declared type and byte count. Keep the raw bytes beside the decoded interpretation, especially when comparing reports produced by different tools."],rows:[
    ["REG_SZ","Text. Read the provided length and check termination."],
    ["REG_EXPAND_SZ","Text containing expandable environment references. Preserve its stored form."],
    ["REG_MULTI_SZ","A sequence of strings, separated by NUL characters and ending at an empty entry."],
    ["REG_DWORD","A 32-bit integer. The usual form is little-endian."],
    ["REG_QWORD","A 64-bit little-endian integer. Keep its full numeric precision."],
    ["REG_BINARY","Opaque bytes. Decode according to the artifact's documented format."]
  ],links:["current","build","service-image","amsize"],refs:["types","format"]},
  {id:"views",title:"Aliases, permissions and WOW64",text:[
    "The same familiar path can depend on the current user, Registry view, or system state. Track the typed path and the source hive independently when following a link.",
    "On applicable 64-bit systems, the WOW64 Registry redirector gives callers different logical views of certain keys. Other keys are shared. Registry virtualization has separate compatibility rules for certain requests.",
    "Access to each key depends on its security descriptor and requested access. An inaccessible path and an absent path are different observations."
  ],links:["hkcu","hkcr","currentcontrol","wow"],refs:["roots","redirect","virtual","access"]},
  {id:"cells",title:"From a hive to bytes",text:[
    "A REGF hive file contains a base block and hive bins. Bins contain cells, including named key records (nk), value records (vk), and data cells. Some short values store their payload inline in the value record.",
    "Start from the hive and its root cell, follow subkey and value-list references, then identify the record and payload. Label file-relative offsets and hive-relative references with the address space each uses.",
    "The Atlas shows demonstrative value payloads. An acquired hive can later attach acquisition provenance, exact on-disk offsets and transaction-log replay status to the same location."
  ],links:["system","select","current","ampath"],refs:["format","types","hives"]},
  {id:"artifacts",title:"Forensic landmarks",text:[
    "SYSTEM covers control sets, service configuration, compatibility data and enumerated devices. SOFTWARE provides machine application and Windows version context.",
    "Use NTUSER.DAT and UsrClass.dat for user-scoped artifacts. The map includes UserAssist, RecentDocs, dialog MRUs and ShellBags, with links to their storage locations.",
    "Keep key last-write times separate from timestamps decoded inside a value. Preserve the source hive and selected control set. Cross-check an interpretation using independent records where possible."
  ],links:["usb","shim","assist","recent","bagmru","amcache"],refs:["windows","format","amcache"]},
  {id:"amcache-guide",title:"Amcache inventory",text:[
    "Look under %SystemRoot%\\AppCompat\\Programs for Amcache.hve and related files. Read the schema that is present. A hive can contain legacy File and Programs branches, InventoryApplication and InventoryApplicationFile branches, and additional inventories. Certain builds store related inventory in SQLite companion files.",
    "Follow ProgramId to connect file and application records where both are populated. Compare the original FileId, normalized digest, path, size and product metadata. In applicable formats, larger files can have a hash of only the first 31,457,280 bytes.",
    "Use timestamps under their original meanings, such as a key last-write or PE link timestamp. An inventory entry supports a file or software identification. For an execution claim, look for corroboration such as a relevant process creation event or Prefetch evidence."
  ],links:["amcache","amfile","amrecord","amdriver","amlegacyfile","amdb"],refs:["amcache","ampaper","amparser","hash"]},
  {id:"practice-guide",title:"Querying and changing values",text:[
    "Start with the isolated browser exercise. Create or set a value, query its type and bytes, export the example, remove it and reset the session.",
    "A text .reg export describes keys and values for import. A binary hive save is a different representation. Use disposable Windows VM data when trying the command-line exercises and keep forensic acquisitions read-only."
  ],practice:true,refs:["reg","save","export","types"]}
];

const walkthrough = [
  {id:"machine",title:"Start with the machine",text:"Machine territory contains system-wide settings. SYSTEM is the region for the control-set example."},
  {id:"system",title:"Enter the SYSTEM hive",text:"The inspector shows its live path and backing file. Select holds the control-set numbers."},
  {id:"select",title:"Open the Select key",text:"Values appear inside this key. Current is the typed value we need to interpret."},
  {id:"current",title:"Read Current as a number",text:"The example is a REG_DWORD of 1. Compare the decoded value with the selected stored branch."},
  {id:"current",bytes:true,title:"Read the same value as bytes",text:"These four bytes are the little-endian encoding of 1. The offset column starts at the beginning of this example value."},
  {id:"control1",title:"Follow the relationship",text:"The sample selector points here. Find the connected Select value in the inspector to go back."}
];
