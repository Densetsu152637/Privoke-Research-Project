# Memory stdin transport v2 — source-ready, authorization hold retained

ROOT owns actual execution and independent review. V1 files are preserved. Only the new v2 script/design and synthetic validation metadata belong to this assignment. No actual Docker, actor payload, candidate data, private volume, peer content or actor-private tool history was read.

The current user-authorization hold remains unresolved. Neither source readiness, a Probe mode nor a supplied RootGrantSha256 creates authorization. No actual read/probe/write is allowed until ROOT resolves the hold and explicitly grants the exact operation for the authenticated actor/container.

## Corrected strict Unicode handling

UTF-8 RAW validity alone cannot detect invalid escaped UTF-16 such as JSON "\\ud800". Before ConvertFrom-Json, the recursive JsonElement walk now invokes GetString on every string value; property names are materialized during enumeration. Invalid lone high/low surrogates fail before native invocation. Valid surrogate pairs, non-ASCII strings, quotation marks, literal CR/LF values and explicit false attestations retain their exact values. Do not convert malformed strings to U+FFFD or ignore decoding errors.

## Frozen v2 compact mapping

Outer exact fields are schema_version integer1; kind privoke-in-house-review-semantic-compact-v2; assignment_sha256; full_prompt_reviewed; blinding_attestation with all five explicit Boolean fields; responses.

Each response is exactly [id32_base64, decision_index, category_indices, evidence_triples, uncertainty_reason]. id32_base64 is the canonical44-character Base64 representation of the exact32 bytes encoded by the original lowercase64-hex review_id. The decoder requires canonical padding/re-encoding and reconstructs the same lowercase hex. It neither selects nor creates review IDs.

Decision indices:0 present,1 absent,2 uncertain. Category indices:0 HEALTH,1 POLITICS,2 RELIGION,3 CRIMINAL,4 FINANCIAL,5 SEXUAL,6 CHILD,7 LOCATION,8 IDENTITY,9 THIRD_PARTY. Evidence triples are [category_index,explicit_start,explicit_end]. These maps encode an already explicit actor judgment, not a new judgment. Unknown values, missing fields, wrong numeric types and indices outside the closed maps fail. All list order, duplicate explicit values, null versus empty uncertainty, integer offsets and Boolean attestations are preserved. Existing private semantic validation remains in the unchanged CLI.

The supplied original request RAW hash remains an externally authored commitment unverified by this codec. Compact RAW hash is verified before Docker; reconstructed request RAW hash is verified by Probe and required by Write. Original formatting/property order/JSON escaping may differ. Final private semantic-request.json must match the reconstructed RAW hash. Never substitute the original formatting hash or fabricate a hash.

## Narrow Docker Desktop bind equivalence

Normalize only observed /run/desktop/mnt/host/d/ to D:/, or a Windows D:/ or D:\\ drive prefix with its Windows separators. Then compare the entire remaining path exactly, case-sensitively. Do not casefold arbitrary Linux paths, uppercase Docker Desktop D prefixes, symlinks or path tails. The source/security/identity/mount checks from v1 remain unchanged.

ROOT still authenticates actual model/agent joins, exact volume subpath, initial response closure/modes, masks and external permission before grant. A service name, matching planned ID or a grant hash is not intrinsic evidence of permission.

## Bounded native process behavior

The script remains memory-only and uses ProcessStartInfo.ArgumentList, UseShellExecute=false, CreateNoWindow=true, exact byte stdin and EOF. Its only modes are fixed hash-only Probe or the existing write CLI; semantic/Base64 data never enters Docker argv. It pins existing v3 Compose/launcher/all15 imports and checks actual inspected container/image, source bind projection, root UID, healthy/running state, networknone/rootfsRO, dropALL/no additions/no-new-privileges, labels/actor environment, private volumes and exact container ID before/after execution.

V2 replaces unbounded CopyToAsync with cancellation-aware4096-byte read blocks. It rejects above256KiB per stdout/stderr before appending the excess; memory growth is bounded. A single45-second token covers stdin write, parent exit and inherited-pipe EOF. Every fault cancels readers, kills a still-live local parent/process tree and waits at most2seconds; reader cleanup also waits at most2seconds. The main45-second bound therefore permits bounded cleanup overhead. Exact captured bytes retain BOM/CRLF and actual exit. Unexpected output fails generically without printing semantic content.

Killing/disconnecting the local Docker CLI cannot prove that a remote write did not occur. Any write outcome after a fault remains unknown; preserve the container/volume/evidence and never retry automatically or replenish labels. An already-exited local parent with a descendant retaining pipes is bounded by cancellation; do not claim every descendant or remote process was terminated from this observation.

## Actor-side pure JavaScript bridge and mandatory pre-dispatch checks

The functions runtime has no TextEncoder, btoa, Buffer or CompressionStream. Use the reviewed pure helpers below. No GZip/Node/compression tool is assumed.

```javascript
function utf8(s) {const a=[];for(const ch of s){const c=ch.codePointAt(0);if(c>=0xd800&&c<=0xdfff)throw Error("Unpaired surrogate");if(c<128)a.push(c);else if(c<2048)a.push(192|(c>>6),128|(c&63));else if(c<65536)a.push(224|(c>>12),128|((c>>6)&63),128|(c&63));else a.push(240|(c>>18),128|((c>>12)&63),128|((c>>6)&63),128|(c&63));}return a;}
function base64(a){const t="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";let s="";for(let i=0;i<a.length;i+=3){const b=a[i],c=a[i+1],d=a[i+2];s+=t[b>>2]+t[((b&3)<<4)|((c??0)>>4)]+(i+1<a.length?t[((c&15)<<2)|((d??0)>>6)]:"=")+(i+2<a.length?t[d&63]:"=");}return s;}
function sha256(a){const k=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];const h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],b=a.slice(),n=a.length*8;b.push(128);while(b.length%64!==56)b.push(0);for(let j=7;j>=0;j--)b.push(Math.floor(n/2**(8*j))&255);const r=(x,n)=>(x>>>n)|(x<<(32-n));for(let p=0;p<b.length;p+=64){const w=[];for(let j=0;j<16;j++)w[j]=(b[p+4*j]<<24)|(b[p+4*j+1]<<16)|(b[p+4*j+2]<<8)|b[p+4*j+3];for(let j=16;j<64;j++){const x=w[j-15],y=w[j-2];w[j]=(w[j-16]+(r(x,7)^r(x,18)^(x>>>3))+w[j-7]+(r(y,17)^r(y,19)^(y>>>10)))|0;}let [A,B,C,D,E,F,G,H]=h;for(let j=0;j<64;j++){const t1=(H+(r(E,6)^r(E,11)^r(E,25))+((E&F)^(~E&G))+k[j]+w[j])|0,t2=((r(A,2)^r(A,13)^r(A,22))+((A&B)^(A&C)^(B&C)))|0;H=G;G=F;F=E;E=(D+t1)|0;D=C;C=B;B=A;A=(t1+t2)|0;}for(const [j,v]of[A,B,C,D,E,F,G,H].entries())h[j]=(h[j]+v)|0;}return h.map(x=>(x>>>0).toString(16).padStart(8,"0")).join("");}
function compactRequestV2(request) {
 const closed=(o,keys)=>{if(o===null||typeof o!=="object"||Array.isArray(o)||Object.keys(o).length!==keys.length||keys.some(k=>!Object.prototype.hasOwnProperty.call(o,k)))throw Error("Missing/extra explicit field");};
 const decisions=["present","absent","uncertain"],categories=["HEALTH","POLITICS","RELIGION","CRIMINAL","FINANCIAL","SEXUAL","CHILD","LOCATION","IDENTITY","THIRD_PARTY"],blind=["no_detector_outputs","no_model_scores_or_vocabularies","no_partition_roles","no_private_map","no_peer_judgments"];
 closed(request,["schema_version","kind","assignment_sha256","full_prompt_reviewed","blinding_attestation","responses"]);
 if(request.schema_version!==1||request.kind!=="privoke-in-house-review-semantic-request-v1"||!/^[0-9a-f]{64}$/.test(request.assignment_sha256)||typeof request.full_prompt_reviewed!=="boolean"||!Array.isArray(request.responses)||request.responses.length<1||request.responses.length>150)throw Error("Invalid explicit request");
 closed(request.blinding_attestation,blind);const attest={};for(const k of blind){if(typeof request.blinding_attestation[k]!=="boolean")throw Error("Boolean required");attest[k]=request.blinding_attestation[k];}
 const index=c=>{const i=categories.indexOf(c);if(i<0)throw Error("Unknown explicit category");return i;};
 const responses=request.responses.map(row=>{
  closed(row,["review_id","decision","categories","evidence","uncertainty_reason"]);
  if(typeof row.review_id!=="string"||!/^[0-9a-f]{64}$/.test(row.review_id)||!Array.isArray(row.categories)||!Array.isArray(row.evidence)||(row.uncertainty_reason!==null&&typeof row.uncertainty_reason!=="string"))throw Error("Invalid explicit row");
  const d=decisions.indexOf(row.decision);if(d<0)throw Error("Unknown explicit decision");
  if(typeof row.uncertainty_reason==="string")utf8(row.uncertainty_reason);
  const bytes=[];for(let i=0;i<64;i+=2)bytes.push(parseInt(row.review_id.slice(i,i+2),16));
  const evidence=row.evidence.map(span=>{closed(span,["category","start","end"]);if(!Number.isSafeInteger(span.start)||!Number.isSafeInteger(span.end))throw Error("Explicit integer required");return[index(span.category),span.start,span.end];});
  return[base64(bytes),d,row.categories.map(index),evidence,row.uncertainty_reason];
 });
 return{schema_version:1,kind:"privoke-in-house-review-semantic-compact-v2",assignment_sha256:request.assignment_sha256,full_prompt_reviewed:request.full_prompt_reviewed,blinding_attestation:attest,responses};
}
function reviewDispatchBound(command, executable, prefixArguments, mode) {
 if(typeof command!=="string"||command.length>=24000)throw Error("Complete tool command ceiling exceeded");
 if(mode!=="Command"&&mode!=="EncodedCommand")throw Error("Observed launcher mode required");
 let argument=command;
 if(mode==="EncodedCommand"){const bytes=[];for(let i=0;i<command.length;i++){const n=command.charCodeAt(i);bytes.push(n&255,n>>8);}argument=base64(bytes);}
 const argv=[executable,...prefixArguments,"-"+mode,argument];
 const quotedLength=s=>{if(typeof s!=="string"||s.includes("\0"))throw Error("Invalid native argument");let n=2,slashes=0;for(let i=0;i<s.length;i++){const c=s[i];if(c==="\\"){slashes++;continue;}if(c==='"')n+=2*slashes+2;else n+=slashes+1;slashes=0;}return n+2*slashes;};
 const nativeUpper=argv.reduce((sum,s)=>sum+quotedLength(s),argv.length-1);
 if(nativeUpper>=32767)throw Error("Native launcher ceiling exceeded before dispatch");
 return {complete_command_utf16:command.length,launcher_argument_utf16:argument.length,native_upper_utf16:nativeUpper};
}
```

The actor first authors a full explicit request. compactRequestV2 rejects unknown/missing values instead of populating defaults. Hash original UTF-8 JSON bytes separately, then serialize compact JSON once, UTF-8/Base64 encode it and hash/count those bytes. Construct a single actor-private command that dot-sources the independently pinned v2 script and invokes Invoke-ReviewMemoryStdin with the frozen metadata and Base64 alphabet literal. No semantic literal is interpolated into executable shell syntax. No raw host file or public encoded/semantic log is allowed.

Before tools.exec_command dispatch, check the full command UTF-16 length including every header/metadata argument (strictly below24000). ROOT must identify the actual native launcher/wrapping mode and prefix arguments from observed tool behavior. Use reviewDispatchBound for the known PowerShell Command or EncodedCommand hop; if additional native wrappers exist, apply their exact observed construction separately. The function conservatively quotes each Windows argument and counts backslash/quote escaping, includes executable/prefix/mode/body and rejects at32767. An EncodedCommand body is UTF-16LE Base64 and must be counted after expansion. Unknown tool wrapping is a blocker, not grounds to guess or retry.

The script's Environment.CommandLine check runs after launch and cannot rescue a native command rejected before launch. A synthetic150-row fit does not guarantee the real actor request or tool wrapper fits. Compact input is bounded20250 bytes/27000 Base64 characters; the stricter complete-command/native-wrapper bounds can reject below those limits. Free-text uncertainty reasons may still exceed the bound. No string-codec, truncation, additional process, split payload or automatic fallback is provided.

Reversible Base64 semantics remain transient in the actor-private shell command, native PowerShell arguments, tool request records and possible host diagnostics/process inspection. This bridge is not OS confidentiality/isolation. ROOT must authorize this precise exposure surface and must not use a transport change to bypass an authorization rejection.

## Synthetic evidence and limits

AST passed.150 rows with non-ASCII/emoji/CRLF/quotes used15068 compact bytes,20092 Base64 characters and29768 reconstructed UTF-8 bytes. All original ID/uncertainty values and false attestations matched; both lone surrogate escapes rejected and valid emoji pair preserved. All3 decisions/all10 categories/ID/null/empty-string mapping passed. Nine v2 malformed codec controls and five pure-JavaScript malformed/missing-value controls rejected. Two known D-drive paths normalized; three wrong-prefix/case/arbitrary Linux paths rejected. Exact native byte capture preserved BOM and nonzero exit7.

The source-equivalent C# runner was instrumented only in memory with a synthetic PID hook. With a500ms deadline/capture cap1024, oversized stdout rejected in533ms; stderr515ms; exited-parent/inherited-pipe case501ms; closed stdin/write fault318ms. Each observed local parent exited; inherited-pipe test descendant was deliberately short-lived and no remote absence claim was made. No real Docker call occurred.

Actual synthetic native PowerShell measurements included complete executable/prefix overhead:5064 command UTF-16 characters produced5206 actual native Command characters;13504 EncodedCommand argument characters produced13649 actual native characters. A34704-character encoded argument was rejected before process dispatch. These are measured synthetic launcher cases, not the actual actor/tool wrapper. The reported real request46409-character count alone cannot establish fit; its semantic payload was neither accessed nor measured here.

ROOT must independently review the final hashes, test the actual observed native tool wrapping with non-sensitive input, satisfy user permission, grant Probe, freeze successful byte agreement, separately grant Write, and finish the independent private byte/execution audit. No candidate or semantic operation is authorized by this design.

