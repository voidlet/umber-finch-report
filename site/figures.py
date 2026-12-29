"""Native HTML figures for the report. No graphics or network dependencies."""
from html import escape as e

def card(title,body,metric='',tone=''):
 return f'<div class="dnode {tone}"><div class="node-head"><strong>{title}</strong>{f"<span class=metric>{metric}</span>" if metric else ""}</div><div class="node-body">{body}</div></div>'
def step_flow(items, labels=None):
 # Each badge shares a grid row with its card; incoming transitions get a row
 # of their own so wrapped transition text never changes the badge alignment.
 rows=[]
 for i,item in enumerate(items):
  transition=f'<span class="step-link" aria-hidden="true"></span><p class="step-transition">{e(labels[i-1])}</p>' if labels and i else ''
  cls=' class="has-transition"' if transition else ''
  rows.append(f'<li{cls}>{transition}<div class="step-marker"><span class="step-index" aria-hidden="true">{i+1:02d}</span></div><div class="step-content">{card(*item)}</div></li>')
 return '<ol class="step-flow">'+''.join(rows)+'</ol>'
def inline_steps(items):
 return '<ol class="inline-steps">'+''.join(f'<li>{x}</li>' for x in items)+'</ol>'
def chain(items):
 return step_flow(items)
def tpm_step(title,body):
 return (title,body,'','wasm')
def panel(title,body):return f'<div class="dpanel"><h4>{title}</h4>{body}</div>'
def grid(items,cls=''):return f'<div class="diagram-grid {cls}">'+''.join(items)+'</div>'
def table(headers,rows):
 return '<div class="diagram-table"><table><thead><tr>'+''.join(f'<th>{x}</th>' for x in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join(f'<td>{x}</td>' for x in row)+'</tr>' for row in rows)+'</tbody></table></div>'
def details(title,body,opened=False):return f'<details class="diagram-detail" {"open" if opened else ""}><summary>{title}</summary><div>{body}</div></details>'
def c(x):return f'<code>{e(x)}</code>'
def fig(n,title,subtitle,content,caption):
 sub=f'<p class="fig-sub">{subtitle}</p>' if subtitle else ''
 cap=f'<figcaption>{caption}</figcaption>' if caption else ''
 return f'<figure class="diagram" id="figure-{n:02d}"><div class="fig-head"><span>FIG. {n:02d}</span><a href="#figure-{n:02d}" aria-label="Link to figure {n}">#</a></div><h3>{title}</h3>{sub}<div class="fig-body">{content}</div>{cap}</figure>' 

def inspect_attr(i,name,location,size,desc):
 return f'data-inspect-key="{i}" data-name="{e(name,quote=True)}" data-range="{e(location,quote=True)}" data-size="{size:,} B" data-description="{e(desc,quote=True)}" aria-pressed="false" aria-label="{e(name+": "+location,quote=True)}"'
def inspector(name,location,size,desc):
 return f'<div class="inspect-detail" aria-live="polite"><div><strong data-inspect-name>{e(name)}</strong><span data-inspect-description>{e(desc)}</span></div><div class="inspect-values"><code data-inspect-range>{e(location)}</code><small data-inspect-size>{size:,} B</small></div></div>'
def figure(n):
 if n==1:
  rows=[
   ('Claude Desktop','Electron worker / native binding','HOST','host'),
   ('Encrypted container',c('umber-finch.bin')+' / AES-256-GCM','255,597 B','host'),
   ('Descriptor + WebAssembly','814 B JSON descriptor / 61,712 B module','140 functions','wasm'),
   ('Outer WASM',c('KS')+' / '+c('Ef')+' / '+c('el')+' / 5 exports','3 imports','wasm'),
   ('Inner bytecode VM','Unpacked memory / 1,398 strings / 78 valid opcode encodings','680 functions','inner'),
   ('Report envelope','1,692 B JSON / 65 B seal / 16 B IV / 16 B MAC','8,291 B','output')]
  labels=['Worker decrypts using server grant','Authenticated block 1','Instantiate descriptor ABI','xp() returns 0, then 444984','assembleReportEnvelope']
  flow=step_flow(rows,labels)
  meta=panel('Boundary crossings',table(['Operation','Result'],[[c('grant[0:32]'),'AES-256-GCM key'],[c('xp() twice'),'0, then 444984'],[c('vl(handle, 0)'),'Kind-5 closure / entry function'],['Six arguments','Field IDs, challenge, r0, key material, cryptoCtx, probeCtx'],[c('report[0:2] || a() || report[2:]'),'Wire formatting']]))
  return fig(n,'From desktop to report','20.3155.1',grid([flow,meta],'architecture'),'')
 if n==2:
  regs=[('String pool',13976,46871,'1,398 strings; position-masked','inner'),('Function records',46871,84704,'680 records; four-byte headers + bytecode','inner'),('Stage-1 scratch',84752,157008,'Unpack intermediate stream','wasm'),('Pointer table',157008,165324,'1,398 + 680 + sentinel','wasm'),('VM stack',214880,280416,'Operand stack','host'),('Globals',415640,415640+339*8,'339 × i64; references g[0..335]','host'),('Heap / root closure',444984,445032,'Kind-5 closure; bump heap begins at 445032','output')]
  scale='<div class="mem-scale"><span>0</span><span>128 KiB</span><span>256 KiB</span><span>384 KiB</span><span>512 KiB</span></div>'
  def attrs(i,reg):
   label,a,b,body,tone=reg
   return inspect_attr(i,label,f"{a:,}..{b:,}",b-a,body)
  mem='<div class="mem-track">'+''.join(f'<button type="button" class="mem-chunk {reg[4]}" style="left:{reg[1]/524288*100:.5f}%;width:{max(0.25,(reg[2]-reg[1])/524288*100):.5f}%" {attrs(i,reg)}></button>' for i,reg in enumerate(regs))+'</div>'
  rows=''.join(f'<button type="button" class="mem-row" {attrs(i,reg)}><span class="region-dot {reg[4]}"></span><span><strong>{reg[0]}</strong><small>{reg[3]}</small></span><code>{reg[1]:,}..{reg[2]:,}</code></button>' for i,reg in enumerate(regs))
  first=regs[0]
  interactive='<div data-inspect-group>'+scale+mem+inspector(first[0],f"{first[1]:,}..{first[2]:,}",first[2]-first[1],first[3])+'<div class="mem-rows">'+rows+'</div></div>'
  return fig(n,'Linear memory after unpack','2,031,616 bytes (31 WASM pages). First 512 KiB shown; range ends are exclusive.',interactive+panel('Function records',c('pointer[1398+f] to pointer[1398+f+1]')+'<p>Each pointer is a little-endian u32 offset. Frame size: '+c('32 + 8 × (numSlots + reserve)')+'</p>'),'')
 if n==3:
  tags=[('0xFFF9','T_UNDEFINED'),('0xFFFA','T_NULL'),('0xFFFB','T_OBJECT'),('0xFFFC','T_LONG'),('0xFFFD','T_HOST'),('0xFFFE','T_STRING'),('0xFFFF','T_BOOL')]
  fields=[('+0','kind'),('+4','prototype'),('+8','props pointer'),('+12','count'),('+16','capacity'),('+20','host ref'),('+24','callable / global'),('+28','kind data')]
  bits='<div class="byte-grid four">'+''.join(f'<div class="byte {"output" if i==3 else "wasm"}"><small>{r}</small><strong>{v}</strong></div>' for i,(r,v) in enumerate([('bits 0–15','payload low'),('16–31','payload'),('32–47','payload'),('48–63','tag')]))+'</div>'
  obj='<div class="byte-grid four">'+''.join(f'<div class="byte {"output" if i==7 else "inner"}"><small>{a}</small><strong>{b}</strong></div>' for i,(a,b) in enumerate(fields))+'</div>'
  return fig(n,'Tagged values and object headers','',panel('Value word / 64 bits',bits+'<p>Below '+c('0xFFF9000000000000')+' the word is a raw IEEE-754 double.</p>'+table(['Tag','Representation'],tags))+panel('Object / at least 48 bytes',obj+'<p>Observed kinds: bytes (1), Map (2), object (3), Array (4), closure (5), promise (6), regex (7), Error (8), Set (9), String prototype (10).</p>'+details('Closure-specific fields',table(['Offset','Meaning'],[['+28','Function index or native table slot'],['+32','Environment pointer'],['+36','Builtin flag']]),True)),'')
 if n==4:
  data=[('Firmware & machine identity',[('9717e2b2','tpmEkIdHash'),('28ffb772','systemIdHash'),('f9fca09c','smbiosIdHash'),('71c9a5ba','boardIdHash'),('de6219b6','userIdHash')]),('Virtualization, sandbox & debug',[('176f9a08','vmServiceKeysPresent'),('c8437475','vdiServiceKeysPresent'),('ed2379c8','wineDetected'),('2adc2418','kernelDebuggerEnabled'),('20e1e207','ntQueryInfo165Bit0')]),('Firmware, security & activation',[('68a9fb7f','isUefiFirmware'),('fd20a411','tpmDeviceInfoWord'),('4cb07c43','integrityPolicyState'),('1d7b5c00','defenderServiceState'),('d4d39952','tpmSrkIdHash'),('f6c061a4','slGenuineStatus')]),('Network, power, display & locale',[('99b70ae5','hasInterfaceWithMismatchedMac'),('08b4de53','waveOutDeviceCount'),('47bb2f76','displayModes'),('b2b07fcd','timeServiceSource'),('54c9f9a2','timezone'),('9137d05d','onBatteryPower')]),('Host-provided app context',[('8a2bba4f','given.d10'),('0bdefda7','given.d25'),('a1ed83e5','given.d28'),('1e336a91','given.d129'),('fc9abe1d','given.d176'),('5c7fe50c','given.d177'),('13b1c991','given.d225')])]
  groups=''.join('<div class="field-group"><h4>'+title+'</h4>'+''.join(f'<div class="field-row" data-field><code>{id}</code><span>{name}</span></div>' for id,name in vals)+'</div>' for title,vals in data)
  metrics=grid([card('Inner VM IDs','','185','inner'),card('Outer getters','','34','host'),card('given whitelist','','10','host')],'triple')
  return fig(n,'Field families','',metrics+'<label class="search-label" for="field-search">Search the examples</label><input id="field-search" type="search" placeholder="Filter by field name or ID" autocomplete="off"><div class="field-groups">'+groups+'</div><p id="field-empty" hidden>No matching examples.</p>'+panel('Other collector data','27 port rows / 10 agent rows / 146 tool rows / 143 distinct regex programs (147 call sites)'),'<a href="https://github.com/voidlet/umber-finch/blob/main/fields.tsv">View the complete field mapping</a>')
 if n==5:
  examples=['A|basic|ntdll|NtQueryInformationProcess|g,60,b0,65536,0','g|iphlpapi|GetIfTable2|b0|FreeMibTable|8|1352','c|1','E|XDG_SESSION_ID,XDG_SESSION_TYPE,...','f|time|0|0']
  rows=''.join('<div class="descriptor-row"><span class="descriptor-letter">'+e(x[0])+'</span><code>'+e(x)+'</code></div>' for x in examples)
  return fig(n,'Descriptor mini-language','75 calls to registerDescriptor across 68 source lines.', '<div class="byte-grid four"><div class="byte output"><small>0</small><strong>Type letter</strong></div><div class="byte inner"><small>1</small><strong>Operand</strong></div><div class="byte inner"><small>2</small><strong>Operand</strong></div><div class="byte"><small>…</small><strong>More operands</strong></div></div><div class="descriptor-list">'+rows+'</div>'+panel('Lifecycle',inline_steps([c('registerDescriptor (g_72)'),c('stored string'),c('probeCtx.ask(name, arg)')])+'<p>The inner program returns the descriptors unchanged; meanings are inferred from the consumers.</p>'),'')
 if n==6:
  slots=grid([card(x,'',str(v),'host') for x,v in [('OUT',288),('A',304),('C',672),('B',1096),('STAGE',1304)]],'five')
  stages=[
   ('Host','WASM','Instantiate with ok.KS, ok.Ef, ok.el',('send','receive','')),
   ('Host','WASM','xp() twice: 0, then 444984',('send','receive','')),
   ('Host','Inner VM','vl(handle, 0); returned entry closure runs',('send','relay','receive')),
   ('Inner VM','Host','Fill A/B; call KS(actionId, raw1, raw2)',('receive','relay','send')),
   ('Host','WASM','Handler writes OUT, returns status 0 or 1',('send','receive','')),
   ('Host','Inner VM','X_TRY (59) reenters via q',('send','relay','receive'))]
  def lane_row(i,stage):
   source,dest,body,states=stage
   cells=''.join(f'<span class="lane-cell {state or "idle"}">{ {"send":"CALL","relay":"VIA","receive":"RECV","":"–"}[state] }</span>' for state in states)
   return f'<div class="route-row"><span class="route-number">{i+1:02d}</span><div class="route-lanes" aria-label="{source} to {dest}">{cells}</div><div class="route-event"><small>{source} to {dest}</small><strong>{e(body)}</strong></div></div>'
  lane='<div class="route-chart"><div class="route-header"><span></span><div class="route-lanes"><span>Host</span><span>WASM</span><span>Inner VM</span></div><span>Operation</span></div>'+''.join(lane_row(i,x) for i,x in enumerate(stages))+'</div>'

  return fig(n,'Host boundary','',lane+panel('Descriptor scratch slots',slots)+grid([card('probeCtx','ask(name, arg) checks a 15-second deadline before invoking native umberFinchAsk.','','host'),card('cryptoCtx','agree (P-256 ECDH), pad (AES-256-CTR), random, wrap (X-Wing KEM)','','wasm')])+panel('Unwired actions',c('X_NEW (45)')+' / '+c('X_DELETE (61)')+' / '+c('X_INSTANCE (63)')),'')
 if n==7:
  vals=[('Header',2,'0–1','0x04 + report version','host'),('Seal',65,'2–66','Ephemeral public key','wasm'),('IV',16,'67–82','AES-CTR IV','inner'),('Padded body',8192,'83–8274','Encrypted JSON + padding','output'),('MAC',16,'8275–8290','Truncated keyed hash','host')]
  def attrs(i,val):
   name,size,off,desc,tone=val
   return inspect_attr(i,name,off,size,desc)
  layout='<div class="scale-caption">Envelope fields (schematic)</div><div class="envelope">'+''.join(f'<button type="button" class="env-seg {v[4]}" style="flex:{max(v[1],400)}" {attrs(i,v)}><strong>{v[0]}</strong><small>{v[1]:,} B</small></button>' for i,v in enumerate(vals))+'</div>'
  scale='<div class="envelope real-scale">'+''.join(f'<button type="button" class="env-seg {v[4]}" style="flex:{v[1]}" {attrs(i,v)}></button>' for i,v in enumerate(vals))+'</div>'
  first=vals[0]
  interactive='<div data-inspect-group>'+layout+'<div class="scale-caption">Actual byte proportions</div>'+scale+inspector(first[0],first[2],first[1],first[3])+'</div>'
  return fig(n,'Report envelope','8,291 bytes (P-256 report)',interactive+table(['Field','Byte offsets','Length','Contents'],[[name,off,str(size)+' B',desc] for name,size,off,desc,tone in vals])+grid([card('JSON body','43-character challenge','1,692 B','inner'),card('Values','v','19','output'),card('Errors','e','117','host')],'triple')+'<p>Header: 04 04 in the probe fixture; 04 01 in LiteLoaderCC’s reported run. The JSON is space-padded to the next 8,192-byte boundary, then XORed with the keystream.</p>','')
 if n==8:
  h=panel('Keyed hash',c('inner = SHA-256(xorKey(0x36) || concat(rest))')+'<br>'+c('result = SHA-256(pad64(key) XOR 0x5c || inner)')+'<p>Missing key bytes become the mask; bytes past 64 are ignored.</p>')
  a=chain([('Host agree','prime256v1 ECDH: 65 B public key + 32 B secret = 97 B','','host'),('Seal key',c('keyed_hash("ds4-seal", shared_secret)'),'','inner'),('Session key',c('keyed_hash(sealKey, "ds4-root" || [reportVersion] || seal || keyMaterial || [1])'),'','inner')])
  b=chain([('Random session key','32 random bytes','','host'),('HPKE wrap',c('cryptoCtx.wrap(sessionKey, "ds4-root" || [reportVersion])'),'','wasm'),('X-Wing','ML-KEM-768 + X25519; 41,057 B embedded KEM. KEM 25722, KDF 1, AEAD 2. Encapsulation 1,120 B + ciphertext 48 B.','','wasm')])
  shared=grid([card('Pad key',c('keyed_hash(sessionKey, "pad")')+'<p>AES-256-CTR keystream over zero bytes.</p>','','inner'),card('MAC key',c('keyed_hash(sessionKey, "mac")')+'<p>'+c('keyed_hash(macKey, iv || paddedBody)[:16]')+'</p>','','output')])
  return fig(n,'Key establishment and report sealing','',h+grid([panel('A / 65-byte P-256 material',a),panel('B / Other key lengths',b)])+shared,'')
 if n==9:
  choices=[('0 B','nativeStep()','GetCapability; ReadPublic on 0x81010001; TPM2B_PUBLIC'),('258 B','nativeStep(w258)','Policy session, attestation key, salted HMAC session; handles + public blob'),('40 B','nativeStep(header8, o32)','Certify twice, quote PCR 7 + 12, EK cert and chain, firmware log'),('8 B','nativeStep(header8)','Validate two handles; flush session and object handles')]
  p0=step_flow([
   tpm_step('TPM2_GetCapability','Query TPM capabilities.'),
   tpm_step('TPM2_ReadPublic','Read persistent handle '+c('0x81010001')+'; return the '+c('TPM2B_PUBLIC')+' blob.')])
  p1=step_flow([
   tpm_step('TPM2_StartAuthSession','Open a policy session with an empty salt, a 16-zero-byte '+c('nonceCaller')+' and template '+c('01 00 10 00 0b')+'.'),
   tpm_step('TPM2_PolicySecret','Use '+c('TPM_RH_ENDORSEMENT')+' and the policy session to authorize the key operation.'),
   tpm_step('TPM2_Create','Create a P-384 restricted signing key under '+c('0x81010001')+'. Attributes '+c('0x00050472')+', ECDSA, SHA-256 name algorithm. The scheme hash starts as SHA-384 ('+c('0c 00 04')+' at '+c('0x180b3f310')+') and retries as SHA-256 ('+c('0b 00 04')+' at '+c('0x180b3f313')+').'),
   tpm_step('TPM2_PolicySecret','Authorize the next key operation through the policy session.'),
   tpm_step('TPM2_Load','Load the created attestation key.'),
   tpm_step('TPM2_FlushContext','Flush the policy session.'),
   tpm_step('TPM2_ReadPublic','Read the loaded object’s public area.'),
   tpm_step('TPM2_StartAuthSession','Open the salted HMAC session with '+c('0x81010001')+', '+c('TPM_RH_NULL')+', the 258-byte '+c('encryptedSalt')+' and template '+c('00 00 10 00 0b')+'.'),
   ('Return handles and public blob','The first eight bytes (4-byte object handle and 4-byte session handle) become '+c('header8')+'; the rest is '+c('r')+', the public blob sent to the server.','','output')])
  p2=step_flow([
   tpm_step('Validate input','The 40 bytes are '+c('header8')+' plus server '+c('o32')+'. Object handle must start with '+c('0x80')+' (transient), session handle with '+c('0x02')+'; key length must equal '+c('0x20')+'.'),
   tpm_step('TPM2_ReadPublic','Read the persistent key public area and require '+c('TPM_OA_NO_DA')+' at payload offset +8.'),
   tpm_step('TPM2_Certify · first','Use the loaded object handle and '+c('TPM_RH_NULL')+', with the server HMAC in the session authorization area.'),
   tpm_step('TPM2_Certify · second','Use the persistent key and loaded key with qualifying data '+c('00 20 || seed32')+'.'),
   tpm_step('TPM2_Quote','Use the loaded key. Selection '+c('00 00 00 01 00 0b 03 80 10 00')+' specifies SHA-256 PCR 7 and PCR 12.'),
   tpm_step('Read EK certificate','Read NV index '+c('0x01C00002')+' via '+c('va:0x1804cfb60')+'; at most '+c('0xa00')+' bytes per index in '+c('0x200')+'-byte chunks.'),
   tpm_step('Read EK chain','Concatenate NV indices '+c('0x01C00100')+', '+c('0x01C00101')+' and '+c('0x01C00102')+' using the same helper.'),
   tpm_step('Read firmware log','Read '+c('Tbsi_Get_TCG_Log_Ex')+' and filter the result at '+c('va:0x1804ff6a0')+' (see Figure 10).'),
   ('Serialize proof','Seven length-prefixed fields, in the order shown below.','','output')])
  p3=step_flow([tpm_step('Validate handles','Validate the object and session handles.'),tpm_step('TPM2_FlushContext','Flush the session and object handles (cleanup path).')])
  return fig(n,'TPM attestation dispatcher','Native dispatcher: 0x1804fdb90',table(['Length','Wrapper step','Operation'],choices)+details('0 bytes / Read public key',p0,False)+details('258 bytes / Key setup',p1,True)+details('40 bytes / Proof assembly',p2,True)+details('8 bytes / Cleanup',p3,False),'')
 if n==10:
  proof=['Persistent key public area','Certify #1','Certify #2','Quote','EK certificate','EK chain','Filtered TCG log']
  f=chain([('Firmware log',c('Tbsi_Get_TCG_Log_Ex'),'','host'),('Event selection','Keep PCR 7 or 12, excluding event type 3.','','wasm'),('Digest selection','SHA-256 digest must be present.','','wasm'),('Record','u8 pcr | u32be eventType | digest | u16be length | data','','output')])
  return fig(n,'Firmware log filter','0x1804ff6a0',grid([f,panel('Length handling','<p>Data caps are 0x400 or 0x40. Length is set to zero if over cap or if data contains either little-endian word '+c('0x00050020')+' or '+c('0x00050023')+'. The event is retained.</p><p>Missing or too-large parse: '+c('00 00')+'.</p>')])+panel('Seven proof fields in order','<ol class="proof-list">'+''.join(f'<li>{v}</li>' for v in proof)+'</ol>'),'')
 if n==11:
  runs=[('probe3',51,0),('probe3b',49,0),('probe4 win',440,129),('probe4 mac',301,88),('probe4 linux',220,56),('probe6',443,129),('probe8zero',436,142),('probe8one',440,148)]
  bars='<div class="chart-controls" role="group" aria-label="Probe chart series"><button type="button" data-series="both" aria-pressed="true">Both</button><button type="button" data-series="actions" aria-pressed="false">Host actions</button><button type="button" data-series="asks" aria-pressed="false">Ask calls</button></div><div class="chart-key"><span><i class="legend-swatch actions"></i>Host actions</span><span><i class="legend-swatch asks"></i>Ask calls</span></div><div class="bars">'+''.join(f'<div class="bar-row"><strong>{label}</strong><div class="bar-pair"><div class="bar-track action-track"><span class="actions" style="width:{a/450*100:.3f}%"></span><b>{a}</b></div><div class="bar-track ask-track"><span class="asks" style="width:{b/450*100:.3f}%"></span><b>{b}</b></div></div></div>' for label,a,b in runs)+'</div>'
  cov=[('probe4',120),('probe8zero',131),('probe8one',138),('all probes',152)]
  coverage='<div class="coverage">'+''.join(f'<div><strong>{name}</strong><div class="coverage-track"><span style="width:{v/152*100:.3f}%"></span></div><code>{v}/152</code></div>' for name,v in cov)+'</div>'
  return fig(n,'Probe coverage','20.3155.1',bars+panel('Windows ask-label coverage',coverage),'')
 raise ValueError(n)
