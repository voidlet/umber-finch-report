# umber-finch: what Claude Desktop sees, and how it asks

Claude Desktop shipped an encrypted, 255 KB device-check payload. When the client receives a key from Anthropic’s server, it can decrypt the payload into a WebAssembly module. But the WebAssembly is not the device-check program itself. It contains a custom virtual machine, which decodes and executes another layer of bytecode.

That inner program collects a machine fingerprint through native host calls, builds an authenticated report, and sits alongside a hardware-attestation path that reaches the TPM. We wanted to understand the code inside the interpreter, not just observe the encrypted requests and responses.

This research was conducted primarily by AI agents under human direction. We are independent of Anthropic and have no access to its server-side code.

The initial discovery belongs to [LiteLoaderCC](https://github.com/LiteLoaderCC/claude-risk-control-report/tree/384a163e), which documented the `POST /api/organizations/{org}/device_check_token` traffic, the encrypted `umber-finch.bin`, the `grant` key, the container layout, the decrypted descriptor and `program.wasm`, and an offline execution harness (commit 384a163e, AGPL-3.0 plus No-Claude Addendum). Our starting decompiled listing came from [66hh's UmberDecompiler](https://github.com/66hh/UmberDecompiler/tree/b3d906a2), a pipeline that translates inner-VM bytecode into QuickJS bytecode and then JavaScript (commit b3d906a2, MIT plus No-Claude License). Anthropic's original source code is unavailable. Function and variable names introduced by the decompilation are descriptive reconstructions, not original vendor names.

The [companion repository](https://github.com/voidlet/umber-finch) contains the supporting analysis and reproducibility materials. [Appendix A](#appendix-a-evidence-glossary-references) lists the artifact fingerprints.

This analysis covers Claude Desktop 20.3155.1 (Windows x64, distributed as `Claude.msix`) and, where it differs, 19.39161.4. LiteLoaderCC reported on 28 December 2026 that 20.3155.2 no longer contained `umber-finch`.

## Original discovery

Late on 25 December 2026, a Claude Desktop installation on Windows had just signed in. A network capture recorded the following request:

```text
POST /api/organizations/{org}/device_check_token
HTTP 200
```

The request led to a file in the Windows installation: `resources/umber-finch.bin`. Its size was fixed for each of the two releases: 191,337 bytes in 19.39161.4 and 255,597 bytes in 20.3155.1. The worker and its network activity connected this encrypted file to the device-check endpoint.

The server responded with 1,136 bytes of JSON. Its structure is more revealing than the endpoint name. Here is the captured response with the challenge, check list and grant redacted:

<!-- CODETITLE: Device-check token response (redacted) -->
```json
{
  "c": "<64-character challenge>",
  "v": ["<26 requested check names>"],
  "u": [1],
  "g": "<894 base64url characters>"
}
```

The array `v` tells the wrapper which named getters to invoke in this build. This is a description of the observed code path, not a limit on what the client or a later payload might collect. The more significant field is `g`: decoding it yields a 670-byte grant, and the first 32 bytes are the AES-256-GCM key that opens the packaged payload. The decryption key is delivered by the server rather than shipped alongside the encrypted file.

The blob contains several independently encrypted candidate blocks:

```text
u32_be(L) | nonce[12] | ciphertext[L-28] | tag[16]
```

The researchers tested the grant against the candidate blocks. Only block index 1 authenticated. Its decrypted plaintext has three consecutive parts:

<!-- CODETITLE: Decrypted block 1 (20.3155.1) -->
```text
   4 B   descriptor length (big-endian u32)
 814 B   descriptor.json
61712 B  program.wasm
-----------------------
62530 B  total plaintext
```

The same captured grant also opened block 1 of the older 19.39161.4 file (62,265 bytes of plaintext). That reuse is worth noting: a grant may be issued for a particular request, but that does not show that the underlying payload key changes on every request.

To find out what the decrypted module actually asked for, LiteLoaderCC rebuilt its host bridge. The harness loaded the original native `claude-native-binding.node` from 20.3155.1 and supplied `umberFinchAsk`, P-256 ECDH, random bytes and AES-256-CTR. It made 153 native `ask` queries with zero exceptions and produced a 136-field JSON report in memory. The process was `node.exe`, with placeholder inputs; its envelope remained 8,291 bytes even when the query results were fake.

LiteLoaderCC also recorded, on 2026-12-28, that the next stable release, 20.3155.2, ships without `umber-finch`: after byte-searching the official macOS arm64 DMG (279,048,383 bytes) and the Windows x64 Squirrel installer (283,837,600 bytes, wrapping `AnthropicClaude-20.3155.2-full.nupkg`), neither package contains the payload.

The same public artifacts form the basis of our analysis.

## Encrypted WebAssembly architecture

WebAssembly is a runtime for low-level, portable instructions. A module can manipulate its own memory, but it asks the surrounding host to carry out operations it cannot perform internally. In Umber Finch, that host is the Electron worker. The descriptor is the contract between them: it names functions, defines value encodings and tells both sides where to find arguments and return values.

Although there are no direct filesystem or network imports, the module can request work through the general host dispatcher and the objects exposed to it. The interesting question is therefore not how many imports it has, but what those imports can cause the host to do.

The 61,712-byte module has 31 memory pages and 140 defined functions (indices 3 to 142). Instead of conventional function names, its interface is a set of short symbols. The decrypted descriptor maps these symbols to their roles. This is an excerpt of the actual 814-byte JSON, with the unrelated constants omitted:

<!-- CODETITLE: descriptor.json (selected fields) -->
```json
{
  "kind": "wasm",
  "c": {
    "OUT": 288, "A": 304, "C": 672, "B": 1096, "STAGE": 1304,
    "X_CALL": 52, "X_TRY": 59, "X_SET": 62,
    "T_HOST": 65533, "T_STRING": 65534
  },
  "n": {
    "module": "ok",
    "memory": "Ay",
    "hostAct": "KS",
    "hostGrew": "Ef",
    "hostRaise": "el",
    "receive": "Le",
    "enter": "vl",
    "attempt": "q",
    "unpack": "xp"
  }
}
```

The three imports are provided by the host under module `ok`; the five exports can be called by the worker. The module also contains two unusual data segments: a 288-byte obfuscated SHA-256 constant table at 2424 and a 33,057-byte packed stream at 165376.

| Direction | Symbol | Role |
|---|---|---|
| Import | `Ef` | Refresh host views after WASM memory growth |
| Import | `el` | Raise a JavaScript error and unwind WASM |
| Import | `KS(actionId, raw1, raw2)` | Dispatch a host action; 0 = success, 1 = exception |
| Export | `Ay` | Linear memory 0 |
| Export | `xp` (func 12) | Unpack the inner program |
| Export | `Le` (func 125) | Allocate text, bytes or arrays; rejects lengths above 8 MiB |
| Export | `vl` (func 86) | Entry trampoline |
| Export | `q` (func 4) | Reentry for `X_TRY` |

WASM also contains a 47-entry `funcref` table. The inner bytecode refers to 42 entries; the rest are unused in the decoded program.

<!-- FIGURE 01: Figure 1. Layered architecture: Electron app, encrypted container, descriptor, outer wasm, inner VM, and report. -->

The worker uses `Ay.buffer` for a typed view of linear memory. It instantiates the module with `{ok:{KS,Ef,el}}`, loops on `exports.xp()` to obtain a handle, and invokes `k(I,0)`. That calls `exports.vl(handle,0)` and reads the result at `OUT`.

The result is a function, not a completed report. The worker invokes it with six arguments, schematically:

<!-- CODETITLE: Inner entry point (schematic) -->
```javascript
entry(
  fieldIds,     // Eight-hex field IDs from the grant
  challenge,
  r0,           // Report version byte
  i,            // Key material
  cryptoCtx,
  probeCtx
);
```

This is the interface between the decoded application and its surroundings. The two context objects are how it reaches cryptography and native probes.

## Nested bytecode interpreter

Converting the module to WebAssembly text reveals the outer runtime, not the inner application. The clue is its 33,057-byte high-entropy data segment. The export `xp` is the first place to look: its role in the descriptor is “unpack.”

We called `xp` twice without supplying a functioning device-query host. The first call returned 0, the second returned 444984 (`0x6ca38`), and neither made any host import calls. That second value is an address in linear memory. After applying the position-dependent XOR mask, the 2,031,616-byte (31-page) snapshot contains a string pool and 680 function records. The packed segment is not native machine code; it is a program for another instruction set.

The outer code unpacks the image in two stages. It is helpful to view the two calls as a state machine rather than a single decompression routine.

| Call | WASM functions | Output |
|---|---|---|
| First `xp` (func 12; `g5 == 165376`) | `f107` stage-1 decompressor, `f37` bit reader, FSE decoder `f39` / `f55`, dictionary builder `f113` | Intermediate stream at 84752..157008; return 0 |
| Second `xp` | `f121` builds pool and pointer tables; `f129(0,0)` creates root closure | Low 32 bits of kind-5 root closure at 444984 |

The first stage uses an LCG bit reader: `state = state*1664525 + 1013904223`, seeded with `0x99C7CA55`.

The unpacked image is not just a contiguous sequence of instructions. It also contains strings, pointer tables, stack space and runtime state. Select a region in the memory map to see its address range.

<!-- FIGURE 02: Figure 2. Unpacked linear-memory map with offsets. -->

The pointer table acts as an index. To find function `f`, the interpreter reads the two little-endian u32 entries at `pointer[1398+f]` and `pointer[1398+f+1]`. These determine the bounds of its record. Func 8 reads four header bytes before the first instruction:

<!-- CODETITLE: Function record -->
```text
+0  numParams    u8
+1  numSlots     u8
+2  reserve      u8
+3  flags        u8
+4  encoded bytecode...
```

Frame size is `32 + 8*(numSlots+reserve)`.

| byte | meaning | observed range |
|---:|---|---|
| `numParams` | arguments copied into slots 4 onward; rest become `UNDEF` | 0..7 |
| `numSlots` | initialized parameter/local slots | 0..23 |
| `reserve` | extra operand-stack slots | 1..148 (max at f72) |
| `flags` | bit 1 rest params (8 functions); bit 2 exception entry (7 functions); bit 0 never set | 0, 2, 4, 6 |

The pool bytes and the function headers/bytecode use the same position mask: `D(p) = mem[p] ^ ((((p ^ 0xE3EAD169) * 0xBEADC899) >> 24) & 0xff)`, with u32 multiplication and the top byte taken. The constants `0xE3EAD169` and `0xBEADC899` (written in the WAT as signed decimal `-471150231` and `-1095907175`) appear in func 68's opcode fetch and func 8's header decode. A second mask, seeded `0x99C7CA55`, covers the stage-1 scratch domain. String bytes decode as UTF-16 code units: a plain byte is one unit, `0xFF` plus two bytes is a little-endian 16-bit unit.

The important distinction is that this inner mask is not the server-provided AES key. The constants are present in the interpreter itself. Byte position changes the mask, so identical plaintext bytes can look different in the image, but the decoder can be reconstructed from the outer WASM.

The unpack harness imports only `node:fs` and `node:crypto`, supplies a plain shim `{ok:{KS:()=>{calls++;return 0}, Ef:()=>{}, el:()=>{throw}}}`, and calls `xp` twice; its `hostCalls` stays 0. Our decoder reads that snapshot and emits 1,398 strings, 680 headers and 14,122 instructions over 35,113 bytecode bytes. The derived closure map records 679 `MAKE_CLOSURE` sites that create `f1..f679`, all reachable from `f0`. 66hh reported the same counts. A separate handler check confirms 78 of 78 valid opcode encodings against the WAT, with 0 misaligned functions and 0 invalid opcodes. The older 19.39161.4 image has the same shape with 1,392 strings, 680 functions, 14,092 instructions and a pointer table at `156048`.

### Values and objects

An interpreter has to represent the values its program manipulates. Here, every value occupies eight little-endian bytes. The high 16 bits act as a type tag, allowing the same slot to hold a number, an object pointer or a reference to a host-side value. Any 64-bit word below `0xFFF9000000000000` is a raw IEEE-754 double. The `T_OBJECT` tag carries a memory offset in its low 32 bits. `T_STRING` points to a UTF-16 buffer in linear memory. `T_LONG` refers to a host string; `T_HOST` carries a host reference and its subtype in bits 32 to 35.

Objects occupy at least 48 bytes, beginning with a common 28-byte header. A closure is an object of kind 5; its additional fields identify the function and its environment. The observed kinds are bytes (1), `Map` (2), plain object (3), `Array` (4), function/closure (5), promise record (6), regex (7), `Error` (8), `Set` (9), and the `String` wrapper prototype slot (10). A closure puts its inner function index or native table slot at +28, an environment pointer at +32, and a builtin flag at +36.

<!-- FIGURE 03: Figure 3. Value word layout and the 28-byte object header. -->

### Call frames

A function call needs space for its arguments, locals, temporary values and return state. `f8` (`callValue`) constructs a frame of `32 + 8*(numSlots + reserve)` bytes on the VM stack, bounded by `g1` at 214880 and the guard at 280416.

<!-- CODETITLE: VM call frame (schematic) -->
```text
offset   field
     0   closure environment
     8   this
    16   live pc
    20   try/catch resume pc
    24   initial operand-stack pointer
    28   initial operand-stack pointer
    32   first parameter     (slot 4)
   ...   remaining parameters and locals
   ...   reserved operand-stack space
```

Slots 2 and 3 contain the reserved runtime state. Function-header flags select rest parameters (bit 1, 8 functions) or an exception loop (bit 2, 7 functions); bit 0 is not set in this image.

For a callee other than a wasm closure, `callValue` sends `X_CALL` (52) to the host. A closure with the builtin flag calls through the table with `call_indirect`; an inner-VM closure decodes its metadata and enters dispatcher `f68`, or `f141` when the try flag is set.

## Instruction set and opcode encoding

Once the image is unpacked, its function bodies still need decoding. The outer WASM contains the dispatcher in func 68. It reads one instruction byte, selects a handler, and executes that handler before fetching the next instruction. In `program.wat` this takes the form of 110 labelled constructs (88 `block`, 4 `loop`, 18 `if`), 83 deep at the dispatch, and a 96-entry `br_table`. The selected handler decodes its own operands.

The encodings and counts below come from `program.wat`. Mnemonic names and stack effects describe the handlers’ apparent semantics.

The dispatcher is wasm func 68, signature `(i32 frame, i32 resumeFlag) -> i64`, with `pc` and `sp` in wasm locals. The fetch rule:

```
op = mem[pc] ^ ((((pc ^ 0xE3EAD169) * 0xBEADC899) & 0xFFFFFFFF) >> 24)
```

The same position-dependent mask applies to operand bytes at their own addresses. A one-byte operand is `byte ^ salt`. A two-byte operand is assembled little-endian or big-endian as that opcode specifies, then XORed with a 16-bit salt. `PUSH_F64` is the exception: eight operand bytes, each XORed with 213, then read as a little-endian IEEE-754 double.

There are two levels of obfuscation here. First, the byte is masked according to its address. Second, the handler interprets the recovered operand bytes with its own endianness and XOR salt. An ordinary WASM disassembler therefore reveals the implementation of the decoder, not the meaning of the encoded inner instruction stream.

Of 95 numbered dispatch slots, 17 are invalid and all 17 share the same empty handler, which falls into `unreachable`. The other 78 slots are valid opcodes covering 66 mnemonics; 12 mnemonics appear under two encodings. Across the decoded bytecode, 77 of the 78 encodings occur; only the second `PUSH_NULL` encoding, opcode 38, never shows up.

Some representative encodings:

| opcode | mnemonic | operand bytes | field decode | Meaning |
|---:|---|---:|---|---|
| 8 | `CALL` | 1 | 1B LE xor `0x76` | call with `[this, fn, args...]` (opcode 25 is the other `CALL`, xor `0x30`) |
| 10 | `PUSH_STR` | 2 | 2B LE xor `0x2976` | push `str#idx` (opcode 12 is the BE twin, xor `0xaeb9`) |
| 26 | `FOR_ITER` | 4 | two 1B xor `0x0e`; 2B BE xor `0x240e` | loop iteration, target `pc+3 + u16` |
| 57 | `PUSH_I16` | 2 | 2B BE xor `0x13a7` | signed 16-bit immediate (opcode 84 uses xor `0xe184`) |
| 59 | `PUSH_F64` | 8 | each byte xor 213 | IEEE-754 double |
| 90 | `CALL_METHOD` | 3 | 2B BE xor `0x4c5f`; 1B xor `0x5f` | `obj[str#idx](args...)` |

The result is recognizable stack-based code. For example, this is the beginning of the recovered bootstrap:

<!-- CODETITLE: f0, first six decoded instructions -->
```text
GET_LOCAL slot[1]
SET_GLOBAL g[0]
MAKE_CLOSURE f1 (envSlot=0)
SET_GLOBAL g[48]
MAKE_CLOSURE f2 (envSlot=0)
SET_GLOBAL g[47]
```

The first pair loads the supplied `this` value and stores it in a global. The next pairs build closures for other functions and store them in global slots. The bytecode is not simply a list of Windows API calls; it is a small language with its own values, lexical environments and call machinery.

Branch offsets use different bases. `JMP` (29), `JMP_IF_TRUE` (63), and `JMP_IF_FALSE` (71) sign-extend a 16-bit offset and target `pc+1 + s16`. `JMP_IF_NOT_UNDEF` (19) and `JMP_IF_NULLISH` (68) use an unsigned 16-bit offset and target `pc+1 + u16`; the nullish test compares tags `0xFFF9` and `0xFFFA`. `SET_TRY` (79) targets `pc+1 + u16`, and a raw zero clears the handler. `FOR_ITER` (26) uses `pc+3 + u16`. Each opcode fixes its own endianness: `JMP`, `JMP_IF_TRUE`, and `JMP_IF_NOT_UNDEF` use 2-byte little-endian fields, while `JMP_IF_FALSE`, `JMP_IF_NULLISH`, `FOR_ITER`, and `SET_TRY` use big-endian.

Two opcodes connect bytecode to the wasm table. `CALL_BUILTIN` (45) takes a slot and argument count and calls the matching `funcref` with `(this, argvPtr, argc) -> i64`. `PUSH_FUNC` (17) pushes a kind-5 function object whose `+36` builtin flag is 1, pointing at a table slot. Across the bytecode, `CALL_BUILTIN` names 22 distinct slots and `PUSH_FUNC` names 25; their union is 42 of the 47 table entries, leaving slots 14, 19, 32, 42, and 45 unreferenced. Named examples include slot 0 `rt_pushIterable`, slot 1 `rt_vmStepInternal`, slot 10 `rt_sha256Digest`, slot 25 `rt_regexMatch`, slot 28 `rt_registerTypeProto`, and slot 35 `rt_invokeWithByteSlice`.

Most handlers call typed helper functions: `TO_NUM` calls `func 7` (`toNumberF64`), `BAND` and shifts reduce through `func 53`, `EQ` calls `func 75`, comparisons call `func 70`, truthiness calls `func 32`, `TYPEOF` calls `func 44`, and `ADD` calls `func 58`. The produced values still obey the tag scheme from the previous section: `PUSH_STR` yields a `T_STRING`, `PUSH_TRUE` and `PUSH_FALSE` yield `T_BOOL`, and `PUSH_NULL` yields `T_NULL`.

`SET_TRY` appears 21 times: 7 non-zero handler sites in 7 functions (`f1`, `f4`, `f13`, `f65`, `f93`, `f100`, `f175`) and 14 zero clears, two per try function. Those 7 functions are exactly the ones whose header has `flags & 4` and the 7 whose own body contains a top-level `try {... } catch` in the reconstructed JavaScript output (other decompiled files contain nested closures' try blocks). `THROW` (94) has 12 sites in 12 functions.

When a throw fires, `func 10` stores the value in global 3 and calls the `el` import; the host raises a JavaScript `Error` and unwinds the wasm stack. Functions with `flags & 4` run inside `func 141`, `runFrameWithExceptionLoop`. Its first host action `X_TRY` (59) calls `q` with resume 0; if the host reports an exception, `func 141` restores the saved stack globals through `func 134` and retries with resume 1 when `frame+20` is nonzero. On the resume entry, `func 68` sets `sp = frame+28+8`, stores the pending exception at `sp-8`, sets `pc = frame+20`, and clears the handler slot. If no handler remains, `func 141` clears the frame's live flag and rethrows.

## Application logic

Having recovered the instruction set, we can read the device-check application itself. Func 0 (`bootstrapRuntime`) initializes globals and returns the callable entry closure. That closure takes the six worker arguments seen earlier and constructs the field report. The distinction is useful: the 680 functions implement the application and its helpers, while the outer WASM implements their execution.

There are two different namespaces for device-check fields. The server sends short wrapper names in `v` (such as `d1` and `d2`); the wrapper’s getters supply values to `app.given`. The inner VM has a separate fixed namespace of 8-hex field IDs. The live entry gets its requested IDs from the grant, whereas our probe requests all 185 known IDs. This tells us what the program can query in the decoded build, not that every field was collected in any given real session.

### Entry and bootstrap

`f0` contains 1,167 bytes, 397 instructions, `numParams=0`, `reserve=7`. It defines the nested function table and returns `g_65`, the main IIFE result. `f96`, canonically `buildFingerprintReport`, is the exported entry behind that closure. It takes six parameters and calls `runPlatformCollectors` (`g_332`) with a callback that merges `collectSupplementalChecks` (`g_334`) into the quick result.

The platform collector selects according to `probeCtx.system`:

| Value | Platform | Collector |
|---:|---|---|
| 3 | macOS | `collectMacOsProfile` (f97) |
| 4 | Windows | `collectWindowsProfile` (f99) |
| 5 | Linux | Linux path |

Windows is the largest collector at 524 decompiled JavaScript lines. Each method is a lazy thunk keyed by an 8-hex field ID. The field accessor runs when the envelope builder visits it, rather than eagerly computing all values when the object is created.

### 185 field ids, 34 host getters

The wrapper contains 34 outer getters, plus special paths for `d176`, `d177`, `d129` and `d39`. Ten wrapper names go into `given`; other collected wrapper values go into host-side facts.

<!-- CODETITLE: The ten given fields -->
```json
["d10", "d25", "d28", "d31", "d130",
 "d222", "d223", "d224", "d225", "d226"]
```

The inner collector has 185 IDs. Some map directly to the wrapper fields:

| Wrapper value | Inner ID |
|---|---|
| `given.d129` | `1e336a91` |
| `given.d130` | `8fea3b41` |
| `given.d176` | `fc9abe1d` |
| `given.d225` | `13b1c991` |

The Windows wrapper has no getter for `d223`, so it is absent from the given payload on this platform, while the inner collector still contains the `given.d223` branch. The observed 185-id report therefore omits 49 nullish fields, keeps 19 values in `v`, and lists 117 ids in `e`. The 117 error entries line up with the probe fixture's 117 `X_SET` writes onto `undefined`.

### Field families

These IDs are not meaningful by themselves, but their implementations expose recognizable checks. The examples below include firmware identity, virtualization and debugging indicators, security settings, networking, display configuration and input-related application context.

<!-- FIGURE 04: Figure 4. Field-family map of the 185 field ids. -->

The identity fields are mostly one-way hashes. The collector reads a raw identifier (TPM EK public bytes, SMBIOS type 1 bytes, board field, SQM machine id, font list) and passes it through `hashIdentifier` with a domain label such as `tpm_ek_id` or `smbios_id`. The collector also contains three signature tables (27 port rows, 10 macOS daemon rows, 146 tool rows) and a step-bytecode regex matcher.

Hashing an identifier does not make the collection anonymous. If a derived value remains stable across reports, it can potentially be used to correlate the same machine without exposing the original identifier. The code tells us which identifiers are read and transformed; it does not tell us how the service uses them.

### Descriptor mini-language and `probeCtx.ask`

The inner interpreter is not making direct Win32 calls. It passes a descriptor string through `probeCtx.ask(name, arg)`. The string is essentially a compact query description for the surrounding native code: a type character followed by pipe-separated fields. There are 75 `registerDescriptor` calls across 68 source lines, plus factories that build paths and registry keys at startup. `registerDescriptor` (`g_72`) stores these strings and returns them unchanged. The script does not parse those descriptors itself.

<!-- FIGURE 05: Figure 5. Descriptor mini-language grammar. -->

`createProbeAccessor` (`f112`, `g_321`) wraps `ctx.ask` in a cache keyed by `name + "\n" + arg` and exposes `maybe`, `bytes`, `hours` and `env`. `maybe` returns `undefined` when a probe yields nothing; `bytes` throws `VmError` on the same answer. In the probe fixture, `probeCtx.ask` returns `undefined` for everything, so descriptors that require bytes end up throwing, while a few paths that tolerate missing values survive into `v`.

### From field calls to report fields

The envelope builder (`f100`, `g_315`) visits the requested field IDs and invokes each corresponding getter. Non-null results become entries in `v`; thrown errors put the ID in `e`. Null or undefined values are omitted entirely. This means the inner JSON documents both successful data collection and failed checks. Its shape is:

<!-- CODETITLE: Report JSON (schematic; values redacted) -->
```json
{
  "c": "<channelId>",
  "v": {
    "<field-id>": "<returned value>"
  },
  "e": ["<errored field-id>"]
}
```

In probe4, 185 requested IDs resulted in 19 reported values, 117 errors and 49 omissions. The JSON body was 1,692 bytes. The builder then pads it to `(floor(bodyLen / blockSize) + 1) * blockSize` before constructing the envelope, which begins with `[4, reportVersion]` and measured 8,291 bytes in this run.

## Signature tables

The collector also contains tables for recognizing tool names, ports and macOS LaunchDaemons. These are not ordinary lists of plaintext names. In `g_303`, each list has a salt and encoded rows. The consumer `matchSignatureList` (`g_333`) makes an anchored pattern via `buildExactNamePattern`, then slides a window across the pattern. Each qualifying window is hashed and compared against the first eight bytes of a table row. Only with the matching digest can the rest of that row be XOR-decoded into its NUL-terminated category label. The result is a membership test that conceals individual candidates in the stored table.

The window rule is a shape triple `[length, checksumMod64, probeWhole]`: exact length, character-code sum modulo 64, and whether the probe starts at the first character. Port entries were recovered by enumeration. Tool names and macOS LaunchDaemons were recovered using candidate lists, yielding the matching window and category label.

All three tables share the same construction:

```
digest = SHA-256(utf8(salt_hex_text + window))
row    = digest[0:8] || (label_utf8 || 0x00... XOR digest[8:32])
```

| table | salt (20.3155.1) | shapes / rows | decoded |
|---|---:|---:|---:|
| `tools` | `6f29f3f738a28469` | 128 / 146 | 87 / 146 |
| `ports` | `01002652dfa8fb6d` | 21 / 27 | 27 / 27 |
| `agents` | `aaa342ea7e22b0f5` | 10 / 10 | 9 / 10 |

The 19.39161.4 tables use other salts (`262d41137490afae`, `65c7fd57cd03306b`, `03914a1215ac72ea`) and hold 143, 25 and 9 rows.

Decoded ports include 22 `ssh`, 3389 `rdp`, 5900 `vnc`, 9222 `devtools`, 50325 `adspower` and 54345 `bitbrowser`; 20.3155.1 adds 18960 and 18965, both `other`. Tool rows map windows to categories: `^x64dbg` to `debugger`, `^memu$` to `android_player`, `^clash-` to `clash`, `^proxifier` to `proxifier`, `^browserautomationstudio` to `rpa`. The `agents` rows read macOS LaunchDaemons: `veertu` gives `anka`, `cirruslabs` gives `tart`, `.orka` and `macstadium` give `macstadium`, `^com.amazon.ec2` gives `aws`, `^com.vmware.launchd.tools` gives `vmware`.

The candidate search has not resolved 60 rows: 59 tool rows and one `agents` row. The 20.3155.1 tables also add port shapes `[7,10,true]` and `[7,15,true]` (the decoded 18960 and 18965 rows), tool shapes `[15,46,true]`, `[17,8,true]` and `[20,7,true]`, and an `agents` shape `[19,18,true]`; no decoded tool or agents candidate uses the new tool or agents shapes yet.

## Regex engine

The inner interpreter has another interpreter of sorts: a regex matcher. Rather than storing readable regex source for each check, the constant pool contains strings of small matching programs. The runtime reads the header to determine how to begin a match, then runs the following instruction units.

Three call sites in the recovered program ask builtin slot 25, named `rt_regexMatch`, to run a regular expression. The "patterns" are pooled strings whose code units are a small program: a 19-unit header, then instructions. There are 143 distinct strings in the constant pool (147 call sites; four programs are used twice). Unit 0 is the capture count, units 2 through 17 a 128-bit bitmap of allowed first ASCII characters, unit 18 a non-ASCII first-character flag, and unit 1 an ignore-case bit. Start at unit 19 and it is a self-contained NFA.

WAT func 135 at slot 25 drives the match; WAT func 74 is the matcher, func 91 the first-character prefilter, func 102 the class test, and func 139 the stack guard. Func 135 scans positions from the requested index, filters with func 91, clears capture slots, and runs func 74 for an anchored attempt. Fewer than four arguments returns `true` on a match; four returns an array of the full match, capture groups, and an `index` property; no match returns `T_NULL`.

The opcode forms are raw literal `0x00`, UTF-16 class ranges `0x01`, ordered greedy split `0x02`, jump `0x03`, capture-slot store `0x04`, start and end anchors `0x05`, ASCII word boundary `0x06` (unused here), lookahead `0x07` (one use), accept `0x08`, first-character dispatch `0x09`, and inline shifted literals at `0x28` and above. Reachable counts across the 147 call sites (143 distinct programs) include 1,773 shifted literals, 223 classes, 132 slot stores, 74 splits, and 148 accepts. Backtracking restores saved capture slots; the stack holds 16,383 entries before func 139 raises `X_FULL`. Both builds carry the same 143 distinct strings; func 74 and func 135 differ by two bytes each, shifted stack addresses.

## Host communication

So far we have treated the application as code executing entirely inside WASM. But its device queries and crypto operations require external work. The host interface is the bridge to that work. `ok.KS` accepts an integer action ID, the JavaScript handler map determines what that action means, and values are exchanged in fixed scratch slots within the shared linear memory.

Consider a typical host action. The VM writes tagged values into `A` and `B`, invokes the import, and then reads the result from `OUT`. The layout is convenient to express as an ABI table:

| Address | Symbol | Purpose |
|---:|---|---|
| 288 | `OUT` | Result or thrown error (8-byte tagged value) |
| 304 | `A` | First 8-byte tagged operand |
| 672 | `C` | Assigned value for `X_SET` |
| 1096 | `B` | Second 8-byte tagged operand |
| 1304..1375 | `STAGE` | Callback `this` plus up to eight arguments |

<!-- CODETITLE: Host dispatch ABI (schematic) -->
```text
WASM writes operands into A / B / C as required
status = ok.KS(actionId, raw1, raw2)
WASM reads OUT

status 0 : result
status 1 : error object in OUT
```

Rather than import a separate Windows API for every probe, the runtime can call a function value supplied by the host. Understanding the action dispatcher and the native binding is therefore essential to understanding its effective capabilities.

The descriptor defines 29 action ids, from `X_KEYS` (38) to `X_ARRAY` (66); 26 have handlers. `X_NEW` (45), `X_DELETE` (61) and `X_INSTANCE` (63) are named in the descriptor and absent from the host map. If wasm calls one, `N.get(id)` is undefined, the TypeError is caught and returned as status 1. Static reading narrowed the gap: functions 116 and 124, the `X_INSTANCE` and `X_DELETE` call sites, have no callers, no export, and no place in the element table, and the inner VM has no DELETE or INSTANCEOF opcode. Function 34 calls `X_NEW` only when a `new` expression targets a non-wasm constructor, and the only such site is a promise bridge that synchronous report runs do not enter. The sandbox probes never hit 45, 61 or 63.

Values are 8-byte slots. Numbers are raw IEEE-754 doubles with a high 16-bit tag below 65529; the special tags are `T_UNDEFINED` 65529, `T_NULL` 65530, `T_OBJECT` 65531, `T_LONG` 65532, `T_HOST` 65533, `T_STRING` 65534 and `T_BOOL` 65535. A `T_HOST` value keeps a host reference index in its low half and a subtype in bits 32 to 35: function, bytes, object, array are the four the host produces (`H_FUNCTION` 2, `H_BYTES` 3, `H_OBJECT` 4, `H_ARRAY` 7). Strings longer than 2,048 characters stay outside wasm as `T_LONG` host references and are only copied into a `T_STRING` object by `X_TEXT`, which refuses anything over 65,536 characters.

Property access goes through `mO`. It returns the allow-listed properties `length`, `message` and `call` directly, throws TypeError on `constructor`, `caller`, `callee` or `arguments`, and otherwise exposes only own properties, returning undefined for the rest. `X_SET` is narrower still: the only accepted write is an Error object's `message`, read as a string from slot C. Every other assignment throws.

Wasm re-enters itself through the host. `X_TRY` (59) calls back into the wasm export `q`, which either runs function 68 or copies staged arguments onto the wasm stack and calls the wrapped function. The host-side closure created by `X_WRAP` (48) stores `this` and up to eight arguments in STAGE, calls back with `k(target, argc)`, and returns whatever the re-entry produces. The global allow-list includes `queueMicrotask` beside `String`, `Number`, `Math`, `Object`, `Reflect`, `Array`, `Promise` and `Uint8Array`. The inner runtime queues its flush closure through that function; when the host runs the callback, it is calling an `X_WRAP` closure, so the microtask re-enters wasm by the same `enter` path. Sandbox probes confirmed the loop: `vl(444984, 0)` issued `KS(59, 4294522312, 0)`, where `4294522312 = (0 - 444984) mod 2^32`, and the host side answered by calling `exports.q(4294522312, 0)`. The shipped probe record is the 19.39161.4 run and shows the same loop at 443728 and 4294523568.

<!-- FIGURE 06: Figure 6. Host, outer wasm, and inner-VM call sequence. -->

The app receives two host contexts. One provides cryptographic operations, while the other supplies the local facts and the native query interface.

| Context | Member | Behavior |
|---|---|---|
| `cryptoCtx` | `agree` | 65-byte P-256 public key in, 97-byte result out |
| `cryptoCtx` | `pad` | AES-256-CTR keystream over zeros |
| `cryptoCtx` | `random` | Random bytes |
| `cryptoCtx` | `wrap` | KEM path |
| `probeCtx` | app fields, process versions, notice | Host-provided facts |
| `probeCtx` | `ask(name, arg)` | Checks a 15-second deadline, forwards to native ask |

The inner runtime invokes `ask` with a label and stringified argument, caching by `label + "\n" + arg`. It does not establish a direct connection to Anthropic. Requests and report transmission are mediated by the host application.

The entry call takes six arguments: field ids, challenge, one byte `r0`, key material, `cryptoCtx` and `probeCtx`. Probes showed `r0` passes through unvalidated and lands in report byte 1 as `r0 & 0xff`; only a 65-byte key material takes the `agree` path, everything else tested takes `wrap`.

## Cryptography and report generation

The JSON object does not leave the client in readable form. `assembleReportEnvelope` pads it, encrypts it and appends a 16-byte authentication tag. The ECDH fixture produced an 8,291-byte envelope beginning with two bytes: a constant version marker `04` and the supplied report version (`04 04` in our fixture and `04 01` in LiteLoaderCC’s reported run).

There are two different cryptographic layers here: the server-provided AES-GCM key that opens the distributed payload, and the session keys used for the report. Encrypting the report controls who can read the output; it does not reduce the data the collector can request.

The decompiler produced misleading output for the keyed hash. The decompiled `f0094.js` appeared to compute `xorKey(0x36)` and then discard the result. The real `f94` bytecode builds one array, pushes `xorKey(54)` into it first, then spreads the rest of the arguments into the same array before hashing. With that inner block present, a report produced by the assembled bytecode authenticates; with it absent, the tag fails.

The implementation uses standard SHA-256, a keyed hash and AES-256-CTR, with either P-256 ECDH or X-Wing KEM key establishment.

### The hash core

`rt_sha256Digest` is ordinary FIPS 180-4 SHA-256. The compression function is func 115, and the 288-byte data segment at memory address 2424 decodes word by word into the standard SHA-256 K table at 2424 and IV table at 2680: `mem32(2424 + 4i) ^ ((4i + 4) * -1095907175 mod 2^32)` for `i` 0 to 63, and `mem32(2680 + 4j) ^ ((260 + 4j) * -1095907175 mod 2^32)` for `j` 0 to 7. A clean-room reimplementation matched `hashlib.sha256` for 304 message lengths. Across 20.3155.1 and 19.39161.4, the SHA-256 family functions (40, 80, 84, 115, 130, 131, 142) are byte-identical; only func 14 differs, in its six prefix constants and one fallback pointer.

The separate `rt_shaDigest24` hashes a fixed 24-byte prefix plus its input. The prefix resolves to `b"ds2-mask"` followed by 16 zero bytes (the runtime `global4` ends at 84704 in 20.3155.1 and 84200 in 19.39161.4). It is not called by the inner program.

### The keyed hash, corrected

The construction recovered from the bytecode and host wrapper is:

```
inner  = SHA-256(xorKey(0x36) || concat(rest))
result = SHA-256(pad64(key) XOR 0x5c || inner)
```

`xorKey(mask)` is 64 bytes of `key[i] ^ mask`; missing key bytes become `mask`, and key bytes past 64 are ignored. For keys up to 64 bytes this is standard HMAC-SHA-256. For longer keys the target truncates where standard HMAC would hash the key first. Four of the five call sites use the labels `ds4-seal`, `ds4-root`, `pad`, and `mac`; the fifth hashes `iv || paddedBody` under `macKey` with no label.

### Sealing a report (65-byte P-256 path)

When the key material is 65 bytes, the host runs P-256 ECDH using Node’s `prime256v1`. ECDH is a key agreement operation: each side can derive a shared secret from its own private key and the other party’s public key. The host calls `generateKeys()` for a fresh 65-byte public key and `computeSecret(keyMaterial)` for the 32-byte shared secret. It passes both back to the inner application:

<!-- CODETITLE: agree() result -->
```text
bytes 0..64    ephemeral public key  (65 B; seal)
bytes 65..96   shared secret         (32 B)
```

The VM uses the shared secret and public inputs to derive the session, pad and MAC keys:

```
sealKey    = keyed_hash("ds4-seal", shared_secret)
sessionKey = keyed_hash(sealKey, "ds4-root" || [reportVersion] || seal || keyMaterial || [1])
padKey     = keyed_hash(sessionKey, "pad")
macKey     = keyed_hash(sessionKey, "mac")
```

`paddedLength = (floor(bodyLen / blockSize) + 1) * blockSize`, so it rounds up to the next block boundary, adding between 1 and `blockSize` bytes. The host `pad` returns AES-256-CTR keystream over that many zero bytes; the VM XORs the JSON body plus 0x20 space padding against it. The tag is the first 16 bytes of `keyed_hash(macKey, iv || paddedBody)`. The envelope is:

```
[04][reportVersion][seal 65][iv 16][paddedBody][mac 16]
```

<!-- FIGURE 07: Figure 7. Report envelope byte layout: header, seal, IV, padded body, MAC. -->

For the probe fixture `blockSize` is 8192 and the result is 8,291 bytes: 2 + 65 + 16 + 8192 + 16. The 1,692-byte JSON body has `c` as the 43-character challenge, `v` with 19 values and `e` with 117 error ids. The wire wrapper then sends `report[0:2] || a() || report[2:]`; on this path `a()` returns nothing.

<!-- FIGURE 08: Figure 8. Crypto constructions: keyed hash, pad, ECDH seal, and KEM wrap. -->

### The wrap path

The host code describes a second path, not exercised end to end with a captured `next` key. When key material is not 65 bytes, the session key is 32 random bytes and `cryptoCtx.wrap(sessionKey, "ds4-root" || [reportVersion])` seals it with HPKE base mode. The embedded KEM module is 41,057 bytes, sha256 `669123395e482493d3a0580afe20e984fe68b56943bfb0199470229b632c020c`; its strings name `ml-kem-0.3.4`, `curve25519-dalek-4.1.3`, `module-lattice-0.2.4`, `hybrid-array-0.4.13` and `dlmalloc-0.2.14`, which identify ML-KEM-768 + X25519; the host bundle supplies the `MLKEM768-X25519` label and the HPKE suite ids (KEM 25722, KDF HKDF-SHA256 1, AEAD AES-256-GCM 2). A `next` key is 1,623 base64url chars, decoding to a 1-byte report version plus a 1,216-byte public key. Encapsulation contributes 1,120 bytes and the encrypted session key 48 bytes; `tce` splices `[enc 1120][ct 48]` after the 2-byte header of the report envelope.

## Native addon and `umberFinchStep`

The native library responsible for direct machine queries is `claude-native-binding.node`, a PE32+ x86-64 DLL of 15,432,016 bytes with image base `0x180000000` and sha256 `91020b9faaa9cb1244d7825223e7e3b2ed80ea683a4cd9bb198908277522b262`. Its sole PE export, `napi_register_module_v1`, registers 385 N-API properties. Three of them carry the `umberFinch` name: `umberFinchAsk`, `umberFinchNow`, and `umberFinchStep`.

`umberFinchAsk` takes a buffer key, a query string, and an extra string, then checks a sorted table of 1,285 16-byte values at `va:0x180b479c0`. Each value is the first 16 bytes of `HMAC-SHA256(key, "reach:" + query)` stored byte-reversed as a little-endian u128, which is also the table's sort order, so the table is an allowlist of permitted reach queries. Matching entries against the 283 descriptors built by the inner-VM initializer gives 283 recovered preimages out of 1,285. The descriptor set comes from the UmberDecompiler inner-VM listing; the allowlist table is read from the native binding in `Claude.msix`. The other 1,002 entries do not match any descriptor the 20.3155.1 or 19.39161.4 program builds; their preimages remain unknown.

`umberFinchNow` is a small Win32 helper at `va:0x1805bc060`: it calls `GetCurrentInputMessageSource`, maps `originId` 1 to 1 and 2 to 2 (anything else 0), and the wrapper uses the result as the index for the `d177` mouse-down source counters.

The most interesting native path goes beyond an ordinary software fingerprint. A TPM (Trusted Platform Module) can hold keys and produce cryptographically bound statements about a platform. Here the native `umberFinchStep` export implements an attestation exchange. Its implementation at `va:0x1805bc3c0` takes a tag, a data buffer and a 32-byte key buffer. The tag selects a persisted Windows CNG key in the Microsoft Platform Crypto Provider; the host’s key argument is the 32-byte `sha256(signedString)` seed.

A separate `hardwareKeySign` path signs a supplied digest through `NCryptSignHash` with a persisted key created by `hardwareKeyGetOrCreate` (`-p384` selects P-384, otherwise P-256). `umberFinchStep` does not call that sibling path. It communicates with the TPM itself.

The native binding wraps the TPM work in a 0x340-byte async task before opening keys and submitting commands. The call chain is:

<!-- CODETITLE: Native attestation call chain -->
```text
0x1805bc3c0  umberFinchStep export
0x1802095f0  poll task (copies 0x198 bytes to state+0x1a0)
0x180714e10  spawn inner blocking task
0x180b259a0  task vtable
0x180688060  poll thunk
0x18060ef40  closure
0x180628dc0  open CNG key / read PCP_PLATFORMHANDLE
0x1804fdb90  dispatch TPM operation
```

Through `LoadLibraryExW`, the native code loads `tbs` and resolves `Tbsip_Submit_Command` and `Tbsi_Get_TCG_Log_Ex`. This is where the client can submit commands to the TPM and retrieve the firmware measured-boot log.

`va:0x1804fdb90` is a strict dispatcher on the data length. Only four lengths are accepted: 0, 8, 40, and 258.

<!-- FIGURE 09: Figure 9. umberFinchStep wrapper rounds and TPM command sequence. -->

The 258-byte exchange establishes the attestation key and session, returning the public blob to the host. The next 40-byte exchange supplies the authorization needed to assemble the hardware proof. Its firmware log is filtered before serialization.

The filter retains events for PCR 7 or PCR 12, excluding event type 3, and requires a SHA-256 digest in each selected event. It emits `u8 pcr || u32be eventType || digest || u16be length || data`. The data caps are `0x400` or `0x40`; over-cap data, or data containing either little-endian word `0x00050020` or `0x00050023`, is replaced with a zero-length field. A missing or too-large parse becomes the two-byte empty log field `00 00`.

<!-- FIGURE 10: Figure 10. TCG-log filter flow. -->

The final proof is not JSON. It is a vector of seven binary fields, each prefixed with a two-byte big-endian length. At `va:0x18084a0b0`, the native code walks seven `Vec<u8>` entries and serializes them in this order:

<!-- CODETITLE: Attestation proof fields -->
```text
[u16be length][persistent key public area (TPM2B size stripped)]
[u16be length][Certify #1 result]
[u16be length][Certify #2 result]
[u16be length][Quote result]
[u16be length][EK certificate]
[u16be length][EK certificate chain]
[u16be length][filtered TCG log]
```

Certify #1 uses the raw `va:0x1804cf1f0` payload after the 10-byte TPM header. The wrapped Certify #2 and Quote bytes come from `va:0x1804d0080`, after stripping response parameterSize and trailing authorization. The tag-0x8002 TPM response framing is an optional response handle, then a four-byte big-endian parameterSize, then parameters.

This goes beyond asking whether a user’s system has a particular configuration. The protocol is structured to produce hardware-backed evidence about the platform and its keys. What the server demands or does with that evidence cannot be determined from the client implementation.

## Remaining questions

- **Runtime TPM responses.** umberFinchStep's TPM command templates, handles and proof ordering are static facts, but the bytes the chip returns are produced at run time. Nothing in the binary contains them. The meaning of the 40-byte closure result beyond the proof vector also remains untested.
- **Allowlist preimages.** `umberFinchAsk` checks 1,285 sorted 16-byte entries, each the first 16 bytes of `HMAC-SHA256(grant_key, "reach:" + query)` stored in reversed byte order. The keyed hash is one-way; recovered preimages came from enumerating candidate strings and descriptors (283 of 1,285, including all 152 Windows labels observed in the probe runs).
- **Signature table labels.** The three salted tables hold 146 tool, 10 agent and 27 port entries; their salts are known, but SHA-256 preimages only gave back 27/27 ports, 9/10 agents and 87/146 tools.
- **Container blocks 0, 2 and 3.** In 20.3155.1 only block 1 opens with the captured grant. The other three blocks do not decrypt with that key; the key that would open them is not in the client evidence, and how it is distributed is unknown.
- **The original compiler.** The image's structure is clear (function records, headers, salts, opcode table), but the language and toolchain that emitted it are not in the artifact.
- **What happens on the server.** The report leaves the client, base64url-encoded, and that is the last visible step. Risk rules, weights and decisions live on the other side and are not in anything we can read.
- **Why 20.3155.2 dropped it.** LiteLoaderCC's update records the removal and gives no reason.
- **Host paths not exercised.** Whether the native hardware-key path (`d39`, `NCryptSignHash`) is reached from the step future is unproven; three of the 29 X_* host action ids (`X_NEW`, `X_DELETE`, `X_INSTANCE`) have call sites in the wasm but are absent from the worker's host action map (`M`); whether that is intentional or unfinished is unknown.

<!-- FIGURE 11: Figure 11. Probe coverage across probes 3 to 9: actions, asks, and allowlist overlap. -->

## Appendix A: evidence, glossary, references

### Artifact hashes

| artifact | size | sha256 |
|---|---:|---|
| 20.3155.1 `umber-finch.bin` | 255,597 | `9f95cf5235891c154b92b2ab55afce0bc15e7ec924621aa1d5cce6fa2f3a3a08` |
| 20.3155.1 `program.wasm` | 61,712 | `1efe5bdff8112c22eb6af7cbac356b2c5585b07c06afbed8757a876b9c7ae896` |
| 20.3155.1 `program.wat` | 582,554 | `ad27510d223c4e11f69b46cccd3ae5d85d5ae5010039443d6d01a48f99f8a7e7` |
| 20.3155.1 `descriptor.json` (pretty-printed) | 1,200 | `e4fd4661e4a2241767f32e4212c0229d31b16d5fe7aaf0898693732d365a1892` |
| 20.3155.1 decrypted descriptor (raw, in container) | 814 | `382ddf097937deeb97b53c0b6e95d3b89ae5b074ae52e35845d3b0ad389dd554` |
| 20.3155.1 unpacked memory image | 2,031,616 | `42ec9cdd6ab4ec668bcd954682f0eddc66bac7e249f07d06b03ee5f8a4f8df33` |
| 19.39161.4 `umber-finch.bin` | 191,337 | `141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429` |
| 19.39161.4 `program.wasm` | 61,447 | `d74a24a070e603ddfb32c0dc20789f7737dc9a6799eb7be7812a790699c82ca8` |
| 19.39161.4 unpacked memory image | 2,031,616 | `47ac8678af8bd1b19c065d7b8b35917a05eb69362d669725872f69af68d158b5` |

The container, module and descriptor fingerprints come from LiteLoaderCC’s evidence. The memory-image hashes come from our extraction. Two stale entries in the upstream checksum file are documented in the companion repository.

### Further material

The companion repository includes the [185-field index](https://github.com/voidlet/umber-finch/blob/main/fields.tsv), [outer field mapping](https://github.com/voidlet/umber-finch/blob/main/fields.md), [opcode table](https://github.com/voidlet/umber-finch/blob/main/opcodes.md), [descriptor reference](https://github.com/voidlet/umber-finch/blob/main/descriptors.md) and [decoded regex programs](https://github.com/voidlet/umber-finch/blob/main/regex.md).

The original evidence is from [LiteLoaderCC](https://github.com/LiteLoaderCC/claude-risk-control-report/tree/384a163e) and the decompilation from [66hh](https://github.com/66hh/UmberDecompiler/tree/b3d906a2). Their respective licences are retained in the repository.

### Glossary

- **outer wasm / interpreter.** `program.wasm`, 140 functions. Unpacks the nested image and runs the inner-VM dispatcher (func 68). It also marshals every call into and out of the inner VM.
- **inner VM / bytecode image.** 680 function records in the unpacked memory (`mem.bin`), 78 valid opcodes, 1,398 strings.
- **descriptor.** JSON inside the container. Gives the ABI memory map (`OUT`, `A`, `B`, `STAGE`), tag codes, host action ids.
- **grant.** Server-issued blob. First 32 bytes are the AES-256-GCM key that opens the container.
- **field id.** An 8-hex label (`"0b9559ed"`) naming one report field. The report JSON has `c` (challenge), `v` (values), `e` (errored ids).
- **probeCtx.ask(name, arg).** Host function the program calls to reach native queries; backed by `native.umberFinchAsk`.
- **cryptoCtx.** Host object with `agree` (P-256 ECDH), `pad` (AES-256-CTR), `random`.
- **umberFinch exports.** `umberFinchAsk`, `Now` and `Step`: the three native exports specific to umber-finch. `Step` is the TPM 2.0 attestation path.

## Research at a glance

| Step | Input | Analysis | Result |
|---|---|---|---|
| 1 | `umber-finch.bin`, 255,597 bytes, plus a captured `grant` | AES-256-GCM open each candidate block with `grant[0:32]` | block 1 opens: descriptor (814 B) plus `program.wasm` (61,712 B) |
| 2 | `descriptor.json` | read the `c` map and the name table | memory offsets (`OUT=288`, `A=304`, `B=1096`, `STAGE=1304`), value tags, host action ids |
| 3 | `program.wasm` | `wasm2wat`, look at imports/exports | three imports (`KS`, `Ef`, `el`), five exports (`Ay`, `Le`, `vl`, `q`, `xp`), 140 functions |
| 4 | the same wasm | call `xp` twice in a sandboxed shim | 0, then `444984`: a nested image was unpacked into linear memory (2,031,616 B) |
| 5 | the unpacked memory | apply the position mask, read the pointer tables | 1,398 strings at `13976`, 680 function records at `46871`, a table at `157008` |
| 6 | the function records | read the 4-byte headers | `[numParams, numSlots, reserve, flags]` and a code span per function |
| 7 | func 68, the dispatcher | read the switch, then the operand decode | 95 opcode slots, 78 valid, one XOR salt per operand field |
| 8 | the 680 functions | disassemble and decompile | the inner program: bootstrap `f0`, an entry closure, 185 field accessors |
| 9 | the program's calls out | read the ABI windows and the host actions | 29 X_* action ids (26 wired), `probeCtx.ask`, `cryptoCtx` |
| 10 | the report path | follow the crypto helper and the seal | keyed hash, AES-CTR pad, P-256 ECDH, 8,291-byte envelope, 1,692-byte body |
| 11 | the native addon | list the N-API exports, read `umberFinchStep` | 385 N-API properties, HMAC allowlist of 1,285 entries, TPM 2.0 attestation producing a 7-part proof |
| 12 | the old version | diff 19.39161.4 against 20.3155.1 | same shape, 1,392 strings, 14,092 instructions, tables at other offsets |

## Reproducing the analysis

The [research repository](https://github.com/voidlet/umber-finch) contains format notes, reconstructed field and function names, and static extraction tools. It does not redistribute the complete decompiled program, encrypted container, decrypted WebAssembly, captured grants, device reports or memory dumps.

If you have an authorized local copy of the already-decrypted module and descriptor, the unpack-only harness materializes its memory without implementing the native probe interface. The extractor then reads the bytecode records without executing the inner collection program. Both versions can be processed with the same tools.

See the [reproduction guide](https://github.com/voidlet/umber-finch/blob/main/reproduce.md) for prerequisites, commands and expected hashes.
