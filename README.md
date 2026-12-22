# evm-abi-rt

A clean-room decoder for the Solidity contract ABI and for EVM event logs, written in
[Rattle](../rattle/rattle) so that its safety and termination are proved. It is also a standalone
oracle that reads stdin and writes stdout, for differential testing of
[Nuthatch](https://github.com/nuthatch-org/nuthatch)'s alloy-based decoding.

- **`evm_abi_rt`** (the package root: `src/`, `specs/`, `lemmas/`, `proofs/`) is the library: a head/tail ABI decoder and an event log decoder. It is
  `#![total]`, so each function is proved never to panic and always to return, on every input.
- **`evm_abi_oracle`** (`oracle/`) is a Linux x86-64 executable that takes one binary request frame
  on stdin and prints one line of canonical text. It calls no foreign code, so Rattle's verdict on
  the executable covers all of its machine code.
- **`vectors/`** holds 59 golden vectors: real-world event logs, dynamic and nested types, and
  adversarial payloads, each with the exact line and exit status that the oracle must produce.

> **Status (v0.1.0).** The code, contracts, specs, loop invariants, measures and Bazel targets are
> complete, but **nothing here has been compiled or proved yet**. Rattle's compiler was still
> bootstrapping when this was written, so read every "proved" below as "what the build will prove
> once it passes". The golden vectors *are* checked: they agree with an independent Python encoder
> and with a line-by-line Python model of the decoder (`tools/abi_vectors.py`). See
> [Proof status](#proof-status) for what is likely to need work on the first build.

## Architecture

```
            stdin: request frame                          stdout: one line
                    │                                            ▲
┌───────────────────┼────────────── evm_abi_oracle ──────────────┼──────────────┐
│  read_frame ── run: parse frame (magic, kind, flags, descriptor, topics, data)│
│  #![never_panics], #[unconfined] only for read(0) / write(1)    │             │
└───────────────────┼─────────────────────────────────────────────┼─────────────┘
                    ▼                                             │
┌──────────────────────────────── evm_abi_rt (#![total]) ───────────────────────┐
│  event::decode_event ─┬─ topics: value types in place, the rest as hashes     │
│                       └─ data:   decode::element per non-indexed parameter    │
│  decode::decode_params ── decode::value ⇄ same / fields ⇄ element  (fuel ≤ 32)│
│  types::shape (descriptor → end, dynamic?, head size; saturating)             │
│  word::load / offset / prefix / zeros   utf8::valid   render::Sink (budget)   │
└───────────────────────────────────────────────────────────────────────────────┘
```

The decoder never builds a value tree. It streams canonical text into a `Sink`, so it has no
recursive data types to prove anything about. Its recursion follows the **type descriptor** and
never the payload: each recursive call spends one unit of `fuel`, which starts at 32. An offset can
point anywhere, backwards at its own head or into another value's tail, and decoding still returns,
because it can only re-read bytes and never loop. A work budget of `4 × payload bytes + 1024`
units bounds how much a short payload can make the decoder do through overlapping offsets.

| Module | What it does |
|---|---|
| `src/types.rt` | Reads descriptors and computes each type's `Shape`: where its descriptor ends, whether it's dynamic, and its head size, saturated at 2^40 |
| `src/word.rt` | Reads a 32-byte word only after a bounds check. Offsets and lengths are refused unless they fit in 64 bits. Also checks padding and alignment |
| `src/decode.rt` | The head/tail decoder. Every element of a tuple, fixed array or dynamic array goes through `element`, which checks that its head is in bounds and follows its offset relative to the sequence's base |
| `src/event.rt` | Checks topic counts, decodes indexed value types from topics and reports hashed ones, and decodes the data as the tuple of non-indexed parameters |
| `src/utf8.rt` | RFC 3629 validation, with no overlong forms, surrogates or code points above U+10FFFF |
| `src/render.rt` | The canonical text and the work budget |
| `src/error.rt` | The 15 structured error codes |
| `oracle/src/main.rt` | Frame parsing and stdin/stdout I/O |

## What is proved

Building runs AnTT over every contract in `src/` and fails unless all of them check (see
[Proof status](#proof-status) for how far that is today). `specs/Abi.antt` defines the
vocabulary, and the contracts that use it are in the `.rt` files.

| Property | How |
|---|---|
| **Memory and bounds safety** on untrusted calldata and logs | Rattle has no run-time bounds checks: every `data[i]` and `&data[a..b]` is a proof obligation. `word::load` promises `specs.Fits pos 32 (length data)` and `w ≡ specs.word_at data pos`. `decode::element` promises `specs.HeadInside base head size (length data)` before any caller advances past a head |
| **No offset or length wraparound** | Every `+`, `-` and `*` is an overflow obligation. Offsets and lengths come only from `word::offset` and `word::prefix`, which promise `n ≡ specs.low64 w` and `n ≤ 2^64 - 1`, or refuse the word if its top 24 bytes aren't zero. Each is compared with the bytes that remain (`len - base`) before it is added to anything. Head sizes saturate at `specs.HEAD_CAP` (`types::add_heads`, `types::times_heads`) |
| **Termination** on malformed, cyclic, overlapping or truncated offsets | The crate is `#![total]`. Recursion is measured by `fuel` (`proofs/Invariants.antt`: `value = 4·fuel`, `element = 4·fuel+1`, `same`/`fields = 4·fuel+2`, `shape = fuel`), and every loop has a measure. A dynamic array's length is checked against `(len - base) / head` before the loop, and `types::shape` proves `32 ≤ head` |
| **Word alignment and head/tail invariants** | `types::shape` promises that a dynamic type's head is exactly 32 bytes and a static type's head is at least 32. Strict mode refuses unaligned offsets (`specs.Aligned`), non-zero padding after `bytes`/`string` contents (`specs.padding`), and dirty high bits in `uintN`, `intN` (sign extension), `address`, `bytesN` and `function` |
| **Never panics, zero FFI** | The oracle is `#![never_panics]`. Its only I/O is `std::io::read` on stdin and `std::io::write_all` on stdout, and it is `#[unconfined]` only in the three functions that make those calls. With no `cc_deps` or `rust_deps`, its verdict (`IsCompiledFrom`) covers the whole executable |

What it does **not** prove (yet): that the text it prints is *the* ABI decoding of the payload.
That functional claim would need a spec of the full ABI. The golden vectors and the Python model
cover it by testing instead.

## Wire protocol

All integers in the frame are big-endian.

```
offset  size  field
0       4     magic "EABI"
4       1     version = 1
5       1     kind: 1 = parameter list, 2 = event log
6       1     flags: bit 0 = STRICT; every other bit must be 0
7       1     reserved = 0
8       2     D: descriptor length
10      D     descriptor
kind 1: 4 bytes data length N, then N bytes of ABI-encoded data
kind 2: 1 byte topic count T (0..=4), then T × 32 bytes of topics, then 4 bytes data length N and
        N bytes of data
```

Nothing may follow the data, and a frame may be at most 16 MiB.

### Type descriptors

| Bytes | Type |
|---|---|
| `01 n` | `uint(8n)`, n in 1..=32 |
| `02 n` | `int(8n)`, n in 1..=32 |
| `03` | `address` |
| `04` | `bool` |
| `05 n` | `bytesN`, n in 1..=32 |
| `06` | `bytes` |
| `07` | `string` |
| `08` | `function` (`bytes24` on the wire) |
| `10 T` | `T[]` |
| `11 kk kk T` | `T[k]`, k in 1..=65535 (big-endian) |
| `12 c T1 … Tc` | tuple, c in 1..=255 |

A **parameter list** (kind 1) is one tuple descriptor, such as `12 02 03 01 20` for
`(address, uint256)`, and `12 00` for an empty list. Its data is that tuple's encoding, as in
calldata after the 4-byte selector, return data, or an event's data. Bytes after the encoding are
ignored. Nesting is limited to 32 levels.

An **event descriptor** (kind 2) is `anonymous` (0 or 1), the parameter count, and then, for each
parameter in declaration order, `indexed` (0 or 1) followed by its type descriptor. ERC-20
`Transfer` is `00 03 01 03 01 03 00 01 20`. A non-anonymous event needs exactly one topic more
than it has indexed parameters. The decoder reports topic 0, the signature hash, and doesn't check
it, since Nuthatch has already chosen the event by it.

### Output

One line on stdout, then the exit status:

| Line | Status | Meaning |
|---|---|---|
| `ok <value>` | 0 | Decoded |
| `err <n> <name> @<offset>` | 1 | The payload is refused |
| `err 1 frame @<offset>` | 2 | The frame is malformed |
| (nothing) | 3 | Reading stdin or writing stdout failed |

```
value   := tuple | array | scalar
tuple   := "(" [value ("," value)*] ")"
array   := "[" [value ("," value)*] "]"
scalar  := "u" BITS ":" qty            uintN; qty is 0x + hex with no leading zeros, 0x0 for zero
         | "i" BITS ":" ["-"] qty      intN; a negative value prints its magnitude
         | "address:0x" 40 hex
         | "bool:" ("true" | "false")
         | "bytes" N ":0x" 2N hex      bytesN
         | "bytes:0x" hex              bytes
         | "string:0x" hex             string, as its UTF-8 bytes, after validation
         | "function:0x" 48 hex
         | "topic:0x" 64 hex           an indexed bytes, string, array or tuple: the topic's hash
event   := "sig:0x" 64 hex " " tuple | "anonymous " tuple
```

Strings are printed as hex so that the output never needs escaping. A parameter list prints as a
tuple, and an event prints its parameters in declaration order, indexed or not. Here is a Uniswap V3
`Swap`, from `vectors/uniswap_v3_swap`:

```
ok sig:0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67 (address:0xe592427a0aece92de3edee1f18e0157c05861564,address:0xd8da6bf26964af9d7eed9e03e53415d37aa96045,i256:-0xb2bd8778,i256:0xde0b6b3a7640000,u160:0x5e01060ddc950df22ebdd0bb9800,u128:0x13f306a2409fc0000,i24:-0x31212)
```

### Error codes

The offset is a byte position in the data. For a refusal inside an indexed parameter, it is a
position within that topic. It is a descriptor position for `type` and `depth_exceeded`, and a
frame position for `frame`.

| n | Name | Meaning |
|---|---|---|
| 1 | `frame` | Bad magic, version, flags, counts, size or trailing bytes |
| 2 | `type` | Bad descriptor: an unknown tag, a bad width, an empty tuple or array, or leftover bytes |
| 3 | `truncated_head` | A head slot (a static value or an offset) runs past the data |
| 4 | `truncated_tail` | A length prefix, or (strict) the padding after contents, runs past the data |
| 5 | `offset_overflow` | An offset word ≥ 2^64 |
| 6 | `offset_out_of_bounds` | `base + offset` past the end of the data |
| 7 | `misaligned_offset` | Strict: offset not a multiple of 32 |
| 8 | `length_overflow` | A length word ≥ 2^64 |
| 9 | `length_out_of_bounds` | A length or element count larger than the remaining data |
| 10 | `invalid_bool` | A `bool` word other than 0 or 1 (in both modes) |
| 11 | `dirty_padding` | Strict: non-zero padding, or a broken sign extension |
| 12 | `invalid_utf8` | A `string` that isn't UTF-8 |
| 13 | `depth_exceeded` | A descriptor nested deeper than 32 |
| 14 | `topic_count` | Topics don't match the indexed parameters |
| 15 | `budget_exceeded` | Overlapping offsets would force too much work |

### Strict and lenient modes

Strict mode (flag bit 0) is the ABI as Solidity's encoder writes it: aligned offsets, zero padding
and exact sign extension. Lenient mode mirrors most of alloy's non-validating decoder (which Nuthatch uses):
it doesn't check padding or alignment, it keeps the low 20 bytes of an address and the first N
bytes of a `bytesN`, and it prints the whole word of a `uintN` or `intN` (Nuthatch saturates such
values into its narrower `U64`/`I64` storage after decoding). Both modes here refuse a `bool` other
than 0 or 1, invalid UTF-8, and any offset or length that doesn't fit in the data — note that alloy
itself (and therefore Nuthatch) is more permissive and accepts non-0/1 `bool` words as `true` and
decodes invalid UTF-8 strings lossily.

| Nuthatch `StorageKind` | Oracle text |
|---|---|
| `Address` | `address:0x…` |
| `U64`, `Word16`, `Word32` | `uN:0x…` |
| `I64`, `IWord16`, `IWord32` | `iN:[-]0x…` |
| `Bool` | `bool:…` |
| `FixedBytes`, `Bytes` | `bytesN:0x…`, `function:0x…`, `bytes:0x…` |
| `Str` | `string:0x…` (UTF-8 bytes) |
| `Json` (arrays, tuples) | `[…]`, `(…)` |
| `Hash32` (indexed dynamic) | `topic:0x…` |

## Building and verifying

This needs Rattle's compiler, built by its `bootstrap.sh` in `../rattle/rattle`, and the Bazel
version in `.bazelversion`. `MODULE.bazel` finds Rattle with `local_path_override`, as Rattle's
`tests/outside` does, so this repository has to sit beside the `rattle` checkout, or you edit that
path and the one in `.bazelrc`.

```sh
bazel build //...                         # compile, and prove every contract of both crates
bazel test //:vectors                     # run the proved oracle on every golden vector
bazel build //oracle:evm_abi_oracle.o3    # an optimized build of the same proved source
bazel run //:evm_abi_rt.dev               # recheck only what changed while editing proofs
bazel run //:evm_abi_rt.dev -- --only decode-   # just the decoder's functions
```

A passing build prints nothing about its proofs except axioms, and there should be none.
`bazel-bin/oracle/evm_abi_oracle` is the verified executable:

```sh
tools/run_vectors.sh bazel-bin/oracle/evm_abi_oracle vectors
```

Without Bazel or proofs, the Python model gives the same answers, and can test the runner:

```sh
python3 tools/abi_vectors.py check                 # vectors/ agree with the encoder and the model
tools/run_vectors.sh tools/model_oracle.py vectors # the runner, against the model
python3 tools/abi_vectors.py write                 # regenerate vectors/ after editing them
```

### With shed

`Rattle.toml` is this package's [shed](https://github.com/nuthatch-org/shed) manifest, and
`Rattle.lock` is its lockfile. shed names a package by its crate identifier, so the package is
`evm_abi_rt`, for the repository evm-abi-rt. The package root is that library crate, in shed's usual
layout, so these work as usual:

- `shed check` validates the manifest, the lockfile and the layout offline. It passes on this
  tree.
- `shed prove` runs `bazel build //...`.
- `shed dev` runs `bazel run //:evm_abi_rt.dev`.
- `shed build --unproved` calls `rattle build --unproved` directly, for fast iteration without
  proofs.

The package is `proved = true`, so shed refuses to add any unproved dependency to it. It has no
dependencies besides Rattle's `std`.

shed v0.1 manages one crate per manifest, but this repository has a second one, the oracle, in its
own Bazel package `oracle/`. So the BUILD files and `MODULE.bazel` are written by hand. Don't run
`shed sync` here: it would replace `BUILD.bazel` with a library-only one, and drop the oracle alias,
the `//:vectors` test and the `rules_shell` dependency.

## Proof status

`proofs/Lib.antt` sends every goal to Rattle's default tactic, `auto`. The code is written so that
most goals are linear facts that follow from a check just before them: each index and subtraction
is guarded, constant multiplications replace shifts where a value matters, and `low64` has a guard
that can never fire but keeps its multiplication linear. `proofs/Invariants.antt` gives each loop
its invariant and measure, and each recursive function its size. These are likely to need work on
the first build:

1. **Names.** Goal and invariant names (`word-low64`, `loop-index`, `render-impl-Sink-hex`, the
   `render-Sink` and `types-Shape` types in the size signatures) follow the conventions in Rattle's
   tests. The build prints the exact names of any that differ.
2. **Hand proofs.** Three functional claims are probably beyond `auto`:
   - `word::low64`'s `n ≡ specs.low64 w`, from its invariant
     `be_from value (drop index w) ≡ low64 w`. `lemmas/Words.antt` has `be_snoc` and `drop_step`
     for this.
   - `word::zeros`'s `specs.AllZero` result.
   - `types::times_heads`'s `a ≤ result`.
   If needed, any of these can be weakened to its bounds-only half without touching safety.
3. **Hidden parts.** Functions that take `&mut Sink` hold a `Vec<u8>`, and Rattle may ask their
   answers to take its hidden part.

## Layout

```
Rattle.toml, Rattle.lock   shed manifest and lockfile
MODULE.bazel               Bazel module; @rattle via local_path_override
BUILD.bazel                crate evm_abi_rt (rattle_library), the oracle alias, the //:vectors test
src/                       lib.rt, decode.rt, event.rt, types.rt, word.rt, utf8.rt, render.rt, error.rt
specs/                     Lib.antt (what clauses see), Abi.antt (definitions), Lemmas.antt
lemmas/                    Words.antt: lemmas that other crates may import
proofs/                    Lib.antt (default tactic), Invariants.antt (invariants, measures, sizes)
oracle/                    crate evm_abi_oracle (rattle_binary, and .o3), in its own Bazel package
  src/main.rt              frame parsing and I/O
  specs/ proofs/
vectors/                   NAME.hex (frame) and NAME.expected (line, status); README.md indexes them
tools/                     abi_vectors.py (encoder, model, Keccak, generator), model_oracle.py,
                           run_vectors.sh
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
