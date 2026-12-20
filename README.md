# evm-abi-rt

A clean-room decoder for the Solidity contract ABI and for EVM event logs, written in
[Rattle](../rattle/rattle). The library requests totality. The Linux x86-64 oracle reads
one binary request on stdin and writes one line on stdout. See [Proof status](#proof-status)
for the scope of the contracts and the evidence available for the 62 golden vectors.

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
recursive data types to prove anything about. The decoder follows the type descriptor with initial fuel 32.
A runtime budget of `4 × payload bytes + 1024` limits charges for repeated visits to
shared tails. See [Known limits](#known-limits) for what those charges omit.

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

## Contract sources

`specs/Abi.antt` defines the predicates used by the contracts in `src/`.
`proofs/Lib.antt` uses the default tactic and explicit list lemmas for word reads,
zero checks and low-64-bit extraction. See [Proof status](#proof-status).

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
and exact sign extension. Lenient mode follows alloy's non-validating decoder, which Nuthatch uses.
It doesn't check padding or alignment, it keeps the low 20 bytes of an address and the first N
bytes of a `bytesN`, and it prints the whole word of a `uintN` or `intN`. Nuthatch saturates such
values into its narrower `U64`/`I64` storage after decoding. Both modes refuse a `bool` other than
0 or 1, invalid UTF-8, and any offset or length that doesn't fit in the data.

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

This needs Rattle's compiler, built by its `bootstrap.sh` (so that `build/rattle` exists in the
Rattle checkout), and the Bazel version in `.bazelversion`. `MODULE.bazel` finds Rattle with
`local_path_override`, as Rattle's `tests/outside` does, at `../rattle/rattle`. If this repository
sits beside the `rattle` checkout, plain `bazel` commands work. If it doesn't, leave `MODULE.bazel`
alone and pass the checkout's path on every command instead:

```sh
RATTLE=--override_module=rattle=/path/to/rattle/rattle   # omit if ../rattle/rattle exists

bazel build //... $RATTLE                       # compile, and prove every contract of both crates
bazel test //... $RATTLE                        # the golden vectors, through both oracle builds
bazel test //:vectors_test $RATTLE              # just the debug oracle
bazel build //oracle:evm_abi_oracle.o3 $RATTLE  # an optimized build of the same source
bazel run //:evm_abi_rt.dev $RATTLE             # recheck only what changed while editing proofs
bazel run //:evm_abi_rt.dev $RATTLE -- --only decode-   # just the decoder's functions
```

The first build also checks Rattle's own `core` and `std`, which takes a few minutes; later builds
only redo what changed. Proofs run inside the Bazel actions (`Checking the contracts of` and
`Checking the theorem of`), and the build fails if any goal is left open.

Inspect the build log and verdicts for axioms. Run the debug executable with:

```sh
tools/run_vectors.sh bazel-bin/oracle/evm_abi_oracle vectors
```

The Python model can test the runner independently of Bazel:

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
the vector tests and the `rules_shell` dependency.

## Proof status

**Measured at baseline 5c502ab.** The clean build stopped during registry access for
`rules_shell/0.8.0/MODULE.bazel` with `Operation not permitted`. No prover verdict was
available. A source scan of `.rt` and `.antt` files found no axiom, admit, assume,
postulate or sorry declarations. This cannot establish an axiom-free build.

**Inferred from source.** Every public function below inherits `#![total]` from
`src/lib.rt`. T means termination and freedom from panic under the function's
preconditions. The two decoder entry points have no preconditions on their slices.
The table reports additional contracts on success unless otherwise indicated.

| Public functions by source module | Contract and intended property | Status |
|---|---|---|
| decode::decode_params, event::decode_event | T, return Ok or Err for arbitrary descriptors and bytes | UNVERIFIED |
| decode::value | T given an in-range position, descriptor cursor advances within bounds | UNVERIFIED |
| decode::element | T given ordered in-range base/head, HeadInside on success | UNVERIFIED |
| error::Code::number | T, code in 1..15 | UNVERIFIED |
| error::Code::name, error::Code::is_frame, types::is_value_type, utf8::valid | T only | UNVERIFIED |
| error::fail | T, excludes Ok | UNVERIFIED |
| render::budget_for, render::describe | T only | UNVERIFIED |
| render::Sink::new | T, initial budget equals argument | UNVERIFIED |
| render::Sink::charge | T, subtract units on Ok, preserve budget on Err | UNVERIFIED |
| render::Sink::byte, text, hex, quantity, decimal | T, preserve budget | UNVERIFIED |
| render::digit | T for inputs below 16, lowercase ASCII digit formula | UNVERIFIED |
| types::tag, fixed_count, width | T, descriptor bytes available, positive count or width in 1..32 where applicable | UNVERIFIED |
| types::add_heads, times_heads | T for capped inputs and positive multiplier, capped result at least as large as each head operand | UNVERIFIED |
| types::shape | T, advances within descriptor, head in 32..HEAD_CAP, dynamic implies 32 | UNVERIFIED |
| word::load | T, exact 32-byte slice or insufficient room | UNVERIFIED |
| word::zeros, ones | T for a valid range, only zeros promises all-zero bytes when true | UNVERIFIED |
| word::low64, offset, prefix | T for 32 bytes, numeric equality and range on success, strict offset alignment | UNVERIFIED |
| word::padding, negate | T (32-byte input for negate), padding formula and result below 32 for padding | UNVERIFIED |

In `proofs/Invariants.antt`, recursion sizes are fuel for shape, 4 × fuel for value,
4 × fuel + 1 for element and 4 × fuel + 2 for same and fields. Loop measures count
remaining bytes (hex, quantity, zeros, ones, low64, negate), digits (both decimal
loops), elements (times_heads, shape, same, fields, both event_into passes), or
UTF-8 input and continuation bytes (both valid loops).

The nine private functions in `oracle/src/main.rt` inherit `#![never_panics]`
(UNVERIFIED). `oracle/proofs/Invariants.antt` gives read_frame and u32_be loop
invariants without termination measures. The three `#[unconfined]` functions are
read_frame, emit and main. They permit external I/O effects. Reads on fd 0 and
writes on fd 1 may block or fail. No contract guarantees a line reaches the caller.

### Known limits

* **Output size — UNVERIFIED.** Let B = 4n + 1024 in mathematical integers, with
  n = data length plus topic bytes for events. A candidate goal on every path,
  including partial output before Err, is `len(out) ≤ 128 B + 128` for a fresh decoder.
  Prove budget_for(n) ≤ B including saturation and start with an empty vector.
  For value and element, prove remaining budget never increases and
  `Δlen + 1 ≤ 128 × spent` on success, `Δlen ≤ 128 × spent` on failure.
  The spare byte on success pays for a following comma, even if the next child fails.
  Carry that credit through same and fields. A container spends one unit for its
  delimiters. Reserve the additive constant for the empty tuple or event envelope.
  This requires length contracts for byte (+1), text (+length), hex (+2 × length),
  quantity (at most 3 + 2 × length) and decimal (at most 20), plus preservation of
  output by charge. Current contracts omit these facts. No prover run reached this goal.
* **Work and peak memory — UNVERIFIED.** The guard charges values and byte contents.
  Descriptor rescans in shape, UTF-8 validation before charge in bytes_value, vector
  capacity, reallocation and stack use require separate accounting. A cost theorem
  must include descriptor length and topics as well as payload length. Neither
  termination nor a logical output length bound supplies an RSS guarantee.
* **Functional correctness — tested only in the Python model here.** No full ABI
  relation specifies acceptance, rejection, error offsets, canonical text, UTF-8,
  strict padding, event topics or equivalence to another decoder. The library
  cannot establish how a caller classifies errors or retries them.

### Shared-tail regression cases

Each of d array levels has width k. All sibling offsets share the next block.
The payload takes 32 × (1 + d × (1 + k)) bytes for k^d logical leaves.
The root tuple also costs one unit. Measured with the Python model, all three
exit with status 1. Native O0/O3 time and peak RSS are UNVERIFIED.

| d × k | Payload bytes | Budget | Model line | Native seconds / peak RSS |
|---|---:|---:|---|---|
| 8 × 4 | 1,312 | 6,272 | `err 15 budget_exceeded @1152` | unavailable |
| 5 × 8 | 1,472 | 6,912 | `err 15 budget_exceeded @1376` | unavailable |
| 3 × 1000 | 96,128 | 385,536 | `err 15 budget_exceeded @68832` | unavailable |

`tools/make_frame.py --raw '(uint8)' 0x01` builds a deliberately short parameter
frame. Supply a full ABI word for a valid uint8. The vector runner needs Python 3,
timeout and prlimit. The largest fixture stores depth and width in a .nested file.

```sh
python3 tools/amplify.py 3 1000 --raw > shared.frame
for exe in bazel-bin/oracle/evm_abi_oracle{,.o3}; do
    /usr/bin/time -v timeout 30 prlimit --as=3221225472 --cpu=30 "$exe" < shared.frame
done
```

## Layout

```
Rattle.toml, Rattle.lock   shed manifest and lockfile
MODULE.bazel               Bazel module; @rattle via local_path_override
BUILD.bazel                crate evm_abi_rt (rattle_library), the oracle alias, the vector tests
src/                       lib.rt, decode.rt, event.rt, types.rt, word.rt, utf8.rt, render.rt, error.rt
specs/                     Lib.antt (what clauses see), Abi.antt (definitions), Lemmas.antt
lemmas/                    Words.antt: lemmas that other crates may import
proofs/                    Lib.antt (default tactic, hand proofs), Invariants.antt (invariants, measures, sizes)
oracle/                    crate evm_abi_oracle (rattle_binary, and .o3), in its own Bazel package
  src/main.rt              frame parsing and I/O
  specs/ proofs/
vectors/                   NAME.hex (frame) and NAME.expected (line, status); README.md indexes them
tools/                     abi_vectors.py (encoder, model, Keccak, generator), model_oracle.py,
                           run_vectors.sh
.github/workflows/ci.yml   checks the vectors against the Python model (CI has no Rattle)
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
