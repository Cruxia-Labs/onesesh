# Pure experience extraction

`experience.py` is a byte-for-byte copy of the inspected historical source:

- Original: `<workspace>/work/foundation-state-20260919/experience.py`
- Original and extracted SHA-256:
  `ede2c8141ad94741f49c27383096a3d42b9da382927a28a94364ae3e4b53a566`
- Extraction date: 2026-10-10
- Serialized schema remains `foundation-experience-v1`.

The original was read as source, never imported or executed. It has only
standard-library imports (`dataclasses`, `hashlib`, `json`, `typing`, and the
annotations future). No historical output, checkpoint, private data or
dispatcher was accessed. The original is unmodified. New package exports point
only to the extracted module; no historical path is used at runtime.

The retained API comprises SourceNode, Declaration, World, InferenceEvent,
ObservedEvent, ProposedAction, Question, VerifiedOutcome, InferencePacket,
Episode, split_for and assert_split_isolation. Dataclass module identity now
belongs to the installed package; compatibility with historical pickle/module
names is neither provided nor tested. JSON identities and serialization are
unchanged. No numeric, model, optimizer or checkpoint functionality is included.

Tests use synthetic episodes, explicit expected JSON packets and independent
hash calculations, plus the exact source hash. They do not execute a historical
module to manufacture an oracle. A fresh isolated interpreter imports a staged
copy containing only the installed package boundary while an audit hook rejects
external file opens, filesystem writes, network and subprocess operations.

This is a structural information boundary, not semantic leakage detection or an
admission certificate. Source/event/question prose still requires an independent
leakage review. Semantic-group assignment must be independently checked; the
hash split alone neither discovers equivalence nor guarantees balanced data.
Direct InferencePacket construction retains the historical validation surface;
Episode.inference_view supplies the checked episode-prefix projection.

This prospective package is not yet included in a new qualified source closure,
wheel or worker image. No OLMo model loading, three-update lifecycle, fresh-process
checkpoint recovery, provider integration or scientific advantage is claimed.

## Complete-input adapter extraction154

`input_adapter.py` comes from historical
`<workspace>/work/foundation-state-20260919/input_adapter.py`, SHA-256
`dd4d3e0a020dc557edfebebc5333e3659a9a3dfbc4e0aea8311f4ad2a9c9ab74`.
Its only two source changes are import targets:

1. `experience` becomes package-relative `.experience`.
2. The lazy `native_model.digest` import in `restore` becomes the package-relative
   `.history_identity.digest` import.

Reversing those two replacements yields the exact original file hash. No policy,
input/node/history identity, truncation behavior, graph grouping, tokenizer call
or retained-state algorithm is changed. Historical adapter remains untouched.

`history_identity.py` extracts the exact three-line `digest` function at historical
`native_model.py` lines44–46, source SHA-256
`6ba4804ee5a6a975a48846d5a0e4ada9d05b9c66bc11dceed2432c3f426688cb`.
The original numerical module was inspected only as text, not imported. Importing
it would eagerly load Torch and two external-workspace dependencies; the new
helper imports only hashlib/json. Its default `ensure_ascii=True` is deliberately
preserved, unlike the adapter's own Unicode-preserving `_digest`. Future numerical
extraction must reuse this helper, not independently redefine the history hash.

Synthetic tokenizers and non-numerical recording model/state objects test complete
decoder input, token limits, graph/prefix identities, preparation, forward-only
advancement, explicit branching and exact-history restoration. These doubles
implement no tensors, checkpoint loading or neural computation. The clean-import
case stages only the package boundary and compiles a synthetic packet in a fresh
isolated process, rejecting external file opens and side effects after stdlib
bootstrap. Historical module names and numerical packages remain unloaded.

Adapter-provided model/tokenizer objects are still trusted collaborators; this
extraction does not sandbox them or claim to validate arbitrary forged dataclass
instances. The native receipt contract must be qualified with the future real
model extraction. No OLMo training, model loading, neural restoration, fresh
checkpoint recovery, release activation or image qualification is claimed here.

## Shared full-checkpoint extraction155

`full_checkpoint.py` is a byte-identical copy of
`<workspace>/work/representation-learning-20260915/joint_pretraining/checkpoint.py`.
Original and extracted SHA-256:
`28a51db08207524fc608b49281b4ec32b0dcbec83e65fd0845771a2a04e52f50`.
Historical code was read only as source, never imported/executed; no historical
checkpoint was read. The extracted module requires already installed Torch and
retains the original `joint-full-checkpoint/1` format and full implementation.

Real, freshly generated tiny CPU modules and exact AdamW (ordinary and AMSGrad)
exercise parameters, frozen parameters, tied Parameter objects, persistent and
nonpersistent buffers, module modes, optimizer moments/steps/groups, Python and
Torch CPU RNG, update step/generation/cursor. Separate fresh processes compare
an uninterrupted third update with two updates followed by save/load and the
next update. They use synthetic tensors only, not OLMo or historical weights.
Corruption, changed identities, ownership, modes, invalid RNG/cursor, incomplete
directories and direct symlinks are tested before destination/RNG mutation.

Preserved limits requiring explicit later integration decisions:

- This is local integrity, not authentic custody. Expected bindings/configuration
  and the artifact's outer authenticated identity remain caller responsibilities.
- `torch_version` is recorded but not checked during load. Python container
  equality accepts bool/int equivalence in bindings/configuration; neither is an
  exact typed runtime identity gate. Tests preserve and expose these gaps.
- Only Python global RNG, Torch CPU RNG and available CUDA RNGs are recorded.
  NumPy, dedicated generators and external sampler state require separate caller
  custody; the cursor is metadata, not executable sampler restoration.
- Gradients are not saved; loading clears parameter gradients. Callers must save
  at a completed update boundary and serialize saves, loads and training.
- No CUDA, OLMo-scale, distributed, concurrent/adversarial filesystem or post-check
  device-failure rollback qualification is provided. Ancestor-path/TOCTOU
  hardening and directory-fsync crash guarantees are not added by this copy.

The episode-level checkpoint wrapper, real numerical model extraction and clean
language runtime remain unfinished. This package has not been activated in a
qualified wheel, image, runtime release or provider job.

## Typed full-checkpoint successor157

`full_checkpoint_v2.py` is a separately versioned successor to the exact155
extraction. Version1 and historical source remain unchanged. The new format is
`joint-full-checkpoint/2`; there is no implicit version1 migration.

Both save and load require explicit `expected_torch_version`. This must equal
the executing `str(torch.__version__)` exactly, and load requires the same exact
manifest field. This checks a Torch version string, not complete runtime,
hardware, device, kernel, deterministic-algorithm or source compatibility.

The actual loader parses and checks one manifest body with duplicate-object-key
and nonfinite-number rejection. Canonical JSON comparisons distinguish bool/int,
int/float and signed zero for bindings/configuration, model structure and
optimizer ownership/options. Strict metadata accepts only exact JSON-native
types with string dictionary keys, a 1 MiB encoded bound and depth 64 bound.
Caller tuple/set/subclass/non-string-key coercion is forbidden.

One explicit internal exception converts exact native AdamW `betas` tuples into
JSON lists for metadata comparison; the actual Torch optimizer payload retains
the tuple unchanged. No other optimizer option or caller binding is coerced.
Numerical tensor hashing, model discovery, RNG validation and state-copy order
remain those of version1. Fresh generated CPU fixtures test valid loads and exact
continuation through version2 plus rejection before tensors, gradients,
optimizer, modes and global Python/Torch RNG mutation.

Local custody, authenticity, filesystem TOCTOU/ancestor paths, exceptional
post-validation rollback and caller-serialized updates remain unresolved by this
change. RNG scope is unchanged. No OLMo weights, neural language lifecycle,
historical checkpoint migration, cloud execution, image or release is qualified.

## Native numerical package extraction159

`native_model.py` is extracted from historical
`<workspace>/work/foundation-state-20260919/native_model.py`, SHA-256
`6ba4804ee5a6a975a48846d5a0e4ada9d05b9c66bc11dceed2432c3f426688cb`.
The historical module was read as text only and remains unchanged. Its dynamic
cross-workspace loader is replaced by explicit relative imports of the exact
packaged encoder, decoder and history digest. No historical path is a runtime
dependency. Reversing those imports and the explicit source-identity changes
recovers the exact original whole-file SHA in the dedicated test.

The expected local dependency hashes are encoder
`f79f137ad5b5f93c164777b8c8b78b4a123f4a8df2ab2b7228044b780f98a199`, decoder
`6887582a21a45a1a4b365bf6a2c2fe313cba5ea323d19a80b8f700f34c7faa8d` and history
helper `2155a5537ee98e48528ceeb4fdd29644ea2166260ef49d7762da2db9d0abb56e`.
They are checked before import. Implementation identity binds their actual local
hashes and the new native-module hash under `olmo-lifecycle-native-package/1`.
Constructor and content-identity calculation recheck this captured source map;
editing a loaded file refuses instead of assigning old Python code a new source
identity. This requires source files in the installed package, supports read-only
files, and is local integrity rather than authenticated release custody or
concurrent-filesystem protection. Arbitrary in-process module/function mutation
is not a supported execution surface.

Source projection, recurrent update, relational processing, reader insertion,
cache binding, branching, generation and inference-state tensor serialization
are otherwise unchanged. Model content identity deliberately changes. Although
the inference-state format remains `foundation-native-state/2`, this extraction
does not claim historical model/state compatibility or silently migrate states.
Training resume remains the separate full-checkpoint interface; saved native
inference state detaches gradients and is not a mid-unroll checkpoint.

The dedicated31-case qualification constructs real randomly initialized
`transformers.Olmo2ForCausalLM` models (two layers, width16, vocabulary256) using
installed Transformers5.2.0 and Torch2.10.0 on CPU. No pretrained weights or
tokenizer are loaded. Real tensor gradients, HF cache ownership, bounded complete
generation, immutable parent state, inference save/load, hash/model/tokenizer
refusal and packaged input-adapter restoration are exercised. A fresh isolated
process imports a staged read-only package, constructs OLMo2 and generates two
tokens with no external-workspace reads or forbidden operations after dependency
bootstrap. Its byte tokenizer is explicitly synthetic, not an OLMo tokenizer.

Caller-read-only tensor state, serialized updates, safe authenticated artifact
custody, file read/load TOCTOU, exact complete runtime pinning and bounded process
execution remain caller responsibilities. The decoder checks time between
forwards, not within a forward. No pretrained OLMo-2-0425-1B lifecycle, numerical
advantage, three-update workload, GPU/distributed execution, release activation,
new wheel or image qualification follows from these tiny local tests.

## Packaged episode checkpoint and same-read cursor extension162

`episode_checkpoint.py` is a prospective successor to historical
`<workspace>/work/foundation-state-20260919/checkpoint.py`, SHA-256
`c404e48238a1e774d1d4eaeb155553f7f6f61137400e5086b0321d0b81afd9d7`.
Historical code was inspected as text only and remains unchanged. The new
wrapper uses the packaged exact NativeModel and typed full-checkpoint-v2 rather
than dynamically importing shared code from a historical workspace. Its config
schema is `foundation-episode-boundary-checkpoint-v2`; it binds its own source,
the exact shared source and NativeModel's composite implementation identity.
These readable local source files are checked at import/config construction.

The unreleased full-checkpoint-v2 gains one optional `expected_cursor` load
argument. Omission keeps the existing interface behavior. If supplied, the
existing strict cursor validator and typed canonical JSON comparison check the
same already-parsed manifest cursor before any destination mutation or payload
deserialization. The episode wrapper requires that argument explicitly and
requires an exact integer `within_episode=0` on both save and load. It does not
preflight/re-read a separate manifest body. Other shared serialization, tensor,
optimizer, RNG and mutation-order code is unchanged; a source-reversal test
recovers the complete157 implementation SHA.

Shared v2 source before162:
`a42dd29dec700206f93de1e6e0261a9e382ccd7b144ef50c60f4959ad604281e`.
Shared v2 source after162:
`9b9647f9449d6920727f1382760721b13fb02bde011433a053909c4f1d5b2948`.
The157 byte snapshot/report/tests/results remain retained, not overwritten;
v1 remains unchanged. This is prospective source evolution, not release
activation or automatic historical checkpoint migration.

Only NativeModel config's known `read_layers` tuple converts to a JSON list.
The backbone config uses its own explicit HF
`to_json_string(use_diff=False)` serialization, including HF's normalization of
integer id2label keys and Torch dtype representations. Caller bindings and
training configuration are not JSON-coerced; tuples, non-string keys and
nonfinite values refuse. The explicit Torch version pin remains required and
is not a complete environment/device/source compatibility guarantee.

Thirty-three new tests plus the existing52 shared-v2 cases passed in the162
run. Real generated tiny OLMo2 models run two updates, save a completed-episode
checkpoint, then compare uninterrupted versus fresh-process third updates for
native, experience-text and source-continuation. Selected tensors, optimizer
moments/steps, next sampled inputs, loss/gradient norm, Python/Torch CPU RNG,
cursor and module modes match exactly. Native checkpoints include the interface;
the two backbone-only arms intentionally do not restore unused interface
weights. Complete episode state is rebuilt, not loaded as a live autograd graph.

Boundary/cursor/config/binding/runtime mismatches reject before model tensors,
gradients, optimizer, modes or RNG change. The single-manifest-read assertion
covers the wrapper plus actual loader. Children use generated episodes, a byte
tokenizer and installed random-initialized OLMo2, with a post-bootstrap audit
rejecting external file access, network and subprocess operations; none were
attempted in the bounded audited phases. No pretrained weights, history or
canonical state are accessed. Custody/authenticity, filesystem TOCTOU, other RNG
generators, parallel execution and exceptional device-failure rollback remain
caller obligations; no release/image/cloud or pretrained lifecycle is qualified.

## 168: prospective single-device CUDA BF16 lifecycle profile

The existing local lifecycle core now admits exactly CPU FP32 (`bf16=False`) or
an actual available, explicitly indexed NVIDIA CUDA device with native BF16
support (`bf16=True`, `including_emulation=False`). All model parameters remain
FP32 masters and all parameters/buffers must reside on the same selected
device. Integer buffers are not cast or mistaken for master parameters. The
caller assembles/moves the model; the lifecycle never enables backend flags,
casts weights, changes device visibility, initializes DDP, or substitutes a
device/precision fallback. Ambient caller autocast is rejected.

The trainer receives the selected BF16 flag. Native diagnostic preparation,
inference-state save/load/restore, history advance and every autoregressive read
are enclosed in one matching autocast context. The eight-token output reserve
and ungraded/capability-false engineering semantics are unchanged.

Runtime binding adds the CUDA/cuDNN build versions, selected device properties
and capability, visible device count, compiled architectures, deterministic and
warn-only settings, TF32/matmul/reduced-precision/SDP/cuDNN backend flags and
autocast cache policy. These are observations of caller settings, not a full
driver/environment attestation or permission to change them. Checkpoint source
identity changes explicitly; old checkpoints are not silently repinned.

Successful stage timing synchronizes the selected device immediately before
and after the operation. GPU allocated/reserved current and peak bytes are
separate from host process-lifetime RSS. GPU peaks are labeled as PyTorch
allocator statistics since process initialization or the caller's last reset;
the lifecycle never resets them. They exclude non-PyTorch GPU allocations and
other processes and are not isolated stage allocations. Failed stages preserve
the operation exception and do not publish successful stage telemetry. Inner
historical receipt timings remain host timings; only the outer lifecycle stage
timer adds CUDA synchronization.

Original164 lifecycle/test/provenance copies and existing164 report/inventory
remain unchanged in `/private/tmp/*before_cuda_168*` and the retained164 files.
The full-checkpoint-v2 and episode checkpoint sources are unchanged by168.
Forty-nine dedicated tests passed locally: the38 existing lifecycle cases plus
11 added profile/reporting/context cases. Real unavailable-CUDA admission
refused without fallback. Synthetic GPU telemetry/synchronization tests are
only plumbing tests, never successful CUDA admission. One real CPU BF16 private
diagnostic-helper test checks state-policy consistency but does not admit a
CPU-BF16 lifecycle profile. Native/text tiny-OLMo2 CPU FP32 fresh-process
continuation remains exact. No actual CUDA/GPU, pretrained model, cloud or
provider lifecycle is qualified. CUDA restart, numerical parity and resource
qualification remain pending on genuine allocated hardware. Shared checkpoints
still capture all visible CUDA RNG generators; caller owns visibility and
concurrent-generator custody.
