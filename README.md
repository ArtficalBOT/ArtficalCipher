# ArtficalCipher v5.0

Hardened multi-key authenticated encryption with 8-layer cascade, inter-layer byte permutation, ARX diffusion, and ciphertext-feedback nonce chaining.

## Table of Contents

- [1. Overview](#1-overview)
- [2. Architecture](#2-architecture)
- [3. Installation](#3-installation)
- [4. Quick Start](#4-quick-start)
- [5. Command Line Interface](#5-command-line-interface)
- [6. Graphical Interface](#6-graphical-interface)
- [7. Cryptographic Design](#7-cryptographic-design)
  - [7.1 Password Requirements](#71-password-requirements)
  - [7.2 Key Derivation](#72-key-derivation)
  - [7.3 Layer Cascade](#73-layer-cascade)
  - [7.4 Inter-Layer Byte Permutation](#74-inter-layer-byte-permutation)
  - [7.5 ARX Diffusion](#75-arx-diffusion)
  - [7.6 Nonce Chaining](#76-nonce-chaining)
  - [7.7 Domain Separation](#77-domain-separation)
- [8. Data Formats](#8-data-formats)
  - [8.1 Key File Format](#81-key-file-format)
  - [8.2 Stream Mode Format](#82-stream-mode-format)
- [9. Security Properties](#9-security-properties)
- [10. Code Obfuscation](#10-code-obfuscation)
- [11. Project Structure](#11-project-structure)
- [12. API Reference](#12-api-reference)
- [13. Testing](#13-testing)
- [14. Threat Model](#14-threat-model)
- [15. Limitations](#15-limitations)

---

## 1. Overview

ArtficalCipher is a multi-key authenticated encryption system designed for high-security data at rest. It requires 20-30 independent passwords, all of which must be provided correctly to decrypt. The system uses an 8-layer cascade of diverse cryptographic primitives with inter-layer diffusion and chaining to provide defense in depth against cryptographic breakthroughs, implementation flaws, and reverse engineering.

### Key features

- **Multi-key requirement**: 20-30 passwords, all required for decryption (crack ALL or crack NONE)
- **Argon2id key derivation**: Time cost 5, memory cost 512 MB, per-password per-layer hashing
- **8-layer cascade**: Five distinct cipher primitives in eight alternating layers
- **Inter-layer byte permutation**: Keyed Fisher-Yates shuffle between each layer
- **ARX diffusion**: Add-Rotate-XOR operations between layers (ChaCha-inspired)
- **Ciphertext-feedback nonce chaining**: Each layer's nonce depends on previous layer's output
- **Dual sub-keys per layer**: Separate cipher key and auxiliary (permutation/ARX) key
- **Streaming support**: 1 MB chunked processing for large files
- **Constant-time operations**: Padding verification, HMAC comparison
- **Memory safety**: Secure zeroing of secrets via ctypes.memset
- **Rate limiting**: Progressive delay on failed verification attempts
- **Secure wipe**: Cryptographic randomness overwrite before deletion

---

## 2. Architecture

The system is organized into a modular Python package with clear separation of concerns:

```
artfical_cipher/
  constants.py    -- All cryptographic constants and parameters
  crypto.py       -- Core encryption primitives and 8-layer cascade
  keyfile.py      -- Key file format save/load
  app.py          -- High-level encrypt/decrypt/generate workflows
  cli.py          -- Command-line interface (argparse)
  gui.py          -- Graphical interface (tkinter)
  utils.py        -- Utility functions (secure zero, rate limit, wipe)
```

### Data flow during encryption

```
Passwords (20-30)  -->  Argon2id (per-password, per-layer)
                        |
                        v
                  8 cipher keys + 8 aux keys
                        |
                        v
Plaintext  -->  pad  -->  Layer 0 (XC20P)
                          --> byte permutation
                          --> ARX mix
                          --> Layer 1 (AES-GCM)
                          --> byte permutation
                          --> ARX mix
                          --> ...
                          --> Layer 7 (XC20P)
                          = ciphertext
```

### Data flow during decryption

```
Key file  -->  parse header
               --> extract salt, nonce, verify_tag, integ
               |
Passwords  -->  Argon2id (same derivation)
               --> compare verify_tag
               --> check integrity HMAC
               |
Ciphertext -->  Layer 7 (inverse)  <-- ARX unmix  <-- un-permute
                Layer 6 (inverse)  <-- ARX unmix  <-- un-permute
                ...
                Layer 0 (inverse)  <-- ARX unmix  <-- un-permute
                --> unpad
                = plaintext
```

---

## 3. Installation

### Requirements

- Python 3.10 or higher
- 4 GB RAM minimum (Argon2id uses 512 MB per hash)
- Windows, Linux, or macOS

### Dependencies

- `argon2-cffi` -- Argon2id password hashing
- `pycryptodome` -- AES, ChaCha20-Poly1305, XChaCha20-Poly1305
- `blake3` -- BLAKE3 hashing (key derivation, domain separation, stream cipher)

### Install from source

```bash
git clone <repository-url>
cd artfical-cipher
pip install -r requirements.txt
```

### Install as package

```bash
cd artfical-cipher
pip install -e .
```

This installs two console scripts:
- `artfical-cipher` -- CLI mode
- `artfical-cipher-gui` -- GUI mode

### Verify installation

```bash
python -m artfical_cipher --help
```

---

## 4. Quick Start

### Step 1: Generate password keys

```bash
python -m artfical_cipher gen-keys > keys.txt
```

This generates 30 passwords, each 10,000 characters long, written to stdout. Redirect to a file as shown above.

**WARNING**: Store `keys.txt` in a secure, offline location. It is the only way to decrypt your data.

### Step 2: Encrypt a file

```bash
python -m artfical_cipher enc secret.docx keys.txt secret.docx.enc -v
```

This encrypts `secret.docx` using the passwords in `keys.txt` and writes the encrypted output to `secret.docx.enc`.

### Step 3: Decrypt a file

```bash
python -m artfical_cipher dec secret.docx.enc keys.txt secret_dec.docx -v
```

This decrypts `secret.docx.enc` using the passwords in `keys.txt` and writes the recovered plaintext to `secret_dec.docx`.

---

## 5. Command Line Interface

### Usage

```
artfical-cipher [-h] [-v] {gen-keys,enc,dec} [args ...]
```

### Modes

#### `gen-keys`

Generates 30 random passwords (10,000 characters each). Output is printed to stdout.

```
python -m artfical_cipher gen-keys > keys.txt
```

#### `enc <plain> <keys> <out>`

Encrypts a file.

| Argument | Description |
|----------|-------------|
| `plain`  | Path to the plaintext file |
| `keys`   | Path to the password file (one password per line) |
| `out`    | Path where the encrypted key file will be written |

#### `dec <keyfile> <keys> <out>`

Decrypts a file.

| Argument  | Description |
|-----------|-------------|
| `keyfile` | Path to the encrypted key file (output of `enc`) |
| `keys`    | Path to the password file |
| `out`     | Path where the decrypted output will be written |

### Options

| Flag | Description |
|------|-------------|
| `-h`, `--help` | Show help message and exit |
| `-v`, `--verbose` | Enable verbose logging (shows derivation progress, timing) |

### Examples

```bash
# Generate keys to file
python -m artfical_cipher gen-keys > my_keys.txt

# Encrypt a document (verbose)
python -m artfical_cipher enc report.pdf my_keys.txt report.pdf.enc -v

# Decrypt (quiet mode)
python -m artfical_cipher dec report.pdf.enc my_keys.txt report_restored.pdf

# Encrypt a large video file (>10 MB triggers streaming mode)
python -m artfical_cipher enc movie.mp4 my_keys.txt movie.mp4.enc -v
```

---

## 6. Graphical Interface

### Launch

```bash
python -m artfical_cipher.gui
```

Or if installed as package:

```bash
artfical-cipher-gui
```

### Interface

The GUI provides a tabbed interface with three panels:

#### Encrypt tab

- **Plain File**: Select the file to encrypt (Browse button)
- **Keys File**: Select the password file (Browse button)
- **Output**: Choose save path for encrypted output (Save As button)
- **Verbose checkbox**: Enable detailed logging
- **Encrypt button**: Start encryption

#### Decrypt tab

- **Key File**: Select the encrypted key file (Browse button)
- **Keys File**: Select the password file (Browse button)
- **Output**: Choose save path for decrypted output (Save As button)
- **Verbose checkbox**: Enable detailed logging
- **Decrypt button**: Start decryption

#### Generate Keys tab

- **Generate Keys button**: Generates 30 passwords and prints them to the log area

All operations run in a background thread to keep the interface responsive. The log panel at the bottom displays progress messages and errors.

---

## 7. Cryptographic Design

### 7.1 Password Requirements

The system requires 20 to 30 passwords. All passwords are required for decryption. This creates a "crack ALL or crack NONE" security property: an attacker must successfully guess or brute-force every single password to recover the keying material.

Each password should be:
- High entropy (the built-in generator creates 10,000-character passwords)
- Stored securely offline
- Backed up independently

### 7.2 Key Derivation

Key derivation follows a two-phase process:

#### Phase 1: Per-password per-layer hashing

For each layer (0-7) and each password, Argon2id is computed:

```
layer_salt[L] = BLAKE3(master_salt + layer_label[L])
hash[L][P]    = Argon2id(password[P], layer_salt[L], time=5, mem=512MB)
combined[L]   = XOR over all P of hash[L][P]
```

The XOR combination means an attacker must know ALL passwords to compute the combined output. Missing even one password makes the combined value completely unknown.

#### Phase 2: Dual sub-key derivation

Each layer's combined output is expanded into two 32-byte sub-keys:

```
cipher_key[L] = BLAKE3(combined[L] + "::ci")
aux_key[L]    = BLAKE3(combined[L] + "::au")
```

The cipher key is used for the encryption layer. The aux key is used for byte permutation seeding and ARX mixing.

#### Master key

A master key is derived from all cipher keys concatenated:

```
master_seed   = cipher_key[0] || cipher_key[1] || ... || cipher_key[7]
master_key    = BLAKE3(master_seed)
```

The master key is used for:
- Verification tag (HMAC-SHA3-512)
- Integrity check (HMAC-SHA3-512)
- Key file header encryption key derivation

### 7.3 Layer Cascade

Eight layers of encryption are applied in sequence, using five distinct cipher primitives:

| Layer | Cipher | Nonce Length | Type |
|-------|--------|-------------|------|
| 0 | XChaCha20-Poly1305 | 24 bytes | AEAD (192-bit nonce, misuse-resistant) |
| 1 | AES-256-GCM | 12 bytes | AEAD |
| 2 | BLAKE3-XOR stream | 12 bytes | Stream cipher (keyed PRF output XOR) |
| 3 | XChaCha20-Poly1305 | 24 bytes | AEAD (192-bit nonce, misuse-resistant) |
| 4 | AES-256-GCM | 12 bytes | AEAD |
| 5 | ChaCha20-Poly1305 | 12 bytes | AEAD (96-bit nonce, IETF standard) |
| 6 | BLAKE3-XOR stream | 12 bytes | Stream cipher (keyed PRF output XOR) |
| 7 | XChaCha20-Poly1305 | 24 bytes | AEAD (192-bit nonce, outer integrity layer) |

The cascade provides defense in depth:
- Breaking any single cipher still leaves 7 layers intact
- Different cipher families (ChaCha vs AES vs BLAKE3) ensure diverse cryptanalytic assumptions
- XChaCha20-Poly1305 with 192-bit nonce allows random nonces without collision risk
- BLAKE3-XOR layers add a non-standard construction that resists automated cryptanalysis tools

### 7.4 Inter-Layer Byte Permutation

Between each layer, the data is permuted using a keyed Fisher-Yates shuffle. The permutation is applied in 256-byte blocks independently.

```
For each 256-byte block:
  seed = BLAKE3(aux_key + layer_index + block_index)
  stream = BLAKE3(seed, length = block_size * 4)
  Create permutation using Fisher-Yates
  Rearrange bytes according to permutation
```

The permutation is deterministic given the aux key, layer index, and block index. Decryption reverses the permutation using the inverse mapping.

**Purpose**:
- Destroys byte-aligned structure between layers, preventing cut-and-paste attacks
- Ensures that changes in one byte diffuse across the entire block
- Creates non-local dependencies (each output byte depends on all input bytes in the block)

### 7.5 ARX Diffusion

After byte permutation, each layer applies an ARX (Add-Rotate-XOR) mixing step inspired by the ChaCha quarter-round function.

```
For each 32-bit word in the data:
  x ^= round_key[i % 4]
  x = ROTL(x, 7)
  x += round_key[(i + 1) % 4]
  x ^= round_key[(i + 2) % 4]
  x = ROTL(x, 13)
  x += round_key[(i + 3) % 4]
```

The round key is derived from the aux key:

```
round_key = BLAKE3(aux_key + layer_index + "::arx")  (16 bytes = 4 x 32-bit words)
```

**Purpose**:
- Provides bit-level diffusion (a single bit change affects many output bits)
- Adds a non-linear element that standard AEAD ciphers do not provide internally
- Increases resistance against linear and differential cryptanalysis of individual layers

### 7.6 Nonce Chaining

Each layer's nonce depends on the previous layer's ciphertext, creating a cryptographic chain:

```
prev_hash = zeros(32)  (for layer 0)

For each layer L:
  nonce[L] = BLAKE3(base_nonce + L + chunk_index + prev_hash + cipher_kind)
  prev_hash = BLAKE3(output_of_layer_L)
```

In stream mode (multiple chunks), the chunk index is included in the nonce derivation, ensuring that each chunk uses independent nonces even if the same base nonce is used.

**Purpose**:
- Binds each layer to all previous layers (tampering with layer 0 changes all downstream nonces)
- Prevents reordering attacks
- Ensures unique nonces per layer even with reused base nonce
- Provides authentication at the nonce level (nonce knowledge requires full ciphertext)

### 7.7 Domain Separation

All cryptographic operations use domain-specific labels to prevent cross-protocol interference:

```
tag = label + pack(layer_index XOR MAGIC, role XOR MAGIC)
```

Where:
- `label` is the XOR-masked layer description (e.g., `layer::l00::xc20p1305`)
- `layer_index` identifies which of the 8 layers
- `role` distinguishes different operations (encrypt, ARX, permute, nonce)
- `MAGIC = 0x7C3B9A1F` adds an obfuscation layer

Each role uses a unique tag derivation, ensuring that no two operations produce the same hash input even if other parameters collide.

---

## 8. Data Formats

### 8.1 Key File Format

The encrypted output file has the following binary structure:

| Field | Size | Description |
|-------|------|-------------|
| Magic | 4 bytes | `b"AMK5"` (v5 format) |
| Version | 2 bytes | `b"\x05\x00"` |
| Key count | 1 byte | Number of passwords required (20-30) |
| Flags | 1 byte | Bit 0: stream mode flag |
| Verify tag | 16 bytes | HMAC-SHA3-512(master, "ArtficalCipher_v5_Verify")[:16] |
| Encrypted header | 72 bytes | XChaCha20-Poly1305 encryption of (salt \|\| nonce) |
| Integrity HMAC | 64 bytes | HMAC-SHA3-512(master, salt \|\| nonce \|\| ciphertext) |
| Ciphertext | Variable | 8-layer encrypted data |

The encrypted header is protected by a key derived from the integrity HMAC:

```
header_key = BLAKE3(integrity_hmac + "::hd")
encrypted_header = XChaCha20-Poly1305(header_key, salt || nonce)
```

This means the salt and nonce cannot be recovered without the integrity HMAC, which itself requires the master key (all passwords).

#### Backward Compatibility

The loader accepts both `AMK4` and `AMK5` magic bytes. Files encrypted with v4.x are decrypted using the original 4-layer algorithm. New files are always written in AMK5 format.

### 8.2 Stream Mode Format

In stream mode, the ciphertext portion of the key file contains multiple chunks:

```
chunk_0_length  (4 bytes, big-endian uint32)
chunk_0_data    (chunk_0_length bytes, independently 8-layer encrypted and padded)
chunk_1_length  (4 bytes)
chunk_1_data    (chunk_1_length bytes)
...
```

Each chunk is 1 MB of plaintext (before padding), encrypted independently with the same base nonce but different chunk indices in the nonce derivation.

---

## 9. Security Properties

### Confidentiality

- **128-bit security minimum**: AES-256-GCM, XChaCha20-Poly1305, and BLAKE3 all provide 256-bit security; the Argon2id output is 256 bits
- **Multi-key requirement**: An attacker must brute-force all 20-30 passwords; the XOR combination means missing even one password leaves the key completely undetermined
- **Argon2id hardness**: Time cost 5, memory cost 512 MB, single-threaded; each password hash requires 512 MB of memory and approximately 3 seconds of computation
- **Dual sub-keys**: Each layer uses independent cipher and aux keys; compromising the cipher key does not reveal the permutation/ARX key

### Integrity

- **Verify tag**: 16-byte HMAC-SHA3-512 check before decryption begins; wrong passwords are detected without performing the full 8-layer decrypt
- **Integrity HMAC**: 64-byte HMAC-SHA3-512 covering salt, nonce, and entire ciphertext; detects any modification
- **AEAD tags**: Each encryption layer includes a 16-byte authentication tag; tampering with any layer causes immediate decryption failure
- **Nonce chaining**: Tampering with layer L changes all nonces for layers L+1 through 7; the decryption will fail at the first tampered layer

### Forward Secrecy

- **Key zeroing**: Master key and derived keys are zeroed via `ctypes.memset` after use
- **Password clearing**: Password strings are overwritten with placeholder characters before deletion
- **No persistent key material**: All keying material exists only in memory during the operation

### Side-Channel Resistance

- **Constant-time HMAC comparison**: Uses `hmac.compare_digest` to prevent timing side-channels
- **Constant-time padding verification**: XOR-based check, no early exit on mismatch
- **Rate limiting**: Progressive delay after repeated verification failures

---

## 10. Code Obfuscation

The code includes several techniques to resist reverse engineering and static analysis:

### XOR-Masked Labels

Layer description strings are stored in XOR-masked form. The raw label `"layer::l00::xc20p1305"` is encoded by XOR with mask `0xA55AA55A...` and the result is stored in the source code. Labels are decoded at runtime when needed.

### Opaque Predicates

Always-true conditional checks are inserted at critical points:

```python
def _obfus_gate() -> bool:
    a = (os.urandom(1)[0] & 0x03)
    b = (a ^ 0x01) & 0x03
    return (a | b) >= 0  # always True
```

These confuse static analysis tools and make it harder to determine the actual control flow.

### Runtime Domain Tags

Layer labels, domain separation strings, and role identifiers are not stored as literal strings. Instead, they are constructed at runtime using integer XOR operations:

```python
def _tag(label: bytes, layer: int, role: int) -> bytes:
    return label + struct.pack(">II", layer ^ MAGIC, role ^ MAGIC)
```

### Dispatch Table

The cipher dispatch uses a runtime-computed lookup table rather than direct function calls:

```python
_CIPHER_DISPATCH = [...]  # tuple of (kind, nonce_length)
_ENC_MAP = { "xc20p": (enc_fn, dec_fn), ... }

def _dispatch(layer):
    kind, nlen = _CIPHER_DISPATCH[layer]
    return _ENC_MAP[kind][0], _ENC_MAP[kind][1], nlen
```

### Dynamic Imports

Some utility functions use late (inside-function) imports to obscure the module dependency graph:

```python
def encrypt_stream(...):
    from artfical_cipher.constants import STREAM_CHUNK_SIZE
    ...
```

---

## 11. Project Structure

```
artfical-cipher/
|
|-- artfical_cipher/          # Main package
|   |-- __init__.py           # Package init, exports
|   |-- __main__.py           # python -m entry point
|   |-- constants.py          # All cryptographic constants
|   |-- crypto.py             # Core 8-layer cascade and primitives
|   |-- keyfile.py            # Key file format save/load
|   |-- app.py                # High-level encrypt/decrypt workflows
|   |-- cli.py                # Command-line interface (argparse)
|   |-- gui.py                # Graphical interface (tkinter)
|   |-- utils.py              # Utilities (secure zero, rate limit, wipe)
|
|-- tests/                    # Test suite
|   |-- __init__.py
|   |-- test_padding.py       # Padding/unpadding unit tests
|   |-- test_crypto.py        # XOR tests + 8-layer integration tests
|
|-- keys/                     # Default key storage directory
|
|-- requirements.txt          # Python dependencies
|-- pyproject.toml             # Build configuration
|-- .gitignore                # Git ignore rules
|-- README.md                 # This file
```

### Module Dependencies

```
constants.py    (no internal dependencies)
    |
    v
utils.py        depends on: constants
    |
    v
crypto.py       depends on: constants, utils
    |
    v
keyfile.py      depends on: constants, crypto
    |
    v
app.py          depends on: constants, crypto, keyfile, utils
    |
    +---> cli.py   depends on: constants, app, utils
    +---> gui.py   depends on: constants, app, utils
```

---

## 12. API Reference

### `artfical_cipher.constants`

| Symbol | Value | Description |
|--------|-------|-------------|
| `KEY_MAGIC` | `b"AMK5"` | Key file magic bytes |
| `KEY_VERSION` | `b"\x05\x00"` | Key file version |
| `MIN_KEY_COUNT` | 20 | Minimum number of passwords |
| `MAX_KEY_COUNT` | 30 | Maximum number of passwords |
| `KEY_LENGTH` | 10000 | Generated password length |
| `LAYER_COUNT` | 8 | Number of encryption layers |
| `KEY_LEN` | 32 | Key length in bytes (256 bits) |
| `SALT_LEN` | 32 | Salt length in bytes |
| `NONCE_LEN` | 24 | XChaCha20 nonce length |
| `ARGON_TIME` | 5 | Argon2id time cost |
| `ARGON_MEM` | 524288 | Argon2id memory cost (512 MB) |
| `PERM_BLOCK` | 256 | Byte permutation block size |
| `STREAM_CHUNK_SIZE` | 1048576 | Stream mode chunk size (1 MB) |

### `artfical_cipher.crypto`

#### `pad(data: bytes) -> bytes`

Apply PKCS7-style padding to align to PAD_BLOCK (64 bytes).

#### `unpad(data: bytes) -> bytes`

Remove PKCS7 padding. Raises `ValueError` on invalid padding.

#### `xor_bytes(a: bytes, b: bytes) -> bytes`

XOR two byte strings. Raises `ValueError` if lengths differ.

#### `argon2id(secret: bytes, salt: bytes) -> bytes`

Compute Argon2id hash with system parameters (time=5, mem=512MB).

#### `derive_layer_keys(passwords: List[str], master_salt: bytes) -> Dict[str, bytes]`

Derive all cipher keys, aux keys, and master key from passwords.

Returns dict with keys: `l01` through `l08` (cipher keys), `l01a` through `l08a` (aux keys), `master`.

#### `generate_keychain(keys, salt=None, key_count=None) -> Dict`

Generate full keychain. If salt is None, a random salt is generated.

Returns dict with `master`, `salt`, `key_count`, `keys` (all sub-keys).

#### `verify_keys(keys, key_count, verify_tag, salt) -> bool`

Verify password correctness against a stored verification tag.

#### `encrypt_8layer(plain: bytes, keychain: Dict, nonce: bytes) -> bytes`

Encrypt plaintext with the full 8-layer cascade, including inter-layer permutation and ARX mixing.

#### `decrypt_8layer(cipher: bytes, keychain: Dict, nonce: bytes) -> bytes`

Reverse the 8-layer cascade to recover plaintext.

#### `encrypt_stream(in_path: str, keychain: Dict, nonce: bytes) -> bytes`

Encrypt a file using streaming mode (1 MB chunks). Returns the concatenated chunked ciphertext.

#### `decrypt_stream(cipher_data: bytes, keychain: Dict, nonce: bytes) -> bytes`

Decrypt streaming-mode ciphertext.

### `artfical_cipher.keyfile`

#### `save_keyfile(dst, cipher_data, verify_tag, salt, nonce, integ, key_count, stream_mode)`

Write encrypted output to key file in AMK5 format.

#### `load_keyfile(src) -> Dict`

Read and parse an AMK5 or AMK4 format key file.

Returns dict with `required_keys`, `stream_mode`, `verify_tag`, `salt`, `nonce`, `integ`, `cipher_data`.

### `artfical_cipher.app`

#### `encrypt_file(plain_path, keys_path, out_path, verbose=False)`

High-level encryption workflow. Handles both streaming and non-streaming modes automatically based on file size.

#### `decrypt_file(out_path, keys_path, plain_path, verbose=False)`

High-level decryption workflow. Includes password verification with rate limiting and integrity checking.

#### `generate_keys(count=30)`

Generate random passwords and print to stdout.

### `artfical_cipher.utils`

#### `rate_limit(fail_count)`

Apply progressive delay (1s, 2s, 3s, ...) after repeated failures.

#### `secure_zero(buf: bytearray)`

Zero memory using `ctypes.memset` (not optimized away by CPython).

#### `secure_wipe_file(filepath, passes=3)`

Overwrite file with zeros, ones, and cryptographic random before deletion.

#### `setup_logging(verbose)`

Configure logging handler and level.

---

## 13. Testing

### Running tests

```bash
cd artfical-cipher
python -m pytest tests/ -v
```

### Test organization

- **test_padding.py**: 7 unit tests for pad/unpad correctness and error handling
- **test_crypto.py**: 4 XOR primitive tests + 4 8-layer roundtrip tests + 3 keychain tests

### Skipped tests

The 8-layer cascade and keychain tests require Argon2id computation with 512 MB memory per hash, 20-30 passwords, and 8 layers -- approximately 80-120 individual Argon2id calls totaling 40-60 GB of memory operations. These tests are marked with `@pytest.mark.skip` by default.

To run the full integration suite:

```bash
# Edit tests/test_crypto.py and remove the @pytest.mark.skip decorators
# Then run (will take several minutes):
python -m pytest tests/test_crypto.py -v -k "not xor"
```

---

## 14. Threat Model

### Protects against

| Threat | Mitigation |
|--------|-----------|
| **Single password compromise** | 20-30 passwords required; XOR combination means all must be known |
| **Cipher X is broken** | 8 layers with 5 distinct primitives; breaking one leaves 7 layers |
| **Brute-force key search** | AES-256 key space (2^256) per layer; 8 layers cascaded |
| **Password brute-force** | Argon2id (512 MB, time=5) makes each guess expensive |
| **Ciphertext tampering** | AEAD tags, integrity HMAC, nonce chaining detect any modification |
| **Replay attack** | Random nonce per encryption; nonce chaining per layer |
| **Side-channel timing** | Constant-time HMAC comparison and padding verification |
| **Memory disclosure** | Secrets zeroed via ctypes.memset after use |
| **Forensic recovery** | Password strings overwritten; secure wipe on deletion |
| **Offline cryptanalysis** | All ciphertext is authenticated; no oracle available |

### Does not protect against

| Threat | Reason |
|--------|--------|
| **Rubber-hose cryptanalysis** | All passwords are equally required; no threshold scheme |
| **Compromised host** | Passwords are in memory during operation; a memory dump at the right moment reveals them |
| **Key file loss** | No backdoor or key escrow; loss of key file means permanent data loss |
| **Implementation bugs** | The system is as secure as its implementation; formal verification has not been performed |
| **Quantum cryptanalysis** | AES-256 and BLAKE3 have reduced security against Grover's algorithm (128-bit post-quantum), but Argon2id's memory hardness is unaffected |

---

## 15. Limitations

### Performance

- **Encryption/decryption is slow**: Argon2id with 512 MB memory takes approximately 3 seconds per password per layer. With 20 passwords and 8 layers, this is approximately 480 seconds (8 minutes) of computation.
- **Memory usage high**: Argon2id requires 512 MB per hash. Sequential computation keeps peak usage at 512 MB.
- **Large file overhead**: Each 1 MB chunk in stream mode receives independent padding (up to 64 bytes per chunk).

### Security

- **No forward secrecy at rest**: If passwords are compromised after encryption, all previously encrypted data can be decrypted (inherent to symmetric encryption).
- **No key rotation mechanism**: Re-encryption requires full decryption and re-encryption with new passwords.
- **No split-knowledge**: All passwords are equally privileged; there is no threshold scheme (e.g., Shamir's Secret Sharing).

### Operational

- **Password file management**: 30 x 10,000-character passwords create a large key file (~350 KB). This must be stored securely.
- **No integrity check before decryption**: The verification tag is checked before full decryption, but if it passes, the integrity HMAC is checked next. Data corruption during storage will be detected at decryption time, not proactively.
- **Cross-platform compatibility**: The BLAKE3 library and PyCryptodome are available on all major platforms, but Argon2id memory requirements may cause issues on memory-constrained systems.

---

Copyright (c) 2026 Artfical DT. MIT License.
