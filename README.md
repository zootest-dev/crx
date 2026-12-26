# crx

A Rust library and CLI for reading, signing and verifying CRX3 packages.
Based on [realtimetodie/crx](https://github.com/realtimetodie/crx/tree/2d07a8b681253c334cfdf1a28f538b828d211101).

## Verifying a CRX3 package

Obtain the expected key hash independently of the package. Each pin is the
SHA-256 digest of the public key's DER-encoded SubjectPublicKeyInfo.

```rust
use crx::Crx;

fn verify_package(bytes: &[u8], expected_key_hash: &[u8; 32]) -> crx::Result<()> {
    Crx::try_from(bytes)?.verify_component(expected_key_hash)
}
```

| Method | Checks |
| --- | --- |
| `verify()` | Every signature is valid and a signer matches the signed CRX ID. |
| `verify_with_required_keys(&pins)` | Also requires a signature from every pinned key, in any order. |
| `verify_component(&pin)` | Requires the expected component ID, the full component key hash and [Chromium's production publisher proof](https://github.com/chromium/chromium/blob/main/components/crx_file/crx_verifier.cc). |

`as_bytes()` returns the embedded ZIP. `to_crx()` re-encodes the protobuf
header, so retain the original file when comparing package digests.

## Signing extensions

Supported key sizes and EC curves

- RSA `1.2.840.113549.1.1.1`: 1024, 2048, 4096
- EC `1.2.840.10045.2.1`: NIST P-256

Signing, verifying and writing a Chrome web extension as a CRX package

```rust
use crx::Crx;
use pkcs8::der::SecretDocument;
use rand::thread_rng;
use std::fs;

let zip = fs::read("test/extension.zip")?;

let (_, secret_doc) = SecretDocument::read_pem_file("test/rsa2048-key.pem")?;
let secret_docs = vec![secret_doc];

let mut rng = thread_rng();

let crx = Crx::try_sign_with_rng(&mut rng, secret_docs, &zip)?;
assert!(crx.verify().is_ok());

println!("Chrome web extension ID: {}", crx.id);

fs::write("extension.crx", crx.to_crx())?;
```

Reading and extracting a Chrome web extension archive from a CRX package

```rust
use crx::Crx;
use std::fs;

let crx = Crx::read_crx_file("extension.crx")?;
assert!(crx.verify().is_ok());

println!("Chrome web extension ID: {}", crx.id);

fs::write("extension.zip", crx.as_bytes())?;
```

## Command line tool

```txt
Usage: crx <COMMAND>

Commands:
  sign      Sign a web extension archive and create a CRX package
  info      Print information of a CRX package
  verify    Verify the integrity of a CRX package
  extract   Extract the web extension archive from a CRX package
  help      Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
```

### Signing a web extension archive and creating a CRX package

```
$ crx sign --key rsa.pem extension.zip
```

This will output a new CRX package `extension.crx` in the current working directory.

When you sign a CRX package using the crx command line tool, you must provide the signer's private key using the `--key` option.

Usually, you sign a CRX package using only one signer. If you need to sign a CRX package using multiple signatures, use the `--key` option multiple times.

You can specify the output directory using the `--out` option.

```
$ crx sign --key rsa.pem --out=example.crx extension.zip
```

### Verifying the integrity of a CRX package

```
$ crx verify extension.crx
```

The CLI calls `verify()`. Use the library for key pinning and publisher checks.
