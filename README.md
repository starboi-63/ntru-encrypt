# NTRU

A pure-Rust implementation of the classic NTRUEncrypt cryptosystem.

By Tanish Makadia and Alex Khosrowshahi.

> **Notice** This code is not intended for security-critical systems. It is an interpretable (and therefore unoptimized) implementation of the legacy NTRUEncrypt cryptosystem. For production applications, use modern key encapsulation mechanisms such as [NTRU Prime](https://ntruprime.cr.yp.to/) (`sntrup761`) or [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) (FIPS 203).

## Installation

Requires the [Rust toolchain](https://rustup.rs). Add the crate to an existing Rust project as a Git dependency.

```toml
[dependencies]
ntru-encrypt = { git = "https://github.com/starboi-63/ntru-encrypt" }
```

## Usage

Generate a key pair with the default parameters, encrypt a message with the public key, and recover it with the private key.

```rust
use ntru_encrypt::{NtruKeyPair, NtruParams};

fn main() {
    let message = b"Les sanglots longs des violons de l'automne".to_vec();

    let keys = NtruKeyPair::new(NtruParams::default());
    let ciphertext = keys.public.encrypt_bytes(message.clone());
    let recovered = keys.private.decrypt_to_bytes(ciphertext);

    assert_eq!(recovered, message);
}
```

To select custom parameters, provide prime values for `N` and `p`. The crate derives `d` and `q`.

```rust
use ntru_encrypt::{NtruKeyPair, NtruParams};

let params = NtruParams::new(743, 3).expect("valid NTRU parameters");
let keys = NtruKeyPair::new(params);
```

## License

[MIT](LICENSE)
