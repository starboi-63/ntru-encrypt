use crate::convolution_polynomial::{ternary_polynomial, ConvPoly};
use crate::ntru_util::{deserialize, serialize};
use crate::params::NtruParams;

/// An NTRU key pair.
#[derive(Clone)]
pub struct NtruKeyPair {
    pub public: NtruPublicKey,
    pub private: NtruPrivateKey,
}

impl NtruKeyPair {
    /// Generates a fresh NTRU key pair with provided parameters.
    pub fn new(params: NtruParams) -> NtruKeyPair {
        let private = NtruPrivateKey::new(params);
        let public = NtruPublicKey::new(&private);
        NtruKeyPair { public, private }
    }

    /// Returns cryptosystem parameters.
    pub fn params(&self) -> NtruParams {
        self.public.params
    }
}

/// A public key used in the NTRU encryption scheme.
#[derive(Clone)]
pub struct NtruPublicKey {
    h: ConvPoly,
    params: NtruParams,
}

impl NtruPublicKey {
    /// Derives the public key h = f_q * g (mod q) from a private key.
    fn new(private_key: &NtruPrivateKey) -> NtruPublicKey {
        // Reduce into canonical R_q form.
        let h = private_key
            .f_q
            .mul(&private_key.g, private_key.params.n())
            .modulo(private_key.params.q());
        NtruPublicKey {
            h,
            params: private_key.params,
        }
    }

    /// Returns cryptosystem parameters.
    pub fn params(&self) -> NtruParams {
        self.params
    }

    /// Encrypts one plaintext block whose coefficients are center-lifted mod p.
    pub fn encrypt_poly(&self, plaintext: ConvPoly) -> ConvPoly {
        // Random perturbation r in T(d, d).
        let r = ternary_polynomial(self.params.n(), self.params.d(), self.params.d());

        // Ciphertext e ≡ m + p*r*h (mod q).
        let p = ConvPoly::constant(self.params.p());
        plaintext
            .add(&p.mul(&r.mul(&self.h, self.params.n()), self.params.n()))
            .modulo(self.params.q())
    }

    /// Encrypts a message into ciphertext blocks via `serialize`.
    pub fn encrypt_bytes(&self, message: Vec<u8>) -> Vec<ConvPoly> {
        serialize(message, self.params)
            .into_iter()
            .map(|plaintext| self.encrypt_poly(plaintext))
            .collect()
    }

    /// Serializes the public key into big-endian bytes.
    pub fn to_be_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.h.coeffs.len() * size_of::<i32>());
        for coeff in &self.h.coeffs {
            bytes.extend_from_slice(&coeff.to_be_bytes());
        }
        bytes
    }

    /// Deserializes big-endian bytes with provided parameters.
    pub fn from_be_bytes(bytes: &[u8], params: NtruParams) -> NtruPublicKey {
        let mut coeffs = Vec::with_capacity(bytes.len() / size_of::<i32>());
        for chunk in bytes.chunks(size_of::<i32>()) {
            let mut coefficient_bytes = [0; size_of::<i32>()];
            coefficient_bytes.copy_from_slice(chunk);
            coeffs.push(i32::from_be_bytes(coefficient_bytes));
        }
        NtruPublicKey {
            h: ConvPoly { coeffs },
            params,
        }
    }
}

/// A private key used in the NTRU encryption scheme.
#[derive(Clone)]
pub struct NtruPrivateKey {
    /// Secret polynomial f in T(d+1, d).
    f: ConvPoly,
    /// Inverse f_p = f⁻¹ in R_p.
    f_p: ConvPoly,
    /// Inverse f_q = f⁻¹ in R_q.
    f_q: ConvPoly,
    /// Secret polynomial g in T(d, d).
    g: ConvPoly,
    params: NtruParams,
}

impl NtruPrivateKey {
    /// Returns cryptosystem parameters.
    pub fn params(&self) -> NtruParams {
        self.params
    }

    /// Generates a fresh random NTRU private key.
    fn new(params: NtruParams) -> NtruPrivateKey {
        // Resample f until it is invertible in both R_p and R_q.
        loop {
            let f = ternary_polynomial(params.n(), params.d() + 1, params.d());
            match (
                f.inverse(params.p(), params.n()),
                f.inverse(params.q(), params.n()),
            ) {
                (Ok(f_p), Ok(f_q)) => {
                    let g = ternary_polynomial(params.n(), params.d(), params.d());
                    return NtruPrivateKey {
                        f,
                        f_p,
                        f_q,
                        g,
                        params,
                    };
                }
                _ => continue,
            }
        }
    }

    /// Decrypts ciphertext blocks into the original message.
    pub fn decrypt_to_bytes(&self, ciphertext_blocks: Vec<ConvPoly>) -> Vec<u8> {
        let plaintext_blocks: Vec<ConvPoly> = ciphertext_blocks
            .into_iter()
            .map(|block| self.decrypt_to_poly(block))
            .collect();
        deserialize(plaintext_blocks, self.params)
    }

    /// Decrypts one ciphertext block into a plaintext block mod p.
    pub fn decrypt_to_poly(&self, ciphertext: ConvPoly) -> ConvPoly {
        // a ≡ e * f (mod q), center-lifted to R.
        let a = ciphertext
            .mul(&self.f, self.params.n())
            .center_lift(self.params.q());

        // m ≡ a * f_p (mod p).
        a.mul(&self.f_p, self.params.n()).modulo(self.params.p())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies inverses and public key derivation for fresh keys.
    #[test]
    fn test_keygen_invariants() {
        for _ in 0..20 {
            let key_pair = NtruKeyPair::new(NtruParams::default());
            let private_key = &key_pair.private;
            let params = key_pair.params();

            let id_q = private_key
                .f
                .mul(&private_key.f_q, params.n())
                .modulo(params.q());
            assert_eq!(
                id_q.coeffs,
                ConvPoly::constant(1).coeffs,
                "f * f_q must be 1 (mod Q)"
            );

            let id_p = private_key
                .f
                .mul(&private_key.f_p, params.n())
                .modulo(params.p());
            assert_eq!(
                id_p.coeffs,
                ConvPoly::constant(1).coeffs,
                "f * f_p must be 1 (mod P)"
            );

            let h_expected = private_key
                .f_q
                .mul(&private_key.g, params.n())
                .modulo(params.q());
            assert_eq!(
                key_pair.public.h.coeffs, h_expected.coeffs,
                "public h must equal f_q * g (mod Q)"
            );
        }
    }
}
