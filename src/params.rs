use crate::param_gen::{is_prime, modulus, ternary_d};
use std::{error::Error, fmt};

// Public NTRU parameters derived from chosen primes p and N.
pub const N: usize = 661; // prime rank of the convolution polynomial ring Z[x]/(x^N - 1)
pub const P: i32 = 3; // small prime modulus for center-lifted plaintext coefficients
pub const D: usize = ternary_d(N); // ternary parameter for keys f, g and perturbation r
pub const Q: i32 = match modulus(D, P) {
    Some(q) => q,
    None => panic!("default q must fit in an i32"),
}; // large modulus (smallest prime > (6d + 1)p)

// Check that the chosen primes produce a valid instantiation.
const _: () = assert!(is_prime(P), "p must be prime");
const _: () = assert!(is_prime(N as i32), "N must be prime");
const _: () = assert!(2 * D < N, "ternary sets require 2d + 1 <= N");

/// Validated parameters for an NTRUEncrypt instantiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtruParams {
    n: usize,
    p: i32,
    d: usize,
    q: i32,
}

impl NtruParams {
    /// Creates parameters from chosen primes n and p.
    pub fn new(n: usize, p: i32) -> Result<NtruParams, NtruParamsError> {
        if n > i32::MAX as usize {
            return Err(NtruParamsError::RankOutOfRange { n });
        }
        if !is_prime(n as i32) {
            return Err(NtruParamsError::RankNotPrime { n });
        }
        if !is_prime(p) {
            return Err(NtruParamsError::PlaintextModulusNotPrime { p });
        }

        let d = ternary_d(n);
        if 2 * d >= n {
            return Err(NtruParamsError::TernaryWeightsExceedRank { n, d });
        }

        let q = modulus(d, p).ok_or(NtruParamsError::DerivedModulusOutOfRange { n, p })?;

        Ok(NtruParams { n, p, d, q })
    }

    /// Returns convolution polynomial rank.
    pub fn n(&self) -> usize {
        self.n
    }

    /// Returns plaintext coefficient modulus.
    pub fn p(&self) -> i32 {
        self.p
    }

    /// Returns ternary polynomial weight.
    pub fn d(&self) -> usize {
        self.d
    }

    /// Returns ciphertext coefficient modulus.
    pub fn q(&self) -> i32 {
        self.q
    }
}

impl Default for NtruParams {
    fn default() -> NtruParams {
        NtruParams {
            n: N,
            p: P,
            d: D,
            q: Q,
        }
    }
}

/// Describes why NTRUEncrypt parameters could not be constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtruParamsError {
    RankOutOfRange { n: usize },
    RankNotPrime { n: usize },
    PlaintextModulusNotPrime { p: i32 },
    TernaryWeightsExceedRank { n: usize, d: usize },
    DerivedModulusOutOfRange { n: usize, p: i32 },
}

impl fmt::Display for NtruParamsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NtruParamsError::RankOutOfRange { n } => {
                write!(formatter, "N must fit in an i32 (received {n})")
            }
            NtruParamsError::RankNotPrime { n } => {
                write!(formatter, "N must be prime (received {n})")
            }
            NtruParamsError::PlaintextModulusNotPrime { p } => {
                write!(formatter, "p must be prime (received {p})")
            }
            NtruParamsError::TernaryWeightsExceedRank { n, d } => {
                write!(
                    formatter,
                    "ternary weights require 2d + 1 <= N (N = {n}, d = {d})"
                )
            }
            NtruParamsError::DerivedModulusOutOfRange { n, p } => {
                write!(formatter, "derived q must fit in an i32 (N = {n}, p = {p})")
            }
        }
    }
}

impl Error for NtruParamsError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_params_match_constants() {
        let params = NtruParams::default();
        assert_eq!(params.n(), N);
        assert_eq!(params.p(), P);
        assert_eq!(params.d(), D);
        assert_eq!(params.q(), Q);
    }

    #[test]
    fn test_custom_params_derive_d_and_q() {
        let params = NtruParams::new(17, 3).unwrap();
        assert_eq!(params.n(), 17);
        assert_eq!(params.p(), 3);
        assert_eq!(params.d(), 6);
        assert_eq!(params.q(), 113);
    }

    #[test]
    fn test_invalid_params_return_errors() {
        assert_eq!(
            NtruParams::new(15, 3),
            Err(NtruParamsError::RankNotPrime { n: 15 })
        );
        assert_eq!(
            NtruParams::new(17, 4),
            Err(NtruParamsError::PlaintextModulusNotPrime { p: 4 })
        );
        assert_eq!(
            NtruParams::new(2, 3),
            Err(NtruParamsError::TernaryWeightsExceedRank { n: 2, d: 1 })
        );
        assert_eq!(
            NtruParams::new(i32::MAX as usize + 1, 3),
            Err(NtruParamsError::RankOutOfRange {
                n: i32::MAX as usize + 1,
            })
        );
        assert_eq!(
            NtruParams::new(i32::MAX as usize, 3),
            Err(NtruParamsError::DerivedModulusOutOfRange {
                n: i32::MAX as usize,
                p: 3,
            })
        );
    }
}
