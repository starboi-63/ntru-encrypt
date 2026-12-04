// Derive NTRU parameters d and q from a chosen prime N and fixed p.

/// Returns the ternary polynomial parameter d = ceil(N/3) [Silverman, Prop. 7.61].
pub const fn ternary_d(n: usize) -> usize {
    n.div_ceil(3)
}

/// Returns the count of base-p digits needed to represent a byte (smallest k with p^k >= 256).
pub const fn digits_per_byte(p: i32) -> usize {
    let (mut count, mut pow) = (0usize, 1u64);
    while pow < 256 {
        pow *= p as u64;
        count += 1;
    }
    count
}

/// Returns smallest prime above (6d+1)p when it fits in an i32.
pub const fn modulus(d: usize, p: i32) -> Option<i32> {
    if d > i32::MAX as usize {
        return None;
    }

    let bound = match (d as i64).checked_mul(6) {
        Some(value) => value,
        None => return None,
    };
    let bound = match bound.checked_add(1) {
        Some(value) => value,
        None => return None,
    };
    let bound = match bound.checked_mul(p as i64) {
        Some(value) => value,
        None => return None,
    };
    let mut q = match bound.checked_add(1) {
        Some(value) => value,
        None => return None,
    };

    while q <= i32::MAX as i64 {
        if is_prime(q as i32) {
            return Some(q as i32);
        }
        q += 1;
    }

    None
}

/// Returns whether n is prime by naive trial division.
pub const fn is_prime(n: i32) -> bool {
    if n < 2 {
        return false;
    }
    let mut i = 2;
    while i <= n / i {
        if n % i == 0 {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{D, P, Q};

    #[test]
    fn test_ternary_d() {
        for (n, d) in [(7, 3), (9, 3), (10, 4), (661, 221)] {
            assert_eq!(ternary_d(n), d, "ternary_d({n})");
        }
    }

    #[test]
    fn test_digits_per_byte() {
        for (p, count) in [(2, 8), (3, 6), (5, 4), (7, 3), (11, 3), (257, 1)] {
            assert_eq!(digits_per_byte(p), count, "digits_per_byte({p})");
        }
    }

    #[test]
    fn test_is_prime() {
        for p in [2, 3, 5, 7, 383, 661, 3989] {
            assert!(is_prime(p), "{p} should be prime");
        }
        for c in [0, 1, 4, 21, 381, 3981] {
            assert!(!is_prime(c), "{c} should be composite");
        }
    }

    #[test]
    fn test_modulus_matches_derivation() {
        // q is the smallest prime strictly above the (6d+1)p bound.
        let bound = (6 * D as i32 + 1) * P;
        let expected = (bound + 1..).find(|&n| is_prime(n)).unwrap();
        assert_eq!(Q, expected);
    }
}
