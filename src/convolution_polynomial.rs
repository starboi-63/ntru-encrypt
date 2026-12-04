use rand::prelude::*;
use std::cmp::max;
use std::fmt;

// TERNARY POLYNOMIALS

/// Generates a random ternary polynomial in Z[x]/(x^n - 1) with num_ones +1s
/// and num_neg_ones -1s (all remaining coefficients 0).
pub fn ternary_polynomial(n: usize, num_ones: usize, num_neg_ones: usize) -> ConvPoly {
    assert!(
        num_ones + num_neg_ones <= n,
        "Number of 1s and -1s should be <= n (the number of terms in the polynomial)"
    );
    assert!(n > 0, "Rank `n` must be a positive integer");

    let mut poly = ConvPoly { coeffs: vec![0; n] };
    let mut rng = rand::thread_rng();
    let mut rand_indices: Vec<usize> = (0..n).collect();
    rand_indices.shuffle(&mut rng);

    // Place num_ones +1s at the first random indices.
    for &idx in &rand_indices[0..num_ones] {
        poly.coeffs[idx] = 1;
    }

    // Place num_neg_ones -1s at the next random indices.
    for &idx in &rand_indices[num_ones..num_ones + num_neg_ones] {
        poly.coeffs[idx] = -1;
    }

    poly.trim()
}

// CONVOLUTION POLYNOMIALS

/// A convolution polynomial in Z[x]/(x^N - 1) represented by its coefficients.
#[derive(Debug, Clone, PartialEq)]
pub struct ConvPoly {
    pub coeffs: Vec<i32>, // coeffs[i] is the coefficient of x^i
}

/// Formats the polynomial as "c0 + c1x + c2x^2 + ..." and omits zero terms.
impl fmt::Display for ConvPoly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut terms = Vec::new();
        for (i, &coeff) in self.coeffs.iter().enumerate() {
            if coeff != 0 {
                let coeff_str = if coeff == 1 {
                    "".to_string()
                } else if coeff == -1 {
                    "-".to_string()
                } else {
                    coeff.to_string()
                };
                let term = match i {
                    0 => format!("{}", coeff),
                    1 => format!("{}x", coeff_str),
                    _ => format!("{}x^{}", coeff_str, i),
                };
                terms.push(term);
            }
        }

        if terms.is_empty() {
            write!(f, "0")
        } else {
            terms.reverse();
            write!(f, "{}", terms.join(" + ").replace("+ -", "- "))
        }
    }
}

impl ConvPoly {
    /// Constructs the constant polynomial f(x) = c.
    pub fn constant(c: i32) -> ConvPoly {
        ConvPoly { coeffs: vec![c] }
    }

    /// Returns the degree (highest power of x with a nonzero coefficient).
    pub fn deg(&self) -> usize {
        self.coeffs.iter().rposition(|&x| x != 0).unwrap_or(0)
    }

    /// Returns whether all coefficients are zero.
    pub fn is_zero(&self) -> bool {
        self.coeffs.iter().all(|&x| x == 0)
    }

    /// Returns the leading coefficient, or 0 for an empty or zero polynomial.
    pub fn lc(&self) -> i32 {
        self.coeffs.get(self.deg()).copied().unwrap_or(0)
    }

    /// Removes trailing zero coefficients.
    pub fn trim(&self) -> ConvPoly {
        ConvPoly {
            coeffs: trim_coeffs(self.coeffs.clone()),
        }
    }

    /// Reduces each coefficient mod m into the ring (Z/mZ)[x]/(x^N - 1).
    pub fn modulo(&self, m: i32) -> ConvPoly {
        assert!(m > 0, "Modulus `m` must be a positive integer");

        let result = ConvPoly {
            coeffs: self.coeffs.iter().map(|x| x.rem_euclid(m)).collect(),
        };

        result.trim()
    }

    /// Center-lifts each coefficient from [0, m) into (-m/2, m/2]. Result lies in Z[x]/(x^N - 1).
    pub fn center_lift(&self, m: i32) -> ConvPoly {
        let result = ConvPoly {
            coeffs: self.coeffs.iter().map(|x| center_lift(*x, m)).collect(),
        };

        result.trim()
    }

    /// Adds another polynomial coefficient-wise.
    pub fn add(&self, other: &ConvPoly) -> ConvPoly {
        let max_len = max(self.coeffs.len(), other.coeffs.len());
        let mut result = ConvPoly {
            coeffs: Vec::with_capacity(max_len),
        };

        for i in 0..max_len {
            let a = self.coeffs.get(i).copied().unwrap_or(0);
            let b = other.coeffs.get(i).copied().unwrap_or(0);
            result.coeffs.push(a + b);
        }

        result.trim()
    }

    /// Subtracts another polynomial coefficient-wise.
    pub fn sub(&self, other: &ConvPoly) -> ConvPoly {
        let max_len = max(self.coeffs.len(), other.coeffs.len());
        let mut result = ConvPoly {
            coeffs: Vec::with_capacity(max_len),
        };

        for i in 0..max_len {
            let a = self.coeffs.get(i).copied().unwrap_or(0);
            let b = other.coeffs.get(i).copied().unwrap_or(0);
            result.coeffs.push(a - b);
        }

        result.trim()
    }

    /// Returns the product in the convolution polynomial ring Z[x]/(x^n - 1).
    pub fn mul(&self, other: &ConvPoly, n: usize) -> ConvPoly {
        if self.coeffs.is_empty() || other.coeffs.is_empty() {
            return ConvPoly::constant(0);
        }
        let deg_a = self.deg();
        let deg_b = other.deg();

        // Precompute other's nonzero terms with indices reduced mod n.
        let other_terms: Vec<(usize, i64)> = other.coeffs[..=deg_b]
            .iter()
            .enumerate()
            .filter(|&(_, &c)| c != 0)
            .map(|(j, &c)| (j % n, c as i64))
            .collect();

        // Convolution fills at most n slots.
        let res_len = (deg_a + deg_b + 1).min(n);
        let mut acc = vec![0i64; res_len];

        for (i, &a) in self.coeffs[..=deg_a].iter().enumerate() {
            if a == 0 {
                continue;
            }
            let (i_red, a) = (i % n, a as i64);
            for &(j, b) in &other_terms {
                let mut idx = i_red + j; // both reduced mod n, so idx < 2n
                if idx >= n {
                    idx -= n;
                }
                acc[idx] += a * b;
            }
        }

        // Trim trailing zeros.
        ConvPoly {
            coeffs: trim_coeffs(acc.into_iter().map(|x| x as i32).collect()),
        }
    }

    /// Divides by another polynomial in (Z/mZ)[x]/(x^n - 1) and returns (quotient, remainder).
    /// Errors if the divisor's leading coefficient is not a unit mod m.
    pub fn div_mod(
        &self,
        divisor: &ConvPoly,
        m: i32,
        n: usize,
    ) -> Result<(ConvPoly, ConvPoly), String> {
        assert!(
            !divisor.is_zero(),
            "Division by zero polynomial not permitted"
        );

        // Leading coefficient must be a unit for the elimination step to be defined.
        let inv_lc = inverse(divisor.lc(), m).map_err(|_| {
            "Divisor's leading coefficient has no multiplicative inverse (mod m)".to_string()
        })?;

        // Fold the dividend into a buffer of length n, reduced mod x^n - 1 and mod m.
        let mut rem = vec![0i32; n];
        for (i, &c) in self.coeffs.iter().enumerate() {
            rem[i % n] = (rem[i % n] + c).rem_euclid(m);
        }
        let div_deg = divisor.deg();
        let div: Vec<i32> = divisor.coeffs[..=div_deg]
            .iter()
            .map(|&c| c.rem_euclid(m))
            .collect();

        // Polynomial long division (cancel leading term until deg(rem) < deg(div)).
        let mut quot = vec![0i32; n];
        let mut rem_deg = rem.iter().rposition(|&c| c != 0).unwrap_or(0);
        while rem_deg >= div_deg && rem[rem_deg] != 0 {
            let shift = rem_deg - div_deg;
            let c = (rem[rem_deg] * inv_lc).rem_euclid(m);
            quot[shift] = c;
            for (j, &dj) in div.iter().enumerate() {
                rem[shift + j] = (rem[shift + j] - c * dj).rem_euclid(m);
            }
            while rem_deg > 0 && rem[rem_deg] == 0 {
                rem_deg -= 1;
            }
        }

        Ok((
            ConvPoly {
                coeffs: trim_coeffs(quot),
            },
            ConvPoly {
                coeffs: trim_coeffs(rem),
            },
        ))
    }

    /// Returns (gcd, s, t) with a*s + b*t = gcd(a, b) in (Z/mZ)[x]/(x^n - 1).
    /// Errors if division fails (leading coefficient not a unit mod m).
    pub fn extended_gcd(
        a: &ConvPoly,
        b: &ConvPoly,
        m: i32,
        n: usize,
    ) -> Result<(ConvPoly, ConvPoly, ConvPoly), String> {
        // Sanity checks.
        assert!(
            !a.is_zero() || !b.is_zero(),
            "At least one of the polynomials must be nonzero"
        );
        assert!(m > 0, "Modulus `m` must be a positive integer");

        // Maintain old_r = a*old_s + b*old_t and r = a*s + b*t. When r is zero,
        // old_s, old_t are Bézout coefficients.
        let (mut old_r, mut old_s, mut old_t) =
            (a.clone(), ConvPoly::constant(1), ConvPoly::constant(0));
        let (mut r, mut s, mut t) = (b.clone(), ConvPoly::constant(0), ConvPoly::constant(1));

        while !r.is_zero() {
            let (q, new_r) = old_r.div_mod(&r, m, n)?;
            (old_r, r) = (r, new_r);
            (old_s, s) = (s.clone(), old_s.sub(&s.mul(&q, n)).modulo(m));
            (old_t, t) = (t.clone(), old_t.sub(&t.mul(&q, n)).modulo(m));
        }

        // Normalize by the gcd's leading coefficient when it is a unit.
        if let Ok(inv) = inverse(old_r.lc(), m) {
            let scale = ConvPoly::constant(inv);
            old_r = old_r.mul(&scale, n).modulo(m);
            old_s = old_s.mul(&scale, n).modulo(m);
            old_t = old_t.mul(&scale, n).modulo(m);
        }

        Ok((old_r, old_s, old_t))
    }

    /// Computes this polynomial's inverse in (Z/mZ)[x]/(x^n - 1) via the extended
    /// Euclidean algorithm. Errors if the polynomial is not a unit.
    pub fn inverse(&self, m: i32, n: usize) -> Result<ConvPoly, String> {
        if self.is_zero() {
            return Err("The inverse of the zero polynomial does not exist.".to_string());
        }

        // Modulus polynomial x^n - 1.
        let mod_poly = ConvPoly {
            coeffs: {
                let mut coeffs = vec![0; n + 1];
                (coeffs[0], coeffs[n]) = (-1, 1);
                coeffs
            },
        };

        // Extended Euclidean algorithm against x^n - 1.
        let (mut old_r, mut r) = (self.clone(), mod_poly);
        let (mut old_s, mut s) = (ConvPoly::constant(1), ConvPoly::constant(0));
        while !r.is_zero() {
            let (q, new_r) = old_r.div_mod(&r, m, n + 1)?;
            (old_r, r) = (r, new_r);
            (old_s, s) = (s.clone(), old_s.sub(&s.mul(&q, n + 1)).modulo(m));
        }

        // Recover inverse of self.
        if old_r.deg() != 0 {
            return Err("The polynomial is not invertible in the given ring.".to_string());
        }
        let inv_c = inverse(old_r.lc(), m)
            .map_err(|_| "The polynomial is not invertible in the given ring.".to_string())?;
        Ok(old_s.mul(&ConvPoly::constant(inv_c), n).modulo(m))
    }

    /// Serializes the polynomial to big-endian bytes.
    pub fn to_be_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for &coeff in &self.coeffs {
            bytes.extend_from_slice(&coeff.to_be_bytes());
        }
        bytes
    }

    /// Deserializes big-endian bytes (four per coefficient) into a polynomial.
    pub fn from_be_bytes(bytes: &[u8]) -> ConvPoly {
        let mut coeffs = Vec::new();
        for i in (0..bytes.len()).step_by(size_of::<i32>()) {
            let coeff = i32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
            coeffs.push(coeff);
        }

        ConvPoly { coeffs }
    }
}

/// Drops trailing zero coefficients (keeps at least one).
fn trim_coeffs(mut coeffs: Vec<i32>) -> Vec<i32> {
    let mut len = coeffs.len();
    while len > 1 && coeffs[len - 1] == 0 {
        len -= 1;
    }
    coeffs.truncate(len);
    coeffs
}

// INTEGER ARITHMETIC

/// Returns gcd(a, b) by the Euclidean algorithm.
pub fn gcd(a: i32, b: i32) -> i32 {
    assert!(a != 0 || b != 0, "At least one of a and b must be nonzero");

    // gcd(a, b) = gcd(b, a mod b). Iterate until r is zero.
    let (mut old_r, mut r) = (a.abs(), b.abs());
    while r != 0 {
        (old_r, r) = (r, old_r % r);
    }

    old_r
}

/// Returns (gcd, x, y) with ax + by = gcd(a, b). Negative inputs contribute their absolute values.
pub fn extended_gcd(a: i32, b: i32) -> (i32, i32, i32) {
    assert!(a != 0 || b != 0, "At least one of a and b must be nonzero");

    // Carry x, y so that old_r = a*old_x + b*old_y throughout (which terminates at Bézout coefficients).
    let (mut old_r, mut old_x, mut old_y) = (a.abs(), 1, 0);
    let (mut r, mut x, mut y) = (b.abs(), 0, 1);

    while r != 0 {
        let q = old_r / r;
        (old_r, r) = (r, old_r % r);
        (old_x, x) = (x, old_x - x * q);
        (old_y, y) = (y, old_y - y * q);
    }

    (old_r, old_x, old_y)
}

/// Returns a⁻¹ in (Z/mZ)*. Errors if a is not coprime to m.
pub fn inverse(a: i32, m: i32) -> Result<i32, String> {
    assert!(m > 0, "Modulus `m` must be a positive integer");

    if a == 0 {
        return Err("The multiplicative inverse of 0 does not exist.".to_string());
    }

    let (gcd, x, _) = extended_gcd(a.rem_euclid(m), m);

    if gcd != 1 {
        return Err(
            "`a` only has a multiplicative inverse (mod m) if it is relatively prime to m."
                .to_string(),
        );
    }

    Ok(x.rem_euclid(m))
}

/// Center-lifts a from [0, m) into (-m/2, m/2]. Result is congruent to a (mod m).
pub fn center_lift(a: i32, m: i32) -> i32 {
    assert!(m > 0, "Modulus `m` must be a positive integer");

    let a = a.rem_euclid(m);
    if a <= m / 2 {
        a
    } else {
        a - m
    }
}
