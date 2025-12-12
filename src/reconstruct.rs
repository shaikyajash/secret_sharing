use std::collections::HashSet;
use num_bigint::BigUint;

use num_traits::{One, Zero};
use crate::{Share, broker::{ShamirError, get_prime_q}};


/// Reconstructing the secret from any set of `m` shares where m >= threshold.
/// All arithmetic is done mod q (the order of the generator).
pub fn reconstruct_secret(shares: &[Share]) -> Result<BigUint, ShamirError> {
    let q = get_prime_q();

    // validate shares: x, y in fields and x's are distinct
    let mut seen = HashSet::new();

    for s in shares {
        if s.x.is_zero() {
            return Err(ShamirError::InvalidShare);
        }

        if !seen.insert(s.x.clone()) {
            return Err(ShamirError::DuplicateX);
        }
    }

    // Use all provided shares (m >= threshold) for interpolation
    let m = shares.len();
    let mut secret = BigUint::zero();

    for i in 0..m {
        let xi = &shares[i].x;
        let yi = &shares[i].y;

        // compute Lagrange basis λ_i = Π_{j≠i} (x_j * inv(x_j - x_i)) mod q
        let mut num = BigUint::one();
        let mut den = BigUint::one();

        for j in 0..m {
            if j == i {
                continue;
            };
            let xj = &shares[j].x;

            num = (num * xj) % &q;
            // diff = (xj - xi) mod q (avoid negativity)
            let diff = if xj >= xi {
                (xj - xi) % &q
            } else {
                (&q + xj - xi) % &q
            };
            den = (den * diff) % &q;
        }

        if den.is_zero() {
            return Err(ShamirError::InvalidShare); // singular or bad input
        }

        // a^(q−2) ≡ a^(−1) (mod q) by Fermat's little theorem
        let exponent = &q - BigUint::from(2u32);
        let den_inv = den.modpow(&exponent, &q);
        let lambda = (num * den_inv) % &q;

        // secret += y_i * λ_i (mod q)
        secret = (secret + (yi * lambda)) % &q;
    }

    Ok(secret)
}
