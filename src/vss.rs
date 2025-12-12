
use num_traits::One;
use num_traits::Zero;
use num_bigint::BigUint;
use crate::broker::{get_generator, get_prime_p, get_prime_q};
use crate::Share;


/// Verify a share against Feldman commitments.
/// LHS: g^y mod p
/// RHS: ∏ C_j^{x^j} mod p
/// Since g has order q, and y is computed mod q, g^y = g^{y mod q} always holds.
pub fn verify_shares(share: &Share, commitments: &[BigUint]) -> bool {
    let p = get_prime_p();
    let q = get_prime_q();
    let g = get_generator();

    if share.x.is_zero() {
        return false;
    }

    // LHS: g^y mod p
    let lhs = g.modpow(&share.y, &p);

    // RHS: product of C_j^{x^j} for j = 0..t-1
    // x^j is computed mod q (the order of g)
    let mut rhs = BigUint::one();
    let mut x_power = BigUint::one();
    
    for commitment in commitments {
        let term = commitment.modpow(&x_power, &p);
        rhs = (rhs * term) % &p;
        x_power = (x_power * &share.x) % &q;
    }

    lhs == rhs
}
