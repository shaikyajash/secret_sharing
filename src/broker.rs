use num_bigint::{BigUint, RandBigInt};
use num_traits::Zero;
use rand::rngs::OsRng;


#[derive(Debug)]
pub enum ShamirError {
    ThresholdTooLow,
    InvalidShare,
    DuplicateX,
    SecretTooBig,
}

/// A single share (x, y) in the field mod `q` (generator order).
#[derive(Debug, Clone)]
pub struct Share {
    pub x: BigUint,
    pub y: BigUint,
}

/// RFC 3526 Group 14 (2048-bit MODP Group)
/// This is a safe prime: p = 2q + 1 where both p and q are prime
/// 
/// p = 2^2048 - 2^1984 - 1 + 2^64 * { floor(2^1918 * pi) + 124476 }
pub fn get_prime_p() -> BigUint {

    BigUint::parse_bytes(
            b"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1\
              29024E088A67CC74020BBEA63B139B22514A08798E3404DD\
              EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
              E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
              EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D\
              C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F\
              83655D23DCA3AD961C62F356208552BB9ED529077096966D\
              670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\
              E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9\
              DE2BCBF6955817183995497CEA956AE515D2261898FA0510\
              15728E5A8AACAA68FFFFFFFFFFFFFFFF",
            16
        ).unwrap_or(BigUint::from(23u32))
        
}

/// Get the prime order q of the generator.
/// q = (p - 1) / 2
/// For RFC 3526 Group 14, this is a 2047-bit prime
pub fn get_prime_q() -> BigUint {
    let p = get_prime_p();
    (&p - BigUint::from(1u32)) / BigUint::from(2u32)
}

/// Get the generator for Feldman VSS.
/// g = 2 has order q in Z_p* (as specified in RFC 3526)
pub fn get_generator() -> BigUint {
    BigUint::from(2u32)
}

/// Minimum secret size in bits for security against brute force attacks on commitments
pub const MIN_SECRET_BITS: u64 = 256;

/// Shamir Secret Sharer over prime-order subgroup.
/// Arithmetic is done mod q (generator order), commitments are computed mod p.
pub struct Broker {
    p: BigUint,  // Prime modulus for commitments
    q: BigUint,  // Prime order of generator (for polynomial arithmetic)
    threshold: usize,
}

impl Broker {
    /// Creates a new Broker using the default primes.
    pub fn new(threshold: usize) -> Result<Self, ShamirError> {
        if threshold < 2 {
            return Err(ShamirError::ThresholdTooLow);
        }
        let p = get_prime_p();
        let q = get_prime_q();
        Ok(Broker { p, q, threshold })
    }
    
    /// Split `secret` into `n_shares` shares with the configured threshold.
    ///
    /// `secret` must be:
    /// - At least 256 bits (for security against brute force)
    /// - Less than q (the group order)
    pub fn split_secret(
        &self,
        secret: &BigUint,
        n_shares: usize,
    ) -> Result<(Vec<Share>, Vec<BigUint>), ShamirError> {
        if n_shares < self.threshold {
            return Err(ShamirError::ThresholdTooLow);
        }
        
        
        if secret >= &self.q {
            return Err(ShamirError::SecretTooBig);
        }
        
        let mut rng = OsRng;
        // coefficients: a0 = secret, a1..a_{t-1} random in [0, q)
        let mut coefficients = Vec::with_capacity(self.threshold);
        coefficients.push(secret.clone());

        for _ in 1..self.threshold {
            let c = rng.gen_biguint_range(&BigUint::zero(), &self.q);
            coefficients.push(c);
        }

        let commitments = self.generate_commitments_feldman(&coefficients);
        
        // Produce shares at x = 1..=n_shares
        let mut shares = Vec::with_capacity(n_shares);
        for i in 1..=n_shares {
            let x = BigUint::from(i as u32);
            let y = self.evaluate_polynomial(&coefficients, &x);
            shares.push(Share { x, y });
        }
    
        Ok((shares, commitments))
    }

    /// Generate Feldman commitments: C_j = g^{a_j} mod p
    fn generate_commitments_feldman(&self, coefficients: &[BigUint]) -> Vec<BigUint> {
        let g = get_generator();
        let mut commitments = Vec::with_capacity(coefficients.len());
        
        for coeff in coefficients {
            let commitment = g.modpow(coeff, &self.p);
            commitments.push(commitment);
        }
        
        commitments
    }

    /// Evaluate polynomial at x, all arithmetic mod q.
    /// f(x) = a_0 + a_1*x + a_2*x^2 + ... mod q
    fn evaluate_polynomial(&self, coefficients: &[BigUint], x: &BigUint) -> BigUint {
        let mut result = BigUint::zero();
        let mut x_pow = BigUint::from(1u32);
        
        for coeff in coefficients {
            let term = (coeff * &x_pow) % &self.q;
            result = (result + term) % &self.q;
            x_pow = (x_pow * x) % &self.q;
        }
        
        result
    }



    
}
