mod broker;
mod reconstruct;
mod utils;
mod vss;
use std::io::{self, Write};

use crate::utils::readers::{read_biguint, read_usize};
use crate::vss::verify_shares;
use crate::{
    broker::{Broker, Share, MIN_SECRET_BITS},
    reconstruct::reconstruct_secret,
};

fn main() {
    loop {
        println!(" 1. To Generate Shares ");
        println!(" 2. To Reconstruct Secret ");
        println!(" 3. To Verify a Share ");
        println!(" 4. Exit ");
        println!(" Enter your choice : ");

        io::stdout().flush().unwrap();

        let mut choice = String::new();

        io::stdin().read_line(&mut choice).unwrap();
        let choice = choice.trim();

        match choice {
            "1" => generate_shares_caller(),
            "2" => reconstruct_secret_caller(),
            "3" => verify_shares_caller(),
            "4" => {
                println!("Bye!!!");
                break;
            }
            _ => println!("Invalid Choice , Please try again\n"),
        }
    }
}




pub fn generate_shares_caller() {
    let secret = read_biguint("Enter the secret (minimum 256 bits / 32 bytes): ");

        // Check minimum secret size (256 bits) for security
        if secret.bits() < MIN_SECRET_BITS {
            
            println!("\n❌ Error: Secret too small!");
            println!("   Your secret: {} bits", secret.bits());
            println!("   Minimum required: {} bits ({} bytes)", MIN_SECRET_BITS, MIN_SECRET_BITS / 8);
            println!("\n   Tips:");
            println!("   - Use a 32+ character passphrase");
            println!("   - Use a 256-bit random number");
            println!("   - Use a SHA256 hash of your secret\n");
            return;
            
            
        }
    
    // Show the secret size info
    println!("Secret size: {} bits ({} bytes)", secret.bits(), (secret.bits() + 7) / 8);
    
    let threshold = read_usize("Enter the threshold: ");
    let total = read_usize("Enter the number of shares to generate: ");

    let broker = match Broker::new(threshold) {
        Ok(x) => x,
        Err(e) => {
            println!("Broker error: {:?}", e);
            return;
        }
    };

    let shares = match broker.split_secret(&secret, total) {


        Ok(s) => s,
        Err(e) => {
            println!("Error generating shares: {:?}", e);
            return;
        }

    };

    println!("\n✓ Generated Shares and Commitments:\n");
    for share in &shares.0 {
        println!("x:{} , y:\"{}\"", share.x, share.y);
    }
    println!();
    for (i, commitment) in shares.1.iter().enumerate() {
        println!("Commitment C_{}: {}", i, commitment);
    }
    println!();
}



pub fn reconstruct_secret_caller() {
    let count = read_usize("Enter the number of shares to use for reconstruction: ");
    let mut shares = Vec::new();

    for i in 0..count {
        println!("Share {}:", i + 1);
        let x = read_biguint(" Enter x: ");
        let y = read_biguint(" Enter y: ");
        shares.push(Share { x, y });
    }

    match reconstruct_secret(&shares) {
        Ok(secret) => {
            // Always show numeric value
            println!("Reconstructed Secret (numeric): {}", secret);
            
            // Also try to show as text if it's printable ASCII
            let bytes = secret.to_bytes_be();
            if !bytes.is_empty() && bytes.iter().all(|&b| b >= 32 && b <= 126) {
                if let Ok(s) = String::from_utf8(bytes) {
                    println!("Reconstructed Secret (text): {}", s);
                }
            }
        }
        Err(e) => println!("Error reconstructing secret: {:?}", e),
    }
}



pub fn verify_shares_caller(){
    let read_commitments_count = read_usize("Enter the number of commitments: ");
    let mut commitments = Vec::new();
    for i in 0..read_commitments_count {
        let commitment = read_biguint(&format!("Enter commitment {}: ", i + 1));
        commitments.push(commitment);
    }

    // getting the share to verify 
    println!("Enter the share to verify:");
    let x = read_biguint(" Enter x: ");
    let y = read_biguint(" Enter y: ");
    let read_share = Share { x, y };

    let verification_result  = verify_shares(&read_share, &commitments);
    if verification_result {
        println!("Share is valid according to the commitments.\n");
    } else {
        println!("Share is NOT valid according to the commitments.\n");
    }



}