use std::io::{self, Write};

use num_bigint::BigUint;

pub fn read_biguint(prompt: &str) -> BigUint {
    loop {
        print!("{}", prompt);
        io::stdout().flush().expect("flush failed");
        let mut input = String::new();

        if io::stdin().read_line(&mut input).is_err() {
            println!("Failed to read input, Try again.");
            continue;
        }

        match input.trim().parse::<BigUint>() {
            Ok(num) => return num,
            Err(_) => {
                // If parsing as decimal fails, try interpreting as bytes (for text secrets)
                return BigUint::from_bytes_be(input.trim().as_bytes());
            }
        }
    }
}

pub fn read_usize(prompt: &str) -> usize {
    loop {
        println!("{}", prompt);
        io::stdout().flush().expect("flush failed");
        let mut input = String::new();

        if io::stdin().read_line(&mut input).is_err() {
            println!("Failed to read input, Try again");
            continue;
        }
        match input.trim().parse::<usize>() {
            Ok(num) => return num,
            Err(_) => println!("Invalid number, try again"),
        }
    }
}
