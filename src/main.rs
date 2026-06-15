//! A small scripted demo of `safe-ledger`.
//!
//! Run with `cargo run`. It walks through a normal transfer and then shows the
//! ledger rejecting each of the attacks the library is designed to stop. The
//! goal is that someone skimming the repo can see the security properties in
//! action without reading the source.

use safe_ledger::{Ledger, LedgerError};

fn main() {
    let mut ledger = Ledger::new();

    // Set up three accounts. Alice is funded; Mallory is our attacker.
    for account in ["alice", "bob", "mallory"] {
        ledger
            .open_account(account)
            .expect("fresh account ids are unique");
    }
    ledger.mint("alice", 1_000).expect("mint to a fresh account");

    println!("== safe-ledger demo ==\n");
    print_balances(&ledger);

    // 1. A legitimate transfer signed by the owner.
    section("1. Alice (the owner) sends 250 to Bob");
    report(ledger.transfer("alice", "alice", "bob", 250));
    print_balances(&ledger);

    // 2. Authorization: Mallory tries to move Alice's funds.
    section("2. Mallory tries to pull 500 OUT OF Alice's account");
    report(ledger.transfer("mallory", "alice", "mallory", 500));

    // 3. Underflow: Alice tries to spend more than she has.
    section("3. Alice tries to spend 10_000 (she only has 750)");
    report(ledger.transfer("alice", "alice", "bob", 10_000));

    // 4. Overflow: crediting an account already at u64::MAX.
    section("4. Bob is pushed to u64::MAX, then Alice tries to credit him 1 more");
    let bob_balance = ledger.balance("bob").expect("bob exists");
    ledger
        .mint("bob", u64::MAX - bob_balance)
        .expect("top bob up to the maximum");
    report(ledger.transfer("alice", "alice", "bob", 1));

    // 5. Input validation: zero amount.
    section("5. Alice tries a zero-value transfer");
    report(ledger.transfer("alice", "alice", "bob", 0));

    println!("\nEvery attack above was rejected with a typed error and left the");
    println!("ledger unchanged. That is the whole point of the project.");
}

/// Print the result of an operation as either a success or the exact error.
fn report(result: Result<(), LedgerError>) {
    match result {
        Ok(()) => println!("   -> OK (allowed)"),
        Err(e) => println!("   -> REJECTED: {e}"),
    }
}

fn section(title: &str) {
    println!("\n{title}");
}

fn print_balances(ledger: &Ledger) {
    print!("   balances:");
    for account in ["alice", "bob", "mallory"] {
        if let Ok(balance) = ledger.balance(account) {
            print!(" {account}={balance}");
        }
    }
    println!();
}
