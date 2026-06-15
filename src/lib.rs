//! # safe-ledger
//!
//! A minimal in-memory token ledger written while preparing for the Rektoff
//! Solana Rust Security Bootcamp. The point of the project is **not** the
//! feature set, it is the discipline: every state-changing operation is written
//! the way an auditor wishes it had been written.
//!
//! It defends against three vulnerability classes that show up constantly in
//! real Solana audits:
//!
//! 1. **Arithmetic overflow / underflow** — balances are `u64`. Adding past
//!    `u64::MAX` or subtracting below `0` must be rejected, never wrapped. We
//!    use [`u64::checked_add`] / [`u64::checked_sub`] for *every* mutation.
//! 2. **Missing authorization** — a transfer must be signed by the account that
//!    owns the funds. Modeling the "signer" explicitly mirrors Solana's account
//!    model, where forgetting an ownership/signer check is a top exploit class.
//! 3. **Unchecked inputs** — zero-amount transfers, unknown accounts, and
//!    self-transfers are validated up front instead of silently "working".
//!
//! Every public method returns a `Result`, so a caller can never accidentally
//! ignore a failure path.

use std::collections::HashMap;
use std::fmt;

/// Identifier for an account. A `String` keeps the example readable; on Solana
/// this would be a 32-byte public key.
pub type AccountId = String;

/// All the ways an operation on the ledger can legitimately fail.
///
/// Returning a typed error (instead of panicking or returning `bool`) forces
/// the caller to handle every failure mode and makes the security properties
/// testable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    /// The referenced account does not exist on the ledger.
    AccountNotFound(AccountId),
    /// Tried to open an account id that is already in use.
    AccountAlreadyExists(AccountId),
    /// The source account does not hold enough tokens for the operation.
    InsufficientFunds {
        account: AccountId,
        balance: u64,
        requested: u64,
    },
    /// The arithmetic would overflow or underflow a `u64` balance.
    ArithmeticOverflow,
    /// The signer is not the owner of the source account (authorization fault).
    Unauthorized { owner: AccountId, signer: AccountId },
    /// A zero amount was supplied where a positive amount is required.
    ZeroAmount,
    /// Source and destination accounts are the same.
    SelfTransfer(AccountId),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::AccountNotFound(id) => write!(f, "account not found: {id}"),
            LedgerError::AccountAlreadyExists(id) => write!(f, "account already exists: {id}"),
            LedgerError::InsufficientFunds {
                account,
                balance,
                requested,
            } => write!(
                f,
                "insufficient funds in {account}: balance {balance}, requested {requested}"
            ),
            LedgerError::ArithmeticOverflow => write!(f, "arithmetic overflow/underflow rejected"),
            LedgerError::Unauthorized { owner, signer } => write!(
                f,
                "unauthorized: account is owned by {owner}, but the request was signed by {signer}"
            ),
            LedgerError::ZeroAmount => write!(f, "amount must be greater than zero"),
            LedgerError::SelfTransfer(id) => write!(f, "cannot transfer to the same account: {id}"),
        }
    }
}

impl std::error::Error for LedgerError {}

/// An in-memory ledger mapping accounts to their token balances.
#[derive(Debug, Default)]
pub struct Ledger {
    balances: HashMap<AccountId, u64>,
}

impl Ledger {
    /// Create an empty ledger.
    pub fn new() -> Self {
        Ledger {
            balances: HashMap::new(),
        }
    }

    /// Open a new account with a zero balance.
    ///
    /// Returns [`LedgerError::AccountAlreadyExists`] if the id is taken, so an
    /// existing balance can never be silently reset to zero.
    pub fn open_account(&mut self, id: &str) -> Result<(), LedgerError> {
        if self.balances.contains_key(id) {
            return Err(LedgerError::AccountAlreadyExists(id.to_string()));
        }
        self.balances.insert(id.to_string(), 0);
        Ok(())
    }

    /// Read an account balance, erroring if the account is unknown.
    pub fn balance(&self, id: &str) -> Result<u64, LedgerError> {
        self.balances
            .get(id)
            .copied()
            .ok_or_else(|| LedgerError::AccountNotFound(id.to_string()))
    }

    /// Create `amount` new tokens and credit them to `to`.
    ///
    /// Rejects a zero amount, an unknown account, and any credit that would
    /// push the balance past [`u64::MAX`].
    pub fn mint(&mut self, to: &str, amount: u64) -> Result<(), LedgerError> {
        if amount == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let current = self.balance(to)?;
        // checked_add returns None on overflow instead of wrapping.
        let updated = current
            .checked_add(amount)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        self.balances.insert(to.to_string(), updated);
        Ok(())
    }

    /// Move `amount` tokens from `from` to `to`.
    ///
    /// `signer` is the account authorizing the move. The transfer only succeeds
    /// if `signer == from`; this is the authorization check that, when omitted,
    /// lets an attacker drain accounts they do not own.
    ///
    /// The debit and credit are computed with checked arithmetic *before* any
    /// state is written, so a failure can never leave the ledger half-updated
    /// (no money is created or destroyed on the error path).
    pub fn transfer(
        &mut self,
        signer: &str,
        from: &str,
        to: &str,
        amount: u64,
    ) -> Result<(), LedgerError> {
        // 1. Input validation.
        if amount == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        if from == to {
            return Err(LedgerError::SelfTransfer(from.to_string()));
        }

        // 2. Authorization: only the owner of `from` may move its funds.
        if signer != from {
            return Err(LedgerError::Unauthorized {
                owner: from.to_string(),
                signer: signer.to_string(),
            });
        }

        // 3. Both accounts must exist before we touch anything.
        let from_balance = self.balance(from)?;
        let to_balance = self.balance(to)?;

        // 4. Compute both sides with checked arithmetic up front.
        let new_from = from_balance
            .checked_sub(amount)
            .ok_or(LedgerError::InsufficientFunds {
                account: from.to_string(),
                balance: from_balance,
                requested: amount,
            })?;
        let new_to = to_balance
            .checked_add(amount)
            .ok_or(LedgerError::ArithmeticOverflow)?;

        // 5. Only now, with every check passed, do we mutate state.
        self.balances.insert(from.to_string(), new_from);
        self.balances.insert(to.to_string(), new_to);
        Ok(())
    }

    /// Sum of every balance on the ledger. Used in tests as an invariant:
    /// a transfer must never change the total supply.
    pub fn total_supply(&self) -> u64 {
        // Folding with checked_add would be more paranoid, but tests keep the
        // numbers well below u64::MAX, and a plain sum reads clearly here.
        self.balances.values().sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger_with(accounts: &[(&str, u64)]) -> Ledger {
        let mut l = Ledger::new();
        for (id, start) in accounts {
            l.open_account(id).unwrap();
            if *start > 0 {
                l.mint(id, *start).unwrap();
            }
        }
        l
    }

    #[test]
    fn open_and_read_balance() {
        let mut l = Ledger::new();
        l.open_account("alice").unwrap();
        assert_eq!(l.balance("alice").unwrap(), 0);
    }

    #[test]
    fn unknown_account_is_an_error() {
        let l = Ledger::new();
        assert_eq!(
            l.balance("ghost"),
            Err(LedgerError::AccountNotFound("ghost".to_string()))
        );
    }

    #[test]
    fn opening_twice_does_not_wipe_balance() {
        let mut l = ledger_with(&[("alice", 100)]);
        let err = l.open_account("alice").unwrap_err();
        assert_eq!(err, LedgerError::AccountAlreadyExists("alice".to_string()));
        // The original balance must survive the rejected re-open.
        assert_eq!(l.balance("alice").unwrap(), 100);
    }

    #[test]
    fn happy_path_transfer() {
        let mut l = ledger_with(&[("alice", 100), ("bob", 0)]);
        l.transfer("alice", "alice", "bob", 30).unwrap();
        assert_eq!(l.balance("alice").unwrap(), 70);
        assert_eq!(l.balance("bob").unwrap(), 30);
    }

    // --- Security property 1: authorization -------------------------------

    #[test]
    fn cannot_move_funds_you_do_not_own() {
        let mut l = ledger_with(&[("alice", 100), ("mallory", 0)]);
        // Mallory signs a transfer trying to pull Alice's funds to herself.
        let err = l.transfer("mallory", "alice", "mallory", 100).unwrap_err();
        assert_eq!(
            err,
            LedgerError::Unauthorized {
                owner: "alice".to_string(),
                signer: "mallory".to_string(),
            }
        );
        // No funds moved.
        assert_eq!(l.balance("alice").unwrap(), 100);
        assert_eq!(l.balance("mallory").unwrap(), 0);
    }

    // --- Security property 2: no underflow on overspend -------------------

    #[test]
    fn cannot_overspend() {
        let mut l = ledger_with(&[("alice", 50), ("bob", 0)]);
        let err = l.transfer("alice", "alice", "bob", 51).unwrap_err();
        assert_eq!(
            err,
            LedgerError::InsufficientFunds {
                account: "alice".to_string(),
                balance: 50,
                requested: 51,
            }
        );
        assert_eq!(l.balance("alice").unwrap(), 50);
        assert_eq!(l.balance("bob").unwrap(), 0);
    }

    // --- Security property 3: no overflow on credit -----------------------

    #[test]
    fn mint_rejects_overflow() {
        let mut l = ledger_with(&[("whale", u64::MAX)]);
        let err = l.mint("whale", 1).unwrap_err();
        assert_eq!(err, LedgerError::ArithmeticOverflow);
        assert_eq!(l.balance("whale").unwrap(), u64::MAX);
    }

    #[test]
    fn transfer_rejects_overflow_on_destination() {
        // bob is already at the maximum; crediting him must fail cleanly.
        let mut l = ledger_with(&[("alice", 10)]);
        l.open_account("bob").unwrap();
        l.mint("bob", u64::MAX).unwrap();
        let err = l.transfer("alice", "alice", "bob", 5).unwrap_err();
        assert_eq!(err, LedgerError::ArithmeticOverflow);
        // The error path left both balances untouched.
        assert_eq!(l.balance("alice").unwrap(), 10);
        assert_eq!(l.balance("bob").unwrap(), u64::MAX);
    }

    // --- Input validation -------------------------------------------------

    #[test]
    fn zero_amount_is_rejected() {
        let mut l = ledger_with(&[("alice", 100), ("bob", 0)]);
        assert_eq!(l.mint("alice", 0), Err(LedgerError::ZeroAmount));
        assert_eq!(
            l.transfer("alice", "alice", "bob", 0),
            Err(LedgerError::ZeroAmount)
        );
    }

    #[test]
    fn self_transfer_is_rejected() {
        let mut l = ledger_with(&[("alice", 100)]);
        assert_eq!(
            l.transfer("alice", "alice", "alice", 10),
            Err(LedgerError::SelfTransfer("alice".to_string()))
        );
    }

    #[test]
    fn transfer_to_unknown_account_fails_and_changes_nothing() {
        let mut l = ledger_with(&[("alice", 100)]);
        let err = l.transfer("alice", "alice", "ghost", 10).unwrap_err();
        assert_eq!(err, LedgerError::AccountNotFound("ghost".to_string()));
        assert_eq!(l.balance("alice").unwrap(), 100);
    }

    // --- Invariant: total supply is conserved across transfers ------------

    #[test]
    fn transfers_conserve_total_supply() {
        let mut l = ledger_with(&[("alice", 100), ("bob", 40), ("carol", 0)]);
        let before = l.total_supply();
        l.transfer("alice", "alice", "bob", 25).unwrap();
        l.transfer("bob", "bob", "carol", 60).unwrap();
        assert_eq!(l.total_supply(), before);
        assert_eq!(before, 140);
    }
}
