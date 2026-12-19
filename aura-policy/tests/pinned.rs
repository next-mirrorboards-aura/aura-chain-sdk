//! Przypięta polityka: wersja nigdy się nie cofa, ta sama wersja ma jedną treść (FW-256).

mod common;

use aura_policy::{Advance, PinError, Pinned};
use buffa::Message;
use common::{Names, Spec, Subject, proto};

fn bytes(owner: u64, version: u64, who: u64) -> Vec<u8> {
    proto(
        owner,
        version,
        &[Spec {
            allow: true,
            who: Subject::Identities(vec![who]),
            wake: false,
            call: Names::All,
            subscribe: Names::None,
        }],
    )
    .encode_to_vec()
}

#[test]
fn a_higher_version_replaces_the_pinned_policy() {
    let mut pinned = Pinned::new(&bytes(1, 3, 5)).unwrap();
    assert_eq!(pinned.advance(&bytes(1, 4, 6)), Ok(Advance::Newer));
    assert_eq!(pinned.policy().version(), 4);
    assert_eq!(pinned.bytes(), bytes(1, 4, 6));
    assert_eq!(pinned.advance(&bytes(1, 9, 7)), Ok(Advance::Newer));
    assert_eq!(pinned.policy().version(), 9);
}

#[test]
fn the_same_bytes_change_nothing() {
    let mut pinned = Pinned::new(&bytes(1, 3, 5)).unwrap();
    assert_eq!(pinned.advance(&bytes(1, 3, 5)), Ok(Advance::Same));
    assert_eq!(pinned.bytes(), bytes(1, 3, 5));
}

#[test]
fn the_pinned_policy_stays_after_every_refusal() {
    let mut pinned = Pinned::new(&bytes(1, 3, 5)).unwrap();
    let before = pinned.clone();

    assert_eq!(
        pinned.advance(&bytes(1, 2, 5)),
        Err(PinError::Older { pinned: 3, got: 2 })
    );
    assert_eq!(pinned.advance(&bytes(1, 3, 6)), Err(PinError::Conflict(3)));
    assert_eq!(
        pinned.advance(&bytes(2, 4, 5)),
        Err(PinError::Owner { pinned: 1, got: 2 })
    );
    assert_eq!(
        pinned.advance(&bytes(1, 4, 0)).map_err(|e| match e {
            PinError::Policy(error) => error.code(),
            _ => "other",
        }),
        Err("zero_identity")
    );
    assert_eq!(pinned, before);
}

#[test]
fn an_unreadable_policy_is_not_pinned() {
    assert_eq!(
        Pinned::new(&bytes(1, 0, 5)).map_err(|e| e.code()),
        Err("zero")
    );
}
