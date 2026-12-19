//! Wektory silnika z `testdata/policy/vectors.json`: kształt polityk z bajtów i decyzje.

mod common;

use aura_policy::{Act, Decision, Policy, decide};
use common::{Vectors, bytes_of, caller_of, policy_of};

#[test]
fn every_shape_vector_decodes_to_its_error() {
    let vectors = Vectors::load();
    assert!(vectors.shape.iter().any(|v| v.error.is_none()));
    assert!(vectors.shape.iter().any(|v| v.error.is_some()));

    for vector in &vectors.shape {
        let got = Policy::decode(&bytes_of(vector)).err().map(|error| error.code());
        assert_eq!(got, vector.error.as_deref(), "{}", vector.name);
    }
}

#[test]
fn every_decide_vector_has_its_decision() {
    let vectors = Vectors::load();
    assert!(vectors.decide.iter().any(|v| v.allow));
    assert!(vectors.decide.iter().any(|v| !v.allow));

    for vector in &vectors.decide {
        let policies: Vec<Policy> = vector.policies.iter().map(policy_of).collect();
        let caller = caller_of(&vector.caller);
        let act: Act<'_> = (&vector.act).into();
        let want = if vector.allow {
            Decision::Allow
        } else {
            Decision::Deny
        };
        assert_eq!(decide(&policies, &caller, act), want, "{}", vector.name);
    }
}
