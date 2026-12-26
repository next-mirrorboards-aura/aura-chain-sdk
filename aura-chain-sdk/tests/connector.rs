//! Część łącznika z pakietu sekretów komórki: jeden zapis, zasoby z listy połączeń i termin.

#![cfg(feature = "secrets")]

use aura_chain_sdk::cell::connections::{Connection, Connections, MOST_CONNECTIONS};
use aura_chain_sdk::cell::connector::{
    CONNECTOR_SECRET, ConnectorError, ConnectorKeys, MOST_DELEGATION_BYTES, MOST_EPOCHS,
    WITHHELD_REASONS, expires_at,
};
use aura_chain_sdk::proto::aura::cell::v1::ConnectorSecrets;
use aura_chain_sdk::proto::aura::keys::v1::{Keyless, OpenKey, ResourceKey, Withheld};
use buffa::Message as _;

const SENT: u64 = 1_798_000_000;

/// Seven days in seconds, the longest a delivery lives (FW-333). A number of its own: a change of the constant
/// in the code must fail here.
const WEEK: u64 = 604_800;

fn open(epoch: u64) -> OpenKey {
    OpenKey {
        epoch,
        key: vec![6; 32],
        ..Default::default()
    }
}

/// Zasób z rolą do odczytu i do zapisu.
fn resource(resource: u64, epochs: std::ops::RangeInclusive<u64>) -> ResourceKey {
    ResourceKey {
        resource,
        epoch: *epochs.end(),
        names_key: vec![3; 32],
        write_key: vec![4; 32],
        public_key: vec![5; 32],
        open: epochs.map(open).collect(),
        ..Default::default()
    }
}

fn withheld(resource: u64, reason: &str) -> Withheld {
    Withheld {
        resource,
        reason: reason.to_owned(),
        ..Default::default()
    }
}

fn keyless(resource: u64) -> Keyless {
    Keyless {
        resource,
        ..Default::default()
    }
}

/// Zasób 11 tylko do odczytu, 13 tylko do zapisu, 12 bez roli, a typ zasobu 15 nie ma klucza.
fn secrets() -> ConnectorSecrets {
    let reader = ResourceKey {
        write_key: Vec::new(),
        ..resource(11, 1..=3)
    };
    let writer = ResourceKey {
        open: Vec::new(),
        ..resource(13, 1..=1)
    };
    ConnectorSecrets {
        delegation: vec![1; 90],
        signing_key: vec![2; 32],
        resource_keys: vec![reader, writer],
        withheld: vec![withheld(12, "role")],
        keyless: vec![keyless(15)],
        expires_at: SENT + WEEK,
        ..Default::default()
    }
}

/// Lista z połączeniami do zasobów `resources`; `None` to połączenie do całej usługi.
fn list(resources: &[Option<u64>]) -> Connections {
    let connection = |(index, resource): (usize, &Option<u64>)| Connection {
        methods: vec!["/aura.xs3.v1.Bucket/GetObject".to_owned()],
        name: format!("files-{index}"),
        resource: *resource,
        service: 9,
        target: "aura/xs3".to_owned(),
    };
    Connections::new(resources.iter().enumerate().map(connection).collect()).unwrap()
}

#[test]
fn the_keys_come_back_from_their_one_form() {
    let bytes = secrets().encode_to_vec();
    let keys = ConnectorKeys::decode(&bytes, SENT).unwrap();
    assert_eq!(keys.encode().as_slice(), bytes);
    assert_eq!(keys.delegation(), [1; 90]);
    assert_eq!(keys.signing_key(), &[2; 32]);
    assert_eq!(keys.resource(11).unwrap().open.len(), 3);
    assert!(keys.resource(12).is_none() && keys.resource(14).is_none());
    assert_eq!(keys.withheld(12), Some("role"));
    assert_eq!(keys.withheld(11), None);
    // Bez klucza to nie odmowa, a odmowa to nie zasób bez klucza.
    assert_eq!((keys.withheld(15), keys.keyless(15)), (None, true));
    assert!(keys.resource(15).is_none());
    assert!(![11, 12, 13, 14].iter().any(|one| keys.keyless(*one)));
    assert_eq!(keys.expires_at(), SENT + WEEK);

    // Pole, którego wiadomość nie zna, na każdym poziomie, i zapis bez ostatniego bajtu.
    type Place = fn(&mut ConnectorSecrets) -> &mut buffa::UnknownFields;
    let places: [Place; 5] = [
        |s| &mut s.__buffa_unknown_fields,
        |s| &mut s.resource_keys[1].__buffa_unknown_fields,
        |s| &mut s.resource_keys[0].open[2].__buffa_unknown_fields,
        |s| &mut s.withheld[0].__buffa_unknown_fields,
        |s| &mut s.keyless[0].__buffa_unknown_fields,
    ];
    for (level, place) in places.iter().enumerate() {
        let mut more = secrets();
        place(&mut more).push(buffa::UnknownField {
            number: 15,
            data: buffa::UnknownFieldData::Varint(1),
        });
        let error = ConnectorKeys::decode(&more.encode_to_vec(), SENT).unwrap_err();
        assert_eq!(error, ConnectorError::Form, "{level}");
    }
    let error = ConnectorKeys::decode(&bytes[..bytes.len() - 1], SENT).unwrap_err();
    assert_eq!(error, ConnectorError::Shape);
}

/// Odebrana rola znika z następnej dostawy, a dostawa bez żadnego klucza jest dalej dostawą.
#[test]
fn a_part_with_every_key_withheld_is_a_part() {
    let mut none = secrets();
    none.resource_keys.clear();
    none.keyless.clear();
    none.withheld = vec![withheld(11, "role"), withheld(12, "closed")];
    let keys = ConnectorKeys::new(none, SENT).unwrap();
    keys.fits(&list(&[Some(11), Some(12)])).unwrap();
}

#[test]
fn the_keys_live_seven_days_from_the_earlier_of_the_proof_and_the_delivery() {
    assert_eq!(expires_at(SENT, SENT), SENT + WEEK);
    assert_eq!(expires_at(SENT - 100, SENT), SENT - 100 + WEEK);
    assert_eq!(expires_at(SENT + 100, SENT), SENT + WEEK);
    assert_eq!(expires_at(u64::MAX, u64::MAX), u64::MAX);

    for (at, passes) in [
        (0, false),
        (SENT, false),
        (SENT + 1, true),
        (SENT + WEEK, true),
        (SENT + WEEK + 1, false),
        (u64::MAX, false),
    ] {
        let mut secrets = secrets();
        secrets.expires_at = at;
        let read = ConnectorKeys::new(secrets, SENT).map(|_| ());
        let want = if passes {
            Ok(())
        } else {
            Err(ConnectorError::Expiry)
        };
        assert_eq!(read, want, "{at}");
    }
}

#[test]
fn the_part_speaks_of_the_resources_of_the_list_and_of_no_other() {
    let keys = ConnectorKeys::new(secrets(), SENT).unwrap();
    keys.fits(&list(&[
        Some(13),
        Some(11),
        Some(15),
        Some(12),
        None,
        Some(11),
    ]))
    .unwrap();
    for resources in [
        &[None][..],
        &[Some(11), Some(13), Some(15)],
        &[Some(12), Some(13), Some(15)],
        &[Some(11), Some(12), Some(13)],
        &[Some(11), Some(12), Some(13), Some(14)],
        &[Some(11), Some(12), Some(13), Some(14), Some(15)],
    ] {
        let refused = keys.fits(&list(resources));
        assert_eq!(refused, Err(ConnectorError::List), "{resources:?}");
    }

    // Połączenia tylko do całych usług też potrzebują klucza podpisu.
    let mut whole = secrets();
    whole.resource_keys.clear();
    whole.withheld.clear();
    whole.keyless.clear();
    let whole = ConnectorKeys::new(whole, SENT).unwrap();
    whole.fits(&list(&[None])).unwrap();
}

#[test]
fn a_part_out_of_its_bounds_is_refused() {
    type Change = fn(&mut ConnectorSecrets);
    let cases: &[(&str, Change, ConnectorError)] = &[
        (
            "no delegation",
            |s| s.delegation.clear(),
            ConnectorError::Delegation,
        ),
        (
            "short signing key",
            |s| s.signing_key.truncate(31),
            ConnectorError::Key,
        ),
        (
            "long signing key",
            |s| s.signing_key.push(2),
            ConnectorError::Key,
        ),
        (
            "no names key",
            |s| s.resource_keys[0].names_key.clear(),
            ConnectorError::Key,
        ),
        (
            "short write key",
            |s| s.resource_keys[1].write_key.truncate(31),
            ConnectorError::Key,
        ),
        (
            "long write key",
            |s| s.resource_keys[1].write_key.push(4),
            ConnectorError::Key,
        ),
        (
            "no key to write and none to read",
            |s| s.resource_keys[1].write_key.clear(),
            ConnectorError::Idle,
        ),
        (
            "no public key",
            |s| s.resource_keys[1].public_key.clear(),
            ConnectorError::Key,
        ),
        (
            "short open key",
            |s| s.resource_keys[0].open[0].key.truncate(31),
            ConnectorError::Key,
        ),
        (
            "no open key of an epoch",
            |s| s.resource_keys[0].open[2].key.clear(),
            ConnectorError::Key,
        ),
        (
            "resources out of order",
            |s| s.resource_keys.reverse(),
            ConnectorError::Resources,
        ),
        (
            "a resource twice",
            |s| s.resource_keys[1].resource = 11,
            ConnectorError::Resources,
        ),
        (
            "a resource with no number",
            |s| s.resource_keys[0].resource = 0,
            ConnectorError::Resources,
        ),
        (
            "a resource with a key and without",
            |s| s.withheld[0].resource = 13,
            ConnectorError::Resources,
        ),
        (
            "withheld out of order",
            |s| s.withheld.push(withheld(10, "role")),
            ConnectorError::Resources,
        ),
        (
            "a resource with a key and one of a type without",
            |s| s.keyless[0].resource = 13,
            ConnectorError::Resources,
        ),
        (
            "a refusal and a type without a key",
            |s| s.keyless[0].resource = 12,
            ConnectorError::Resources,
        ),
        (
            "keyless out of order",
            |s| s.keyless.push(keyless(14)),
            ConnectorError::Resources,
        ),
        (
            "a keyless resource with no number",
            |s| s.keyless[0].resource = 0,
            ConnectorError::Resources,
        ),
        (
            "too many of three kinds",
            |s| s.keyless = (100..130).map(keyless).collect(),
            ConnectorError::Resources,
        ),
        (
            "too many",
            |s| s.withheld = (100..130).map(|n| withheld(n, "role")).collect(),
            ConnectorError::Resources,
        ),
        (
            "epochs out of order",
            |s| s.resource_keys[0].open.swap(0, 1),
            ConnectorError::Epochs,
        ),
        (
            "an epoch twice",
            |s| s.resource_keys[0].open[0].epoch = 2,
            ConnectorError::Epochs,
        ),
        (
            "without the current epoch",
            |s| {
                s.resource_keys[0].open.pop();
            },
            ConnectorError::Epochs,
        ),
        (
            "an epoch after the current",
            |s| s.resource_keys[0].epoch = 2,
            ConnectorError::Epochs,
        ),
        (
            "the epoch 0",
            |s| s.resource_keys[0].open[0].epoch = 0,
            ConnectorError::Epochs,
        ),
        (
            "the current epoch 0",
            |s| s.resource_keys[1].epoch = 0,
            ConnectorError::Epochs,
        ),
        (
            "too many epochs",
            |s| s.resource_keys[0] = resource(11, 1..=MOST_EPOCHS as u64 + 1),
            ConnectorError::Epochs,
        ),
        (
            "an unknown reason",
            |s| s.withheld[0].reason = "because".to_owned(),
            ConnectorError::Reason,
        ),
    ];
    for (name, change, want) in cases {
        let mut secrets = secrets();
        change(&mut secrets);
        let refused = ConnectorKeys::new(secrets, SENT).map(|_| ());
        assert_eq!(refused, Err(*want), "{name}");
    }

    let mut most = secrets();
    most.resource_keys[0] = resource(11, 1..=MOST_EPOCHS as u64);
    most.withheld = (100..129)
        .map(|n| withheld(n, WITHHELD_REASONS[n as usize % WITHHELD_REASONS.len()]))
        .collect();
    ConnectorKeys::new(most, SENT).unwrap();
}

/// Ani wypis, ani odmowa nie pokazują kluczy.
#[test]
fn what_is_printed_has_no_key() {
    let printed = format!("{:?}", ConnectorKeys::new(secrets(), SENT).unwrap());
    assert_eq!(
        printed,
        format!(
            "ConnectorKeys {{ resources: [11, 13, 12, 15], expires_at: {}, .. }}",
            SENT + WEEK
        )
    );
}

/// The largest part of a connector fits a secret and its package: no list a person approves is one
/// whose keys cannot be delivered.
#[test]
fn the_largest_part_fits_the_package_and_a_longer_delegation_is_refused() {
    use aura_chain_sdk::secrets::{MOST_SECRET_BYTES, STATE_KEY_BYTES, STATE_KEY_SECRET, Secrets};
    use zeroize::Zeroizing;

    let first = u64::MAX - MOST_EPOCHS as u64 + 1;
    let numbered = |index| resource(u64::MAX - index, first..=u64::MAX);
    let mut most = ConnectorSecrets {
        delegation: vec![1; MOST_DELEGATION_BYTES],
        resource_keys: (0..MOST_CONNECTIONS as u64).rev().map(numbered).collect(),
        withheld: Vec::new(),
        keyless: Vec::new(),
        ..secrets()
    };
    let bytes = ConnectorKeys::new(most.clone(), SENT).unwrap().encode();
    assert!(bytes.len() <= MOST_SECRET_BYTES, "{}", bytes.len());
    let mut package = Secrets::new();
    package.insert(CONNECTOR_SECRET, bytes).unwrap();
    package
        .insert(STATE_KEY_SECRET, Zeroizing::new(vec![1; STATE_KEY_BYTES]))
        .unwrap();

    most.delegation.push(1);
    assert_eq!(
        ConnectorKeys::new(most, SENT).err(),
        Some(ConnectorError::Delegation)
    );
}
