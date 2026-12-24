//! Opis zasobu (`aura.resource.v1.Description`) na wspólnych wektorach
//! `testdata/resource/description.json`: test pisze plik z przypadków poniżej
//! (`AURA_RESOURCE_UPDATE_VECTORS=1 cargo test -p aura-chain-sdk --test description`), a każdy inny
//! przebieg sprawdza go co do bajtu. Kit, demon skarbca, usługa kluczy i `x` czytają opis tym samym
//! dekoderem, więc wektory są jego umową.

use aura_chain_sdk::resource::description::{
    self, Description, DescriptionError, Key, KeyHolder, MAX_DESCRIPTION_BYTES, MAX_KEY_VERSION,
    MAX_MEMBERS, MAX_ROLES, Role,
};
use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use curve25519_dalek::scalar::Scalar;

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../testdata/resource/description.json"
);

const SALT: [u8; 32] = [7; 32];
const PUBLIC: [u8; 32] = [9; 32];

/// Pisze protobuf ręcznie, żeby wektory miały także bajty, których koder nigdy nie daje.
#[derive(Default, Clone)]
struct Wire(Vec<u8>);

impl Wire {
    fn varint(mut self, mut value: u64) -> Self {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                self.0.push(byte);
                return self;
            }
            self.0.push(byte | 0x80);
        }
    }

    fn tag(self, field: u64, wire: u64) -> Self {
        self.varint(field << 3 | wire)
    }

    fn uint(self, field: u64, value: u64) -> Self {
        self.tag(field, 0).varint(value)
    }

    fn bytes(self, field: u64, value: &[u8]) -> Self {
        let mut wire = self.tag(field, 2).varint(value.len() as u64);
        wire.0.extend_from_slice(value);
        wire
    }

    fn text(self, field: u64, value: &str) -> Self {
        self.bytes(field, value.as_bytes())
    }

    fn message(self, field: u64, value: &Wire) -> Self {
        self.bytes(field, &value.0)
    }

    fn raw(mut self, value: &[u8]) -> Self {
        self.0.extend_from_slice(value);
        self
    }
}

fn role(name: &str, members: &[u64]) -> Wire {
    let mut packed = Wire::default();
    for member in members {
        packed = packed.varint(*member);
    }
    // Pusta nazwa w postaci kanonicznej to brak pola.
    let wire = if name.is_empty() {
        Wire::default()
    } else {
        Wire::default().text(1, name)
    };
    if members.is_empty() {
        wire
    } else {
        wire.bytes(2, &packed.0)
    }
}

/// Klucz zapisu epoki `epoch`: punkt rzędu pierwszego, jak z ziarna.
fn write(epoch: u64) -> [u8; 32] {
    (ED25519_BASEPOINT_POINT * Scalar::from(1000 + epoch))
        .compress()
        .to_bytes()
}

/// Klucze zapisu epok od 1 do `version`.
fn writes(version: u64) -> Vec<[u8; 32]> {
    (1..=version).map(write).collect()
}

/// Klucz z kluczami zapisu każdej epoki do `version` (żadnych przy epoce spoza granicy).
fn key(version: u64, public: &[u8]) -> Wire {
    let all = if (1..=MAX_KEY_VERSION).contains(&version) {
        writes(version)
    } else {
        Vec::new()
    };
    let refs: Vec<&[u8]> = all.iter().map(|bytes| bytes.as_slice()).collect();
    key_with(version, public, &refs)
}

fn key_with(version: u64, public: &[u8], write_keys: &[&[u8]]) -> Wire {
    let mut wire = if version == 0 {
        Wire::default()
    } else {
        Wire::default().uint(1, version)
    };
    if !public.is_empty() {
        wire = wire.bytes(2, public);
    }
    for write_key in write_keys {
        wire = wire.bytes(3, write_key);
    }
    wire
}

/// Opis bez ról z kluczem epoki `version` i kluczami zapisu `write_keys`.
fn with_writes(version: u64, write_keys: &[&[u8]]) -> Wire {
    described("x", &[], Some(key_with(version, &PUBLIC, write_keys)), &[])
}

/// Zapis punktu `y = p + 1` (2^255 − 18): ten sam punkt co `y = 1`, ale nie w postaci kanonicznej.
fn non_canonical_identity() -> [u8; 32] {
    let mut bytes = [0xff; 32];
    bytes[0] = 0xee;
    bytes[31] = 0x7f;
    bytes
}

/// Punkt podgrupy rzędu pierwszego z dodaną składową skrętu (rzędu 8ℓ): klucz z ziarna nigdy taki
/// nie jest.
fn with_torsion() -> [u8; 32] {
    (ED25519_BASEPOINT_POINT * Scalar::from(1001u64) + EIGHT_TORSION[1])
        .compress()
        .to_bytes()
}

/// Bajty, które nie są punktem krzywej (brak pierwiastka dla `x`).
fn off_the_curve() -> [u8; 32] {
    (2u8..)
        .map(|y| {
            let mut bytes = [0; 32];
            bytes[0] = y;
            bytes
        })
        .find(|bytes| {
            curve25519_dalek::edwards::CompressedEdwardsY(*bytes)
                .decompress()
                .is_none()
        })
        .expect("some small y is off the curve")
}

/// Opis z nazwą, rolami, kluczem, solą, polami typu i wersją katalogu 1, w postaci kanonicznej.
fn described(name: &str, roles: &[Wire], key: Option<Wire>, spec: &[u8]) -> Wire {
    unversioned(name, roles, key, spec).uint(7, 1)
}

/// Opis bez wersji katalogu: wszystko poza polem 7.
fn unversioned(name: &str, roles: &[Wire], key: Option<Wire>, spec: &[u8]) -> Wire {
    let mut wire = Wire::default();
    if !name.is_empty() {
        wire = wire.text(1, name);
    }
    for role in roles {
        wire = wire.message(2, role);
    }
    if let Some(key) = key {
        wire = wire.message(3, &key);
    }
    wire = wire.bytes(5, &SALT);
    if !spec.is_empty() {
        wire = wire.bytes(6, spec);
    }
    wire
}

fn plain() -> Wire {
    described(
        "photos",
        &[role("reader", &[3, 7])],
        Some(key(1, &PUBLIC)),
        b"\x08\x01",
    )
}

/// Opis dokładnie `size` bajtów: pola typu dopełniają resztę.
fn sized(size: usize) -> Wire {
    let bare = described("a", &[], None, &[]).0.len();
    // Pole 6: znacznik, długość (2 bajty od 128) i treść.
    let spec = size - bare - 3;
    let wire = described("a", &[], None, &vec![0x55; spec]);
    assert_eq!(wire.0.len(), size);
    wire
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    description: String,
    domain: String,
    cases: Vec<Case>,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    hex: String,
    /// Nazwa odmowy albo `null`, gdy dekoder przyjmuje opis.
    error: Option<String>,
    /// Skrót przyjętego opisu.
    digest: Option<String>,
}

fn cases() -> Vec<(&'static str, Wire)> {
    let many_roles: Vec<Wire> = (0..=MAX_ROLES)
        .map(|index| role(&format!("r{index:02}"), &[1]))
        .collect();
    let most_roles = &many_roles[..MAX_ROLES];
    let members: Vec<u64> = (1..=MAX_MEMBERS as u64).collect();
    let too_many: Vec<u64> = (1..=MAX_MEMBERS as u64 + 1).collect();
    vec![
        ("plain", plain()),
        ("no roles and no key", described("x", &[], None, &[])),
        (
            "the longest name",
            described(&"a".repeat(63), &[], None, &[]),
        ),
        (
            "a name of 64 characters",
            described(&"a".repeat(64), &[], None, &[]),
        ),
        ("an empty name", described("", &[], None, &[])),
        (
            "a name with an upper case letter",
            described("Photos", &[], None, &[]),
        ),
        (
            "a name starting with a hyphen",
            described("-photos", &[], None, &[]),
        ),
        (
            "a name ending with a hyphen",
            described("photos-", &[], None, &[]),
        ),
        ("a name with a dot", described("pho.tos", &[], None, &[])),
        (
            "a name with a hyphen inside",
            described("my-photos-2", &[], None, &[]),
        ),
        ("the most roles", described("x", most_roles, None, &[])),
        ("one role too many", described("x", &many_roles, None, &[])),
        (
            "roles out of order",
            described(
                "x",
                &[role("writer", &[1]), role("reader", &[1])],
                None,
                &[],
            ),
        ),
        (
            "a role twice",
            described(
                "x",
                &[role("reader", &[1]), role("reader", &[2])],
                None,
                &[],
            ),
        ),
        (
            "the role anyone",
            described("x", &[role("anyone", &[1])], None, &[]),
        ),
        (
            "the role owner",
            described("x", &[role("owner", &[1])], None, &[]),
        ),
        (
            "an empty role name",
            described("x", &[role("", &[1])], None, &[]),
        ),
        (
            "a role starting with a digit",
            described("x", &[role("1st", &[1])], None, &[]),
        ),
        (
            "a role of 33 characters",
            described("x", &[role(&"r".repeat(33), &[1])], None, &[]),
        ),
        (
            "a role of 32 characters",
            described("x", &[role(&"r".repeat(32), &[1])], None, &[]),
        ),
        (
            "a role ending with a hyphen",
            described("x", &[role("r-", &[1])], None, &[]),
        ),
        (
            "a role with two hyphens",
            described("x", &[role("a--b", &[1])], None, &[]),
        ),
        (
            "a role with a hyphen inside",
            described("x", &[role("a-b", &[1])], None, &[]),
        ),
        (
            "the most empty roles the size allows",
            Wire::default()
                .text(1, "x")
                .raw(&[0x12, 0x00].repeat(2025))
                .bytes(5, &SALT),
        ),
        (
            "a role without members",
            described("x", &[role("reader", &[])], None, &[]),
        ),
        (
            "a member zero",
            described("x", &[role("reader", &[0, 1])], None, &[]),
        ),
        (
            "members out of order",
            described("x", &[role("reader", &[2, 1])], None, &[]),
        ),
        (
            "a member twice",
            described("x", &[role("reader", &[1, 1])], None, &[]),
        ),
        (
            "the most members",
            described("x", &[role("reader", &members)], None, &[]),
        ),
        (
            "one member too many",
            described("x", &[role("reader", &too_many)], None, &[]),
        ),
        (
            "one member too many in two roles",
            described(
                "x",
                &[
                    role("reader", &members[..128]),
                    role("writer", &too_many[128..]),
                ],
                None,
                &[],
            ),
        ),
        ("an empty key", described("x", &[], Some(key(0, &[])), &[])),
        (
            "a key of version 0",
            described("x", &[], Some(key(0, &PUBLIC)), &[]),
        ),
        (
            "a public key of 31 bytes",
            described("x", &[], Some(key(1, &PUBLIC[..31])), &[]),
        ),
        (
            "a key without a public key",
            described("x", &[], Some(key(1, &[])), &[]),
        ),
        (
            "the largest key version",
            described("x", &[], Some(key(MAX_KEY_VERSION, &PUBLIC)), &[]),
        ),
        (
            "a key version above the largest",
            described("x", &[], Some(key(MAX_KEY_VERSION + 1, &PUBLIC)), &[]),
        ),
        ("a key without write keys", with_writes(1, &[])),
        ("one write key too few", with_writes(2, &[&write(1)])),
        (
            "one write key too many",
            with_writes(1, &[&write(1), &write(2)]),
        ),
        ("an empty write key", with_writes(1, &[&[]])),
        (
            "a write key of 31 bytes",
            with_writes(1, &[&write(1)[..31]]),
        ),
        (
            "a write key off the curve",
            with_writes(1, &[&off_the_curve()]),
        ),
        (
            "a write key of the identity",
            with_writes(
                1,
                &[&{
                    let mut bytes = [0; 32];
                    bytes[0] = 1;
                    bytes
                }],
            ),
        ),
        // Odpada już na małym rzędzie: żaden zapis niekanoniczny nie jest rzędu pierwszego.
        (
            "a write key of the identity not in canonical form",
            with_writes(1, &[&non_canonical_identity()]),
        ),
        (
            "a short public key before missing write keys",
            described("x", &[], Some(key_with(2, &PUBLIC[..31], &[])), &[]),
        ),
        (
            "too few write keys, one of them bad",
            with_writes(2, &[&with_torsion()]),
        ),
        (
            "a write key with a torsion part",
            with_writes(1, &[&with_torsion()]),
        ),
        (
            "a bad write key of the second epoch",
            with_writes(2, &[&write(1), &with_torsion()]),
        ),
        (
            "transferable",
            Wire::default().text(1, "x").uint(4, 1).bytes(5, &SALT),
        ),
        ("no salt", Wire::default().text(1, "x")),
        (
            "a salt of 31 bytes",
            Wire::default().text(1, "x").bytes(5, &SALT[..31]),
        ),
        ("exactly the most bytes", sized(MAX_DESCRIPTION_BYTES)),
        ("one byte too many", sized(MAX_DESCRIPTION_BYTES + 1)),
        (
            "fields out of order",
            Wire::default().bytes(5, &SALT).text(1, "x"),
        ),
        (
            "a field twice",
            Wire::default().text(1, "x").text(1, "x").bytes(5, &SALT),
        ),
        (
            "transferable written as false",
            Wire::default().text(1, "x").uint(4, 0).bytes(5, &SALT),
        ),
        (
            "an empty spec written out",
            Wire::default().text(1, "x").bytes(5, &SALT).bytes(6, &[]),
        ),
        (
            "a key version with a longer varint",
            described(
                "x",
                &[],
                Some(
                    Wire::default()
                        .tag(1, 0)
                        .raw(&[0x81, 0x00])
                        .bytes(2, &PUBLIC),
                ),
                &[],
            ),
        ),
        (
            "members not packed",
            described(
                "x",
                &[Wire::default().text(1, "reader").uint(2, 1).uint(2, 2)],
                None,
                &[],
            ),
        ),
        ("an unknown field", plain().uint(8, 1)),
        ("no catalog version", unversioned("x", &[], None, &[])),
        (
            "a catalog version written as zero",
            unversioned("x", &[], None, &[]).uint(7, 0),
        ),
        (
            "the largest catalog version",
            unversioned("x", &[], None, &[]).uint(7, u64::MAX),
        ),
        (
            "an unknown field in a role",
            described("x", &[role("reader", &[1]).uint(3, 1)], None, &[]),
        ),
        (
            "an unknown field in the key",
            described("x", &[], Some(key(1, &PUBLIC).uint(4, 1)), &[]),
        ),
        (
            "a write key as a number",
            described("x", &[], Some(key_with(1, &PUBLIC, &[]).uint(3, 1)), &[]),
        ),
        (
            "the name as a number",
            Wire::default().uint(1, 1).bytes(5, &SALT),
        ),
        (
            "a cut field",
            Wire::default()
                .text(1, "x")
                .bytes(5, &SALT)
                .raw(&[0x32, 0x05, 0x01]),
        ),
        (
            "a name that is not UTF-8",
            Wire::default().bytes(1, &[0xff]).bytes(5, &SALT),
        ),
        ("nothing", Wire::default()),
    ]
}

fn computed() -> Vectors {
    Vectors {
        description: "Descriptions of resources (aura.resource.v1.Description, FW-326) and what the one decoder says about each: error, the name of the refusal, or null when it takes the description, and then digest, SHA-256 of domain and the bytes. Written by the test description of aura-chain-sdk (AURA_RESOURCE_UPDATE_VECTORS=1); the kit, the vault daemon, the key service and x read descriptions with this decoder.".to_owned(),
        domain: description::DOMAIN.to_owned(),
        cases: cases()
            .into_iter()
            .map(|(name, wire)| {
                let result = Description::decode(&wire.0);
                Case {
                    name: name.to_owned(),
                    hex: hex::encode(&wire.0),
                    error: result.as_ref().err().map(|error| error.code().to_owned()),
                    digest: result.ok().map(|found| hex::encode(found.digest())),
                }
            })
            .collect(),
    }
}

#[test]
fn the_vectors_are_what_the_decoder_says() {
    let mut text = serde_json::to_string_pretty(&computed()).unwrap();
    text.push('\n');
    if std::env::var_os("AURA_RESOURCE_UPDATE_VECTORS").is_some() {
        std::fs::create_dir_all(std::path::Path::new(PATH).parent().unwrap()).unwrap();
        std::fs::write(PATH, &text).unwrap();
    }
    let written = std::fs::read_to_string(PATH).expect("the vectors of descriptions");
    assert_eq!(
        written, text,
        "testdata/resource/description.json is not what the decoder says; a change of the format \
         needs new vectors on purpose (AURA_RESOURCE_UPDATE_VECTORS=1)"
    );
}

#[test]
fn every_refusal_has_a_vector() {
    let vectors = computed();
    let codes: Vec<&str> = vectors
        .cases
        .iter()
        .filter_map(|case| case.error.as_deref())
        .collect();
    for code in [
        "too_large",
        "unknown_field",
        "malformed",
        "non_canonical",
        "name",
        "roles_count",
        "roles_order",
        "role_name",
        "role_reserved",
        "role_empty",
        "members_order",
        "members_count",
        "key_version",
        "key_public",
        "key_write_keys",
        "key_write_key",
        "transferable",
        "salt",
        "catalog_version",
    ] {
        assert!(codes.contains(&code), "no vector is refused with {code}");
    }
}

#[test]
fn the_vectors_say_what_each_case_is_meant_to_show() {
    let vectors = computed();
    let error = |name: &str| {
        vectors
            .cases
            .iter()
            .find(|case| case.name == name)
            .unwrap_or_else(|| panic!("no case {name}"))
            .error
            .clone()
    };
    for (name, expected) in [
        ("plain", None),
        ("no roles and no key", None),
        ("the longest name", None),
        ("a name with a hyphen inside", None),
        ("the most roles", None),
        ("a role of 32 characters", None),
        ("a role with a hyphen inside", None),
        ("a role ending with a hyphen", Some("role_name")),
        ("a role with two hyphens", Some("role_name")),
        ("the most empty roles the size allows", Some("roles_count")),
        ("the most members", None),
        ("the largest key version", None),
        ("a key version above the largest", Some("key_version")),
        ("a key without write keys", Some("key_write_keys")),
        ("one write key too few", Some("key_write_keys")),
        ("one write key too many", Some("key_write_keys")),
        ("an empty write key", Some("key_write_key")),
        ("a write key of 31 bytes", Some("key_write_key")),
        ("a write key off the curve", Some("key_write_key")),
        ("a write key of the identity", Some("key_write_key")),
        (
            "a write key of the identity not in canonical form",
            Some("key_write_key"),
        ),
        (
            "a short public key before missing write keys",
            Some("key_public"),
        ),
        (
            "too few write keys, one of them bad",
            Some("key_write_keys"),
        ),
        ("a write key with a torsion part", Some("key_write_key")),
        ("a bad write key of the second epoch", Some("key_write_key")),
        ("a write key as a number", Some("unknown_field")),
        ("exactly the most bytes", None),
        ("a name of 64 characters", Some("name")),
        ("an empty name", Some("name")),
        ("a name with an upper case letter", Some("name")),
        ("a name starting with a hyphen", Some("name")),
        ("a name ending with a hyphen", Some("name")),
        ("a name with a dot", Some("name")),
        ("one role too many", Some("roles_count")),
        ("roles out of order", Some("roles_order")),
        ("a role twice", Some("roles_order")),
        ("the role anyone", Some("role_reserved")),
        ("the role owner", Some("role_reserved")),
        ("an empty role name", Some("role_name")),
        ("a role starting with a digit", Some("role_name")),
        ("a role of 33 characters", Some("role_name")),
        ("a role without members", Some("role_empty")),
        ("a member zero", Some("members_order")),
        ("members out of order", Some("members_order")),
        ("a member twice", Some("members_order")),
        ("one member too many", Some("members_count")),
        ("one member too many in two roles", Some("members_count")),
        ("an empty key", Some("key_version")),
        ("a key of version 0", Some("key_version")),
        ("a public key of 31 bytes", Some("key_public")),
        ("a key without a public key", Some("key_public")),
        ("transferable", Some("transferable")),
        ("no salt", Some("salt")),
        ("a salt of 31 bytes", Some("salt")),
        ("one byte too many", Some("too_large")),
        ("fields out of order", Some("non_canonical")),
        ("a field twice", Some("non_canonical")),
        ("transferable written as false", Some("non_canonical")),
        ("an empty spec written out", Some("non_canonical")),
        ("a key version with a longer varint", Some("non_canonical")),
        ("members not packed", Some("non_canonical")),
        ("an unknown field", Some("unknown_field")),
        ("an unknown field in a role", Some("unknown_field")),
        ("an unknown field in the key", Some("unknown_field")),
        ("the name as a number", Some("unknown_field")),
        ("a cut field", Some("malformed")),
        ("a name that is not UTF-8", Some("malformed")),
        ("nothing", Some("name")),
        ("no catalog version", Some("catalog_version")),
        ("a catalog version written as zero", Some("non_canonical")),
        ("the largest catalog version", None),
    ] {
        assert_eq!(error(name).as_deref(), expected, "{name}");
    }
    assert_eq!(
        vectors.cases.len(),
        71,
        "every case has its expectation above"
    );
}

#[test]
fn a_description_reads_back_what_it_was_made_of() {
    let roles = vec![
        Role {
            name: "reader".to_owned(),
            members: vec![3, 7],
        },
        Role {
            name: "writer".to_owned(),
            members: vec![7],
        },
    ];
    let key = Key {
        version: 2,
        public_key: PUBLIC,
        write_keys: writes(2),
    };
    let bytes = Description::encode("photos", &roles, Some(&key), SALT, b"\x08\x01", 3).unwrap();
    let found = Description::decode(&bytes).unwrap();
    assert_eq!(found.name(), "photos");
    assert_eq!(found.roles(), roles.as_slice());
    assert_eq!(found.key(), Some(&key));
    assert_eq!(key.write_key(2), Some(&write(2)));
    assert_eq!(key.write_key(0), None);
    assert_eq!(key.write_key(3), None);
    // Klucz złożony ręcznie z dłuższą listą: epoka powyżej `version` nadal nie ma klucza.
    let longer = Key {
        write_keys: writes(3),
        ..key.clone()
    };
    assert_eq!(longer.write_key(2), Some(&write(2)));
    assert_eq!(longer.write_key(3), None);
    assert_eq!(found.salt(), &SALT);
    assert_eq!(found.spec(), b"\x08\x01");
    assert_eq!(found.catalog_version(), 3);
    assert_eq!(found.digest(), description::digest(&bytes));
    assert!(found.has(3, "reader"));
    assert!(found.has(7, "writer"));
    assert!(!found.has(3, "writer"));
    assert!(!found.has(3, "owner"));
    assert!(!found.has(4, "reader"));
    assert!(found.has_any(7));
    assert!(!found.has_any(4));
}

#[test]
fn the_digest_is_the_domain_and_the_bytes() {
    use sha2::{Digest, Sha256};
    let bytes = plain().0;
    let mut hasher = Sha256::new();
    hasher.update(b"aura/resource/description/v1");
    hasher.update(&bytes);
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(Description::decode(&bytes).unwrap().digest(), expected);
}

#[test]
fn encode_refuses_what_decode_refuses() {
    let error = Description::encode(
        "photos",
        &[Role {
            name: "owner".to_owned(),
            members: vec![1],
        }],
        None,
        SALT,
        &[],
        1,
    )
    .unwrap_err();
    assert_eq!(error, DescriptionError::RoleReserved("owner".to_owned()));
    assert_eq!(
        Description::encode("photos", &[], None, SALT, &[], 0),
        Err(DescriptionError::CatalogVersion)
    );
}

#[test]
fn a_description_fits_only_the_roles_and_the_key_of_its_type() {
    let found = Description::decode(&plain().0).unwrap();
    // Klucz w opisie mają typy, których klucz trzyma komórka albo usługa.
    for holder in [KeyHolder::Cell, KeyHolder::Service] {
        assert_eq!(found.fits(&["reader", "writer"], holder), Ok(()));
        assert_eq!(
            found.fits(&["writer"], holder),
            Err(DescriptionError::RoleUndeclared("reader".to_owned()))
        );
    }
    assert_eq!(
        found.fits(&["reader"], KeyHolder::None),
        Err(DescriptionError::KeyKind(KeyHolder::None))
    );
    let keyless = Description::decode(&described("x", &[], None, &[]).0).unwrap();
    assert_eq!(keyless.fits(&[], KeyHolder::None), Ok(()));
    for holder in [KeyHolder::Cell, KeyHolder::Service] {
        assert_eq!(
            keyless.fits(&[], holder),
            Err(DescriptionError::KeyKind(holder))
        );
    }
}

#[test]
fn a_bad_write_key_names_its_epoch() {
    assert_eq!(
        Description::decode(&with_writes(2, &[&write(1), &with_torsion()]).0),
        Err(DescriptionError::KeyWriteKey(2))
    );
    assert_eq!(
        Description::decode(&with_writes(2, &[&write(1)]).0),
        Err(DescriptionError::KeyWriteKeys(2))
    );
}

#[test]
fn a_key_continues_another_only_with_its_write_keys_as_a_prefix() {
    let key = |version: u64, write_keys: Vec<[u8; 32]>| Key {
        version,
        public_key: PUBLIC,
        write_keys,
    };
    let first = key(1, writes(1));
    let second = key(2, writes(2));
    assert!(second.continues(&first));
    assert!(first.continues(&first));
    assert!(!first.continues(&second));
    let swapped = key(2, vec![write(7), write(2)]);
    assert!(!swapped.continues(&first));
    // W tej samej epoce cały klucz zostaje ten sam, także klucz publiczny.
    let other_public = Key {
        public_key: [7; 32],
        ..first.clone()
    };
    assert!(!other_public.continues(&first));
    let other_public = Key {
        public_key: [7; 32],
        ..second.clone()
    };
    assert!(other_public.continues(&first));
}
