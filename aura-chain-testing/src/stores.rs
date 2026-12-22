//! Magazyny aury z dowodami: dowolne wpisy pod korzeniem, który test wpisuje w nagłówek. Drzewa
//! i dowody mają kształt IAVL i `CommitInfo` Cosmos SDK, więc przechodzą przez te same weryfikatory
//! co dowody węzła; zgodność z prawdziwym węzłem trzymają wektory Go, nie ten moduł.

use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Unbounded};

use ics23::commitment_proof::Proof;
use ics23::{
    CommitmentProof, ExistenceProof, HashOp, InnerOp, LeafOp, LengthOp, NonExistenceProof,
};
use mirrorboards_chain_sdk::proof::{EMPTY_STORE_ROOT, OP_IAVL, OP_SIMPLE, Op, Proven};
use prost::Message as _;
use sha2::{Digest as _, Sha256};

type Entries = BTreeMap<Vec<u8>, Vec<u8>>;

/// Magazyny jednej wysokości. Kopia przed zmianą to stan starszej wysokości.
#[derive(Debug, Clone, Default)]
pub struct Stores {
    stores: BTreeMap<String, Entries>,
}

impl Stores {
    /// Puste magazyny `names`. Braku magazynu nie da się dowieść, więc trzeba wymienić każdy, o który
    /// test zapyta.
    pub fn of<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            stores: names
                .into_iter()
                .map(|name| (name.to_owned(), Entries::new()))
                .collect(),
        }
    }

    /// Wpisy magazynu `store` do zmiany.
    pub fn store(&mut self, store: &str) -> &mut Entries {
        self.stores.get_mut(store).expect("a store of the test")
    }

    /// `AppHash` nagłówka, który niesie ten stan.
    pub fn root(&self) -> Vec<u8> {
        Tree::of(Kind::Simple, &self.roots()).root()
    }

    /// Wpis `key` magazynu `store` z dowodem obecności albo braku.
    pub fn proven(&self, store: &str, key: &[u8]) -> Proven {
        let entries = &self.stores[store];
        let tree = Tree::of(Kind::Iavl, entries);
        let value = entries.get(key).cloned().unwrap_or_default();
        let proof = if value.is_empty() {
            let around = (Excluded(key.to_vec()), Unbounded);
            let left = entries.range(..key.to_vec()).next_back();
            let right = entries.range(around).next();
            Proof::Nonexist(NonExistenceProof {
                key: key.to_vec(),
                left: left.map(|(key, value)| tree.existence(key, value)),
                right: right.map(|(key, value)| tree.existence(key, value)),
            })
        } else {
            Proof::Exist(tree.existence(key, &value))
        };
        let roots = self.roots();
        let of_store =
            Tree::of(Kind::Simple, &roots).existence(store.as_bytes(), &roots[store.as_bytes()]);
        Proven {
            value,
            ops: vec![
                op(OP_IAVL, key, proof),
                op(OP_SIMPLE, store.as_bytes(), Proof::Exist(of_store)),
            ],
        }
    }

    /// Korzenie magazynów po nazwie.
    fn roots(&self) -> Entries {
        self.stores
            .iter()
            .map(|(name, entries)| {
                (
                    name.clone().into_bytes(),
                    Tree::of(Kind::Iavl, entries).root(),
                )
            })
            .collect()
    }
}

fn op(kind: &str, key: &[u8], proof: Proof) -> Op {
    Op {
        kind: kind.to_owned(),
        key: key.to_vec(),
        data: CommitmentProof { proof: Some(proof) }.encode_to_vec(),
    }
}

/// Drzewo magazynu (IAVL) albo drzewo korzeni magazynów (`simple`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Iavl,
    Simple,
}

impl Kind {
    /// Początek liścia: w IAVL wysokość 0, rozmiar 1 i wersja 1.
    fn leaf(self) -> Vec<u8> {
        match self {
            Self::Iavl => vec![0, 2, 2],
            Self::Simple => vec![0],
        }
    }

    /// Początek węzła o wysokości `height` nad `size` liśćmi.
    fn inner(self, height: usize, size: usize) -> Vec<u8> {
        match self {
            Self::Iavl => [height, size, 1]
                .into_iter()
                // Liczby ze znakiem: varint z zygzakiem.
                .flat_map(|number| varint(number * 2))
                .collect(),
            Self::Simple => vec![1],
        }
    }

    /// Skrót dziecka zapisany w węźle: w IAVL z długością.
    fn child(self, hash: &[u8]) -> Vec<u8> {
        match self {
            Self::Iavl => [&[32], hash].concat(),
            Self::Simple => hash.to_vec(),
        }
    }
}

/// Drzewo z drogą od każdego liścia do korzenia.
struct Tree {
    kind: Kind,
    root: Option<[u8; 32]>,
    paths: BTreeMap<Vec<u8>, Vec<InnerOp>>,
}

impl Tree {
    fn of(kind: Kind, entries: &Entries) -> Self {
        let leaves: Vec<_> = entries
            .iter()
            .map(|(key, value)| {
                let mut leaf = kind.leaf();
                leaf.extend(varint(key.len()));
                leaf.extend(key);
                leaf.push(32);
                leaf.extend(Sha256::digest(value));
                (key.clone(), Sha256::digest(leaf).into())
            })
            .collect();
        let mut paths = BTreeMap::new();
        let root = (!leaves.is_empty()).then(|| build(kind, &leaves, &mut paths).1);
        Self { kind, root, paths }
    }

    fn root(&self) -> Vec<u8> {
        self.root.unwrap_or(EMPTY_STORE_ROOT).to_vec()
    }

    fn existence(&self, key: &[u8], value: &[u8]) -> ExistenceProof {
        ExistenceProof {
            key: key.to_vec(),
            value: value.to_vec(),
            leaf: Some(LeafOp {
                hash: HashOp::Sha256.into(),
                prehash_key: HashOp::NoHash.into(),
                prehash_value: HashOp::Sha256.into(),
                length: LengthOp::VarProto.into(),
                prefix: self.kind.leaf(),
            }),
            path: self.paths[key].clone(),
        }
    }
}

/// Wysokość i skrót poddrzewa liści `leaves`; do `paths` dopisuje drogę każdego z nich.
fn build(
    kind: Kind,
    leaves: &[(Vec<u8>, [u8; 32])],
    paths: &mut BTreeMap<Vec<u8>, Vec<InnerOp>>,
) -> (usize, [u8; 32]) {
    if let [(key, hash)] = leaves {
        paths.insert(key.clone(), Vec::new());
        return (0, *hash);
    }
    let (left, right) = leaves.split_at(leaves.len().div_ceil(2));
    let (left_height, left_hash) = build(kind, left, paths);
    let (right_height, right_hash) = build(kind, right, paths);
    let height = left_height.max(right_height) + 1;
    let head = kind.inner(height, leaves.len());
    let (left_child, right_child) = (kind.child(&left_hash), kind.child(&right_hash));
    // Skrót dziecka na drodze stoi między początkiem a końcem; jego długość należy do początku.
    let length = &left_child[..left_child.len() - 32];
    let mut step = |keys: &[(Vec<u8>, [u8; 32])], prefix: Vec<u8>, suffix: &[u8]| {
        for (key, _) in keys {
            paths
                .get_mut(key)
                .expect("a path of the leaf")
                .push(InnerOp {
                    hash: HashOp::Sha256.into(),
                    prefix: prefix.clone(),
                    suffix: suffix.to_vec(),
                });
        }
    };
    step(left, [&head, length].concat(), &right_child);
    step(right, [&head, &left_child, length].concat(), &[]);
    let hash = Sha256::digest([head, left_child, right_child].concat());
    (height, hash.into())
}

fn varint(number: usize) -> Vec<u8> {
    let mut out = Vec::new();
    prost::encoding::encode_varint(number as u64, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use mirrorboards_chain_sdk::proof::{verify_membership, verify_non_membership};

    use super::*;

    /// Every entry and every gap of trees of many shapes has a proof the verifier of the products
    /// takes, and only against its own root.
    #[test]
    fn every_entry_and_every_gap_has_a_proof() {
        for size in 0..12_u8 {
            let mut stores = Stores::of(["acc", "catalog", "market"]);
            for index in 0..size {
                stores
                    .store("market")
                    .insert(vec![7, index * 2 + 1], vec![index; 200]);
            }
            let root = stores.root();
            for index in 0..size * 2 + 2 {
                let key = [7, index];
                let proven = stores.proven("market", &key);
                let (ops, value) = (&proven.ops, &proven.value);
                if index % 2 == 1 && index < size * 2 {
                    assert_eq!(*value, vec![index / 2; 200]);
                    verify_membership(&root, "market", ops, &key, value).unwrap();
                    assert!(verify_membership(&root, "market", ops, &key, b"other").is_err());
                    assert!(verify_membership(&[1; 32], "market", ops, &key, value).is_err());
                } else {
                    assert!(value.is_empty(), "{size} {index}");
                    verify_non_membership(&root, "market", ops, &key).unwrap();
                    assert!(verify_non_membership(&[1; 32], "market", ops, &key).is_err());
                }
            }
            stores.store("acc").insert(vec![1], vec![1]);
            assert_ne!(stores.root(), root);
        }
    }
}
