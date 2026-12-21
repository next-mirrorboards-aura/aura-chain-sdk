//! Bloki testowe łańcucha: tendermint-testgen z `consensus_hash` protokołu, podpisane od nowa
//! prawdziwymi kluczami ed25519 walidatorów testgen.

use std::collections::BTreeMap;

use aura_chain_sdk::light::{CONSENSUS_HASH, Checkpoint};
use aura_chain_sdk::outcome::{self, Outcome};
use sha2::{Digest as _, Sha256};
use tendermint::account;
use tendermint::block::signed_header::SignedHeader;
use tendermint::block::{self as tm_block, CommitSig};
use tendermint::vote::{self, SignedVote, ValidatorIndex};
use tendermint::{AppHash, Hash, Time};
use tendermint_light_client_verifier::types::LightBlock;
use tendermint_testgen::{Commit, Generator, Header, Validator, Vote};

/// Treść bloku: bajty transakcji i ich wyniki, w kolejności bloku.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Content {
    pub txs: Vec<Vec<u8>>,
    pub outcomes: Vec<Outcome>,
}

/// Odstęp bloków w sekundach.
pub const BLOCK_SECONDS: i64 = 5;

/// Łańcuch testu: chain-id i czas bloku 1 w sekundach od epoki; kolejne bloki co
/// [`BLOCK_SECONDS`].
#[derive(Debug, Clone)]
pub struct Chain {
    pub id: String,
    pub start: i64,
}

/// Walidatorzy testgen o nazwach `names`, każdy z mocą 50.
pub fn validators(names: &[&str]) -> Vec<Validator> {
    names
        .iter()
        .map(|name| Validator::new(name).voting_power(50))
        .collect()
}

impl Chain {
    pub fn new(id: &str, start: i64) -> Self {
        Self {
            id: id.to_owned(),
            start,
        }
    }

    /// Czas bloku `height`.
    pub fn time(&self, height: u64) -> Time {
        self.after(height, 0)
    }

    /// Chwila `seconds` po bloku `height` (ujemne: przed nim).
    pub fn after(&self, height: u64, seconds: i64) -> Time {
        let height = i64::try_from(height).expect("a test height fits in i64");
        Time::from_unix_timestamp(self.start + BLOCK_SECONDS * height + seconds, 0)
            .expect("a test time")
    }

    /// Nagłówek testgen bloku `height` zbioru `vals` z następnym `next`.
    pub fn header(&self, height: u64, vals: &[Validator], next: &[Validator]) -> Header {
        Header::new(vals)
            .height(height)
            .chain_id(&self.id)
            .next_validators(next)
            .time(self.time(height))
    }

    /// Blok `height` zbioru `vals` z następnym `next`, podpisany przez `signers`; z AppHash
    /// `app_hash`, gdy jest, a bez niego z AppHash testgen.
    pub fn block(
        &self,
        height: u64,
        vals: &[Validator],
        next: &[Validator],
        signers: &[Validator],
        app_hash: Option<&[u8]>,
    ) -> LightBlock {
        self.block_after(height, vals, next, signers, app_hash, None, None)
    }

    /// Jak [`Chain::block`], z `last_block_id` o skrócie `last`, gdy jest, i z `data_hash` treści
    /// bloku i `last_results_hash` wyników bloku poprzedniego, gdy są.
    #[allow(clippy::too_many_arguments)]
    fn block_after(
        &self,
        height: u64,
        vals: &[Validator],
        next: &[Validator],
        signers: &[Validator],
        app_hash: Option<&[u8]>,
        last: Option<Hash>,
        content: Option<(&Content, Option<&Content>)>,
    ) -> LightBlock {
        let mut header = self.header(height, vals, next);
        if let Some(last) = last {
            header = header.last_block_id_hash(last);
        }
        let votes = signers
            .iter()
            .map(|signer| Vote::new(signer.clone(), header.clone()))
            .collect();
        let commit = Commit::new_with_votes(header.clone(), 1, votes);
        signed_with(
            tendermint_testgen::LightBlock::new(header, commit)
                .validators(vals)
                .next_validators(next),
            signers,
            |header| {
                if let Some(app_hash) = app_hash {
                    header.app_hash = AppHash::try_from(app_hash.to_vec()).expect("an app hash");
                }
                if let Some((content, below)) = content {
                    let hashes: Vec<[u8; 32]> = content
                        .txs
                        .iter()
                        .map(|tx| Sha256::digest(tx).into())
                        .collect();
                    header.data_hash = Some(Hash::Sha256(outcome::data_hash(&hashes)));
                    header.last_results_hash =
                        below.map(|below| Hash::Sha256(outcome::results_hash(&below.outcomes)));
                }
            },
        )
    }

    /// Bloki `heights` jednego zbioru trzech walidatorów, każdy z AppHash `root(height)`.
    pub fn blocks(
        &self,
        heights: impl IntoIterator<Item = u64>,
        root: impl Fn(u64) -> Vec<u8>,
    ) -> BTreeMap<u64, LightBlock> {
        let vals = validators(&["a", "b", "c"]);
        heights
            .into_iter()
            .map(|height| {
                let block = self.block(height, &vals, &vals, &vals, Some(&root(height)));
                (height, block)
            })
            .collect()
    }

    /// Bloki kolejnych wysokości `heights` jednego zbioru trzech walidatorów, każdy z AppHash
    /// `root(height)`, związane jak na prawdziwym łańcuchu: `last_block_id` każdego to skrót
    /// nagłówka poprzedniego.
    pub fn linked_blocks(
        &self,
        heights: std::ops::RangeInclusive<u64>,
        root: impl Fn(u64) -> Vec<u8>,
    ) -> BTreeMap<u64, LightBlock> {
        let vals = validators(&["a", "b", "c"]);
        let mut last = None;
        heights
            .map(|height| {
                let block =
                    self.block_after(height, &vals, &vals, &vals, Some(&root(height)), last, None);
                last = Some(block.signed_header.header.hash());
                (height, block)
            })
            .collect()
    }

    /// Jak [`Chain::linked_blocks`], z treścią `content(height)` każdego bloku: `data_hash` nad
    /// skrótami jego transakcji i `last_results_hash` nad wynikami bloku poprzedniego.
    pub fn linked_blocks_with(
        &self,
        heights: std::ops::RangeInclusive<u64>,
        root: impl Fn(u64) -> Vec<u8>,
        content: impl Fn(u64) -> Content,
    ) -> BTreeMap<u64, LightBlock> {
        let vals = validators(&["a", "b", "c"]);
        let mut last = None;
        let mut below: Option<Content> = None;
        heights
            .map(|height| {
                let own = content(height);
                let block = self.block_after(
                    height,
                    &vals,
                    &vals,
                    &vals,
                    Some(&root(height)),
                    last,
                    Some((&own, below.as_ref())),
                );
                last = Some(block.signed_header.header.hash());
                below = Some(own);
                (height, block)
            })
            .collect()
    }
}

/// Blok z testgen z `consensus_hash` protokołu (testgen wpisuje tam skrót walidatorów)
/// i z AppHash `app_hash`, gdy jest, podpisany od nowa przez tych z `signers`, którzy podpisali
/// go w testgen: głosy jak w testgen (`Vote::generate`), z kluczem walidatora testgen.
pub fn signed(
    block: tendermint_testgen::LightBlock,
    signers: &[Validator],
    app_hash: Option<&[u8]>,
) -> LightBlock {
    signed_with(block, signers, |header| {
        if let Some(app_hash) = app_hash {
            header.app_hash = AppHash::try_from(app_hash.to_vec()).expect("an app hash");
        }
    })
}

/// Jak [`signed`], ze zmianą `change` nagłówka przed podpisem.
fn signed_with(
    block: tendermint_testgen::LightBlock,
    signers: &[Validator],
    change: impl FnOnce(&mut tendermint::block::Header),
) -> LightBlock {
    let block = block.generate().expect("a testgen block");
    let mut header = block.signed_header.header;
    header.consensus_hash = Hash::Sha256(CONSENSUS_HASH);
    change(&mut header);
    let id = tm_block::Id {
        hash: header.hash(),
        part_set_header: tm_block::parts::Header::new(1, header.hash()).expect("a part set"),
    };
    let mut commit = block.signed_header.commit;
    commit.block_id = id;
    for (index, signature) in commit.signatures.iter_mut().enumerate() {
        let CommitSig::BlockIdFlagCommit {
            validator_address,
            timestamp,
            signature,
        } = signature
        else {
            continue;
        };
        let signer = signers
            .iter()
            .find(|signer| signer.generate().expect("a validator").address == *validator_address)
            .expect("a signer of the commit");
        let vote = vote::Vote {
            vote_type: vote::Type::Precommit,
            height: header.height,
            round: commit.round,
            block_id: Some(id),
            timestamp: Some(*timestamp),
            validator_address: *validator_address,
            validator_index: ValidatorIndex::try_from(
                u32::try_from(index).expect("a validator index"),
            )
            .expect("a validator index"),
            // Miejsce na podpis jak w testgen: SignedVote bierze tylko głos z podpisem, a bajty do
            // podpisu go nie obejmują.
            signature: tendermint::Signature::new(vec![0; 64]).expect("a signature"),
            extension: vec![],
            extension_signature: None,
        };
        let bytes = SignedVote::from_vote(vote, header.chain_id.clone())
            .expect("a signed vote")
            .sign_bytes();
        let key = ed25519_consensus::SigningKey::try_from(
            signer.get_private_key().expect("a validator key"),
        )
        .expect("an ed25519 key");
        *signature = Some(key.sign(&bytes).into());
    }
    LightBlock::new(
        SignedHeader::new(header, commit).expect("a signed header"),
        block.validators,
        block.next_validators,
        block.provider,
    )
}

/// Punkt kontrolny bloku: chain-id, wysokość i skrót nagłówka.
pub fn checkpoint(block: &LightBlock) -> Checkpoint {
    let header = &block.signed_header.header;
    Checkpoint {
        chain_id: header.chain_id.to_string(),
        height: header.height.value(),
        hash: header
            .hash()
            .as_bytes()
            .try_into()
            .expect("a sha256 header hash"),
    }
}

/// Psuje podpis walidatora o adresie `address` w commicie bloku (pierwszy bajt).
pub fn corrupt_at(block: &mut LightBlock, address: account::Id) {
    let signature = block
        .signed_header
        .commit
        .signatures
        .iter_mut()
        .find_map(|signature| match signature {
            CommitSig::BlockIdFlagCommit {
                validator_address,
                signature,
                ..
            } if *validator_address == address => Some(signature),
            _ => None,
        })
        .expect("the validator signed");
    let mut bytes = signature.as_ref().expect("a signature").as_bytes().to_vec();
    bytes[0] ^= 1;
    *signature = Some(tendermint::Signature::try_from(bytes).expect("a signature"));
}

/// Psuje podpis walidatora testgen `name` w commicie bloku.
pub fn corrupt(block: &mut LightBlock, name: &str) {
    corrupt_at(
        block,
        Validator::new(name)
            .generate()
            .expect("a validator")
            .address,
    );
}
