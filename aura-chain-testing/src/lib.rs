//! Atrapy aury dla testów lekkiego klienta w `aura-chain-sdk`, strażniku i `x`: jeden kod
//! zamiast kopii w każdym repozytorium. Tylko jako dev-dependency, nigdy w produkcie.
//!
//! - [`blocks`]: bloki łańcucha z tendermint-testgen z `consensus_hash` protokołu, podpisane
//!   prawdziwymi kluczami ed25519;
//! - [`certificates`]: certyfikaty bramy providera z kluczami policzonymi w teście;
//! - [`node`]: węzeł CometBFT RPC z tymi blokami, który pamięta, o co go pytano;
//! - [`stores`]: magazyny z dowodami dla dowolnego stanu, który układa test;
//! - [`vectors`]: stany aury z dowodami z wektorów Go (`testdata/light`).

pub mod blocks;
pub mod certificates;
pub mod node;
pub mod stores;
pub mod vectors;
