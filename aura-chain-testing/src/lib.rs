//! Atrapy aury dla testów lekkiego klienta w `aura-chain-sdk`, strażniku i `x`: jeden kod
//! zamiast kopii w każdym repozytorium. Tylko jako dev-dependency, nigdy w produkcie.
//!
//! - [`blocks`]: bloki łańcucha z tendermint-testgen z `consensus_hash` protokołu, podpisane
//!   prawdziwymi kluczami ed25519;
//! - [`node`]: węzeł CometBFT RPC z tymi blokami, który pamięta, o co go pytano;
//! - [`vectors`]: stany aury z dowodami z wektorów Go (`testdata/light`).

pub mod blocks;
pub mod node;
pub mod vectors;
