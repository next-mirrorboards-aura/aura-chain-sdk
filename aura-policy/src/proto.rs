//! Typy proto `aura.policy.v1`, wygenerowane z jednego grafu buf workspace'u (FW-225).

#![allow(missing_debug_implementations)]

// To samo, co `connectrpc::include_generated!()`, ale bez zależności od `connectrpc`: plik ma tylko
// typy wiadomości, a brama i strażnik nie potrzebują tu warstwy RPC.
include!(concat!(env!("OUT_DIR"), "/_connectrpc.rs"));
