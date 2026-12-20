//! Typy proto aura chaina wygenerowane z jednego grafu buf workspace'u (FW-225): z cechą
//! `rpc` także traity usług i klienci connectrpc, bez niej same wiadomości.

#![allow(missing_debug_implementations)]

include!(concat!(env!("OUT_DIR"), "/_connectrpc.rs"));
