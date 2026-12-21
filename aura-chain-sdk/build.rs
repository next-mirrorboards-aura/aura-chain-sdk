/// Pliki proto crate'a: z cechą `rpc` z kodem usług, bez niej same typy wiadomości.
const FILES: &[&str] = &[
    "aura/catalog/v1/binding.proto",
    "aura/catalog/v1/catalog.proto",
    "aura/catalog/v1/genesis.proto",
    "aura/catalog/v1/pin.proto",
    "aura/catalog/v1/proof.proto",
    "aura/catalog/v1/query.proto",
    "aura/catalog/v1/tx.proto",
    "aura/guard/v1/guard.proto",
    "aura/mirrorlink/v1/genesis.proto",
    "aura/mirrorlink/v1/mirrorlink.proto",
    "aura/mirrorlink/v1/query.proto",
    "aura/mirrorlink/v1/tx.proto",
    "aura/policy/v1/head.proto",
    "aura/policy/v1/query.proto",
    "aura/policy/v1/tx.proto",
    "cosmos/base/query/v1beta1/pagination.proto",
    "cosmos/base/v1beta1/coin.proto",
    "cosmos/feegrant/v1beta1/feegrant.proto",
    "cosmos/feegrant/v1beta1/tx.proto",
];

fn main() {
    if std::env::var_os("CARGO_FEATURE_RPC").is_some() {
        korea_build::compile(FILES);
    } else {
        korea_build::compile_messages(FILES);
    }
}
