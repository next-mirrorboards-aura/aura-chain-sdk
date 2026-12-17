//! Katalog typów usług aury (AF-Q159, AF-Q180). Te same reguły ma Go (`catalogv1`), a wartości
//! i przypadki wpisów są w `testdata/catalog/vectors.json` (FW-71).

/// Najdłuższy wpis z kitu (zakodowany `FileDescriptorSet` produktu), który przyjmuje katalog:
/// 256 KiB.
pub const MAX_DESCRIPTOR_SET_BYTES: usize = 256 * 1024;

/// Najwięcej wpisów na stronie zapytania `Entries`.
pub const MAX_ENTRIES_PER_PAGE: u64 = 10;

/// Mówi, czy `name` może być typem w katalogu: pełna nazwa usługi
/// `<wydawca>.<produkt>.v1.<Usługa>` z wydawcą `xboards` albo `aura` (FW-76, FW-77). To ta
/// sama reguła co typ we wpisie usługi tożsamości na łańcuchu Mirrorboards.
pub fn is_type(name: &str) -> bool {
    mirrorboards_chain_sdk::services::is_type(name)
}
