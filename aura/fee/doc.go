// Package fee trzyma wektory opłaty transakcji aury (testdata/fee/vectors.json): opłatę z ceny
// gazu tak, jak liczy ją ante węzła (x/auth/ante/validator_tx_fee.go forka Cosmos SDK Akasha),
// ⌈cena × LegacyNewDec(int64(gaz))⌉. Test liczy każdy przypadek z cosmossdk.io/math tak samo jak
// ante i porównuje z plikiem. Samo liczenie opłaty jest w Rust (aura-chain-sdk, moduł fee), bo
// opłatę wycenia x; węzeł liczy ją swoim kodem.
package fee
