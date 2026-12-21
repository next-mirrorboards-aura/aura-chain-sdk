//! Opłata transakcji aury z ceny gazu, dokładnie tak, jak liczy ją ante węzła
//! (`checkTxFeeWithValidatorMinGasPrices` w `x/auth/ante/validator_tx_fee.go` forka Cosmos SDK
//! Akasha): ⌈cena × `LegacyNewDec(int64(gaz))`⌉. Cena gazu to `LegacyDec` zapisany w jednostkach
//! atto (10⁻¹⁸), jak na drucie `DecCoin.amount`. Te same przypadki liczy Go z `cosmossdk.io/math`
//! (pakiet `aura/fee`), a obie strony czytają wektory `testdata/fee/vectors.json` (FW-71).

/// Mianownik ceny gazu: cena to liczba jednostek atto, 10¹⁸ na jednostkę monety.
const ATTO: u64 = 1_000_000_000_000_000_000;

/// Opłata w najmniejszych jednostkach monety za `gas_limit` gazu po cenie `gas_price_atto`
/// (w jednostkach atto): ⌈`gas_price_atto` × `gas_limit` / 10¹⁸⌉, liczone dokładnie na liczbach
/// całkowitych (iloczyn ma do 192 bitów). `None`, gdy `gas_limit` przekracza `i64::MAX` (węzeł
/// zamienia gaz na `int64`) albo opłata nie mieści się w `u128`.
pub fn price(gas_price_atto: u128, gas_limit: u64) -> Option<u128> {
    if i64::try_from(gas_limit).is_err() {
        return None;
    }
    let gas = u128::from(gas_limit);
    let (price_high, price_low) = split(gas_price_atto);

    // Iloczyn = high × 2⁶⁴ + low; każda część mieści się w u128, a środek z przeniesieniem też,
    // bo high < 2⁶⁴ × 2⁶³.
    let low = u128::from(price_low) * gas;
    let high = u128::from(price_high) * gas;
    let (carry, bottom) = split(low);
    let (top, middle) = split(high + u128::from(carry));

    // Dzielenie pisemne przez 10¹⁸ < 2⁶⁴: reszta jest zawsze mniejsza od dzielnika, więc każda
    // cyfra ilorazu mieści się w u64.
    let mut remainder = 0u128;
    let mut quotient = [0u64; 3];
    for (digit, limb) in quotient.iter_mut().zip([top, middle, bottom]) {
        let current = remainder << 64 | u128::from(limb);
        *digit = u64::try_from(current / u128::from(ATTO)).ok()?;
        remainder = current % u128::from(ATTO);
    }
    let [over, quotient_high, quotient_low] = quotient;
    if over != 0 {
        return None;
    }
    let fee = u128::from(quotient_high) << 64 | u128::from(quotient_low);
    if remainder == 0 {
        Some(fee)
    } else {
        fee.checked_add(1)
    }
}

/// Starsze i młodsze 64 bity liczby (obcięcie do u64 jest tu zamierzone).
fn split(value: u128) -> (u64, u64) {
    ((value >> 64) as u64, value as u64)
}
