//! Grant opłat aury dla instalacji Mirrorboards (feegrant Cosmos SDK, `cosmos.feegrant.v1beta1`):
//! jedyny kształt grantu, który podpisuje skarbiec. To `AllowedMsgAllowance` z dokładnie
//! wiadomościami [`MESSAGES`] nad `PeriodicAllowance` z jedną monetą: limitem całkowitym
//! (`basic.spend_limit`, bez `expiration`) i limitem okresu (`period_spend_limit`) w tej samej
//! monecie, okresem w pełnych sekundach z [`LEAST_PERIOD_SECONDS`]..=[`MOST_PERIOD_SECONDS`]
//! i bez stanu okresu, który ustawia łańcuch: `period_can_spend` pusty, a `period_reset` to czas
//! zerowy Go ([`PERIOD_RESET_SECONDS`]). Cosmos koduje `period_reset` zawsze (`stdtime` bez
//! `nullable`), więc węzeł oddaje transakcję i stan grantu z tym polem: grant z nim ma te same
//! bajty co kodowanie węzła, a znaczy to samo co grant bez niego (pierwsze użycie ustawia okres).
//!
//! [`allowance`] buduje grant, a [`read`] czyta go ściśle na każdym poziomie (bez nieznanych pól,
//! bajty każdego poziomu równe własnemu ponownemu zakodowaniu), więc [`allowance`] z wyniku
//! [`read`] daje te same bajty. Wektory: `testdata/grant/vectors.json` z niezależnego generatora
//! `testdata/gen/grant.py`.

use buffa::{Message, MessageName};
use buffa_types::google::protobuf::{Any, Duration, Timestamp};
use mirrorboards_chain_sdk::tx;

use crate::proto::cosmos::base::v1beta1::Coin;
use crate::proto::cosmos::feegrant::v1beta1::{
    AllowedMsgAllowance, BasicAllowance, MsgGrantAllowance, MsgRevokeAllowance, PeriodicAllowance,
};

/// Adresy typów wiadomości, za które płaci grant, w tej kolejności: przypięcie polityki usługi,
/// wiadomości modułu polityk, wiązanie usługi, zapis zasobu (zapisy zasobów płaci operator aury,
/// jak usługi) i wdrożenia najemcy. Grant z inną listą (także w innej kolejności)
/// to nie ten kształt.
pub const MESSAGES: [&str; 12] = [
    "/aura.catalog.v1.MsgPinPolicyRequest",
    "/aura.policy.v1.MsgCreatePolicyRequest",
    "/aura.policy.v1.MsgWritePolicyRequest",
    "/aura.policy.v1.MsgOfferPolicyAdminRequest",
    "/aura.policy.v1.MsgAcceptPolicyAdminRequest",
    "/aura.catalog.v1.MsgBindServiceRequest",
    "/aura.resource.v1.MsgWriteRequest",
    "/akash.deployment.v1beta4.MsgCreateDeployment",
    "/akash.deployment.v1beta4.MsgUpdateDeployment",
    "/akash.deployment.v1beta4.MsgCloseDeployment",
    "/akash.escrow.v1.MsgAccountDeposit",
    "/akash.market.v1beta5.MsgCreateLease",
];

/// Najkrótszy okres grantu: godzina.
pub const LEAST_PERIOD_SECONDS: u64 = 3600;

/// Najdłuższy okres grantu: 30 dni.
pub const MOST_PERIOD_SECONDS: u64 = 30 * 24 * 3600;

/// `period_reset` grantu: czas zerowy Go (`time.Time{}`, 0001-01-01T00:00:00Z) w sekundach Unix,
/// który Cosmos koduje, gdy okresu jeszcze nie ma.
pub const PERIOD_RESET_SECONDS: i64 = -62_135_596_800;

/// Grant opłat w jedynym kształcie, który podpisuje skarbiec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowance {
    /// Moneta obu limitów, np. `uakt`.
    pub denom: String,
    /// Limit całkowity grantu w najmniejszych jednostkach monety (`basic.spend_limit`).
    pub spend_limit: u128,
    /// Długość okresu w sekundach.
    pub period_seconds: u64,
    /// Limit jednego okresu w najmniejszych jednostkach monety (`period_spend_limit`).
    pub period_limit: u128,
}

/// Powód odmowy; nazwa w wektorach w nawiasie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    /// Zewnętrzny `Any` nie ma adresu typu `AllowedMsgAllowance` (`not_allowed_msg_allowance`).
    #[error("the allowance is not an AllowedMsgAllowance")]
    NotAllowedMsgAllowance,
    /// Bajty któregoś poziomu nie dekodują się jako jego wiadomość (`decode`).
    #[error("the bytes of the allowance do not decode")]
    Decode,
    /// Któryś poziom ma nieznane pole (`unknown_field`).
    #[error("the allowance has an unknown field")]
    UnknownField,
    /// Bajty któregoś poziomu nie są jego własnym zakodowaniem: pola w innej kolejności,
    /// powtórzone albo jawnie ustawione na wartość domyślną (`not_canonical`).
    #[error("the allowance is not encoded canonically")]
    NotCanonical,
    /// Lista wiadomości grantu to nie dokładnie [`MESSAGES`] (`messages`).
    #[error("the allowed messages are not exactly the messages of a grant")]
    Messages,
    /// Wewnętrzny `Any` nie ma adresu typu `PeriodicAllowance` (`not_periodic_allowance`).
    #[error("the inner allowance is not a PeriodicAllowance")]
    NotPeriodicAllowance,
    /// Grant ma `basic.expiration` (`expiration`).
    #[error("the allowance has an expiration")]
    Expiration,
    /// Grant ma `period_can_spend` (`period_can_spend`).
    #[error("the allowance has period_can_spend")]
    PeriodCanSpend,
    /// `period_reset` to nie czas zerowy Go (`period_reset`).
    #[error("the period_reset of the allowance is not the zero time")]
    PeriodReset,
    /// Limit całkowity albo limit okresu nie ma dokładnie jednej monety (`coins`).
    #[error("a limit of the allowance is not exactly one coin")]
    Coins,
    /// Limit całkowity i limit okresu są w różnych monetach (`denom_mismatch`).
    #[error("the limits of the allowance are in different coins")]
    DenomMismatch,
    /// Moneta nie spełnia reguły Cosmos SDK: litera, potem 2..=127 znaków `[A-Za-z0-9/:._-]`
    /// (`denom`).
    #[error("the denom is not a valid coin denom")]
    Denom,
    /// Kwota nie jest kanoniczną liczbą dziesiętną z 1..=`u128::MAX` (`amount`).
    #[error("an amount is not a canonical decimal from 1 to the largest u128")]
    Amount,
    /// Okres nie jest pełną liczbą sekund (`period_nanos`).
    #[error("the period is not whole seconds")]
    PeriodNanos,
    /// Okres jest poza [`LEAST_PERIOD_SECONDS`]..=[`MOST_PERIOD_SECONDS`] (`period_range`).
    #[error("the period is out of the range of a grant")]
    PeriodRange,
    /// Limit całkowity jest mniejszy niż limit okresu (`spend_below_period`).
    #[error("the spend limit is below the period limit")]
    SpendBelowPeriod,
}

/// Grant `a` jako `Any` (`AllowedMsgAllowance` nad `PeriodicAllowance`), który skarbiec
/// podpisuje w `MsgGrantAllowance`. Odmawia tego samego co [`read`]: złej monety, kwoty 0, okresu
/// poza zakresem i limitu całkowitego mniejszego niż limit okresu.
pub fn allowance(a: &Allowance) -> Result<Any, GrantError> {
    check(a)?;
    let coin = |amount: u128| Coin {
        denom: a.denom.clone(),
        amount: amount.to_string(),
        ..Default::default()
    };
    let seconds = i64::try_from(a.period_seconds).map_err(|_| GrantError::PeriodRange)?;
    let periodic = PeriodicAllowance {
        basic: BasicAllowance {
            spend_limit: vec![coin(a.spend_limit)],
            ..Default::default()
        }
        .into(),
        period: Duration {
            seconds,
            nanos: 0,
            ..Default::default()
        }
        .into(),
        period_spend_limit: vec![coin(a.period_limit)],
        period_reset: Timestamp {
            seconds: PERIOD_RESET_SECONDS,
            nanos: 0,
            ..Default::default()
        }
        .into(),
        ..Default::default()
    };
    let allowed = AllowedMsgAllowance {
        allowance: tx::message(&periodic).into(),
        allowed_messages: MESSAGES.iter().map(|&message| message.to_owned()).collect(),
        ..Default::default()
    };
    Ok(tx::message(&allowed))
}

/// Czyta grant ściśle. Kolejność: adres typu i nieznane pola zewnętrznego `Any`,
/// `AllowedMsgAllowance` (dekodowanie, nieznane pola, kanoniczność, lista wiadomości), adres typu
/// wewnętrznego `Any`, `PeriodicAllowance` (dekodowanie, nieznane pola na każdym poziomie,
/// kanoniczność), `expiration`, `period_can_spend`, `period_reset`, liczba monet, zgodność
/// monet, kwoty, nanosekundy okresu, a na końcu moneta, kwoty niezerowe, zakres okresu i limit
/// całkowity wobec limitu okresu. Kanoniczność samego zewnętrznego `Any` należy do tego, kto
/// zdekodował go z transakcji.
pub fn read(any: &Any) -> Result<Allowance, GrantError> {
    if any.type_url != type_url::<AllowedMsgAllowance>() {
        return Err(GrantError::NotAllowedMsgAllowance);
    }
    if !any.__buffa_unknown_fields.is_empty() {
        return Err(GrantError::UnknownField);
    }

    let allowed = canonical::<AllowedMsgAllowance>(&any.value, |allowed| {
        allowed.__buffa_unknown_fields.is_empty()
            && allowed
                .allowance
                .as_option()
                .is_none_or(|inner| inner.__buffa_unknown_fields.is_empty())
    })?;
    if allowed.allowed_messages != MESSAGES {
        return Err(GrantError::Messages);
    }

    let inner = allowed.allowance.as_option();
    if inner.is_none_or(|inner| inner.type_url != type_url::<PeriodicAllowance>()) {
        return Err(GrantError::NotPeriodicAllowance);
    }
    let value = inner.map(|inner| &inner.value[..]).unwrap_or_default();
    let periodic = canonical::<PeriodicAllowance>(value, strict_periodic)?;

    let basic = periodic.basic.as_option();
    if basic.is_some_and(|basic| basic.expiration.is_set()) {
        return Err(GrantError::Expiration);
    }
    if !periodic.period_can_spend.is_empty() {
        return Err(GrantError::PeriodCanSpend);
    }
    if !periodic
        .period_reset
        .as_option()
        .is_some_and(|time| time.seconds == PERIOD_RESET_SECONDS && time.nanos == 0)
    {
        return Err(GrantError::PeriodReset);
    }

    let spend_limit = basic
        .map(|basic| &basic.spend_limit[..])
        .unwrap_or_default();
    let ([spend], [period_spend]) = (spend_limit, &periodic.period_spend_limit[..]) else {
        return Err(GrantError::Coins);
    };
    if spend.denom != period_spend.denom {
        return Err(GrantError::DenomMismatch);
    }
    let spend_limit = amount(&spend.amount)?;
    let period_limit = amount(&period_spend.amount)?;

    let period = periodic.period.as_option();
    if period.is_some_and(|period| period.nanos != 0) {
        return Err(GrantError::PeriodNanos);
    }
    let seconds = period.map_or(0, |period| period.seconds);
    let period_seconds = u64::try_from(seconds).map_err(|_| GrantError::PeriodRange)?;

    let allowance = Allowance {
        denom: spend.denom.clone(),
        spend_limit,
        period_seconds,
        period_limit,
    };
    check(&allowance)?;
    Ok(allowance)
}

/// Wiadomość `MsgGrantAllowance`, którą `granter` daje `grantee` grant `allowance`. Adresów nie
/// sprawdza (sprawdza je skarbiec); grant sprawdza jak [`allowance`].
pub fn grant_message(
    granter: &str,
    grantee: &str,
    allowance: &Allowance,
) -> Result<Any, GrantError> {
    Ok(tx::message(&MsgGrantAllowance {
        granter: granter.to_owned(),
        grantee: grantee.to_owned(),
        allowance: self::allowance(allowance)?.into(),
        ..Default::default()
    }))
}

/// Wiadomość `MsgRevokeAllowance`, którą `granter` cofa grant dany `grantee`. Adresów nie
/// sprawdza (sprawdza je skarbiec).
pub fn revoke_message(granter: &str, grantee: &str) -> Any {
    tx::message(&MsgRevokeAllowance {
        granter: granter.to_owned(),
        grantee: grantee.to_owned(),
        ..Default::default()
    })
}

/// Reguły grantu na polach: moneta, kwoty niezerowe, zakres okresu, limit całkowity nie mniejszy
/// niż limit okresu.
fn check(a: &Allowance) -> Result<(), GrantError> {
    if !tx::is_denom(&a.denom) {
        return Err(GrantError::Denom);
    }
    if a.spend_limit == 0 || a.period_limit == 0 {
        return Err(GrantError::Amount);
    }
    if !(LEAST_PERIOD_SECONDS..=MOST_PERIOD_SECONDS).contains(&a.period_seconds) {
        return Err(GrantError::PeriodRange);
    }
    if a.spend_limit < a.period_limit {
        return Err(GrantError::SpendBelowPeriod);
    }
    Ok(())
}

/// Kwota monety: kanoniczna liczba dziesiętna od 1 do 2^128 − 1, reguła `tx::amount`.
fn amount(text: &str) -> Result<u128, GrantError> {
    tx::amount(text).ok_or(GrantError::Amount)
}

/// Nieznane pola `PeriodicAllowance` i każdego poziomu w nim: `basic`, monet, okresu i czasów.
fn strict_periodic(periodic: &PeriodicAllowance) -> bool {
    let coins = |coins: &[Coin]| {
        coins
            .iter()
            .all(|coin| coin.__buffa_unknown_fields.is_empty())
    };
    periodic.__buffa_unknown_fields.is_empty()
        && periodic.basic.as_option().is_none_or(|basic| {
            basic.__buffa_unknown_fields.is_empty()
                && coins(&basic.spend_limit)
                && basic
                    .expiration
                    .as_option()
                    .is_none_or(|time| time.__buffa_unknown_fields.is_empty())
        })
        && periodic
            .period
            .as_option()
            .is_none_or(|period| period.__buffa_unknown_fields.is_empty())
        && coins(&periodic.period_spend_limit)
        && coins(&periodic.period_can_spend)
        && periodic
            .period_reset
            .as_option()
            .is_none_or(|time| time.__buffa_unknown_fields.is_empty())
}

/// Dekoduje `M` z `bytes` ściśle: bez nieznanych pól (`strict` sprawdza każdy poziom)
/// i z bajtami równymi ponownemu zakodowaniu.
fn canonical<M: Message>(bytes: &[u8], strict: impl Fn(&M) -> bool) -> Result<M, GrantError> {
    let message = M::decode_from_slice(bytes).map_err(|_| GrantError::Decode)?;
    if !strict(&message) {
        return Err(GrantError::UnknownField);
    }
    if message.encode_to_vec() != bytes {
        return Err(GrantError::NotCanonical);
    }
    Ok(message)
}

/// Adres typu `M` w `Any`, jak daje go `tx::message`.
fn type_url<M: MessageName>() -> String {
    format!("/{}", M::FULL_NAME)
}
