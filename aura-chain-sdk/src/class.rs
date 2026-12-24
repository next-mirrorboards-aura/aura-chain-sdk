//! Klasy najmów (FW-240…FW-243): zamknięta lista klas standardu z nazwą, rodziną i zasobami.
//! Te same klasy ma pakiet Go `aura/class`, a obie implementacje czytają wektory
//! z `testdata/class/vectors.json`. Wartości dysku i klas GPU ustala AF-Q217; zmienia się je
//! tylko w tabeli poniżej.

use std::sync::OnceLock;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// Rodzina CPU: pamięć na vCPU, dedykowany CPU i rozmiary w milli-vCPU, rosnąco.
struct CpuFamily {
    family: &'static str,
    memory_per_cpu: u64,
    dedicated_cpu: bool,
    milli_cpu: &'static [u64],
}

/// Model GPU: pamięć karty i to, co klasa dostaje na każdą kartę.
struct GpuModel {
    model: &'static str,
    card_memory: u64,
    milli_cpu_per_card: u64,
    memory_per_card: u64,
    ephemeral_per_card: u64,
}

const FAMILIES: &[CpuFamily] = &[
    CpuFamily {
        family: "s",
        memory_per_cpu: GIB,
        dedicated_cpu: false,
        milli_cpu: &[250, 500, 1000, 2000, 4000],
    },
    CpuFamily {
        family: "c",
        memory_per_cpu: 2 * GIB,
        dedicated_cpu: true,
        milli_cpu: &[1000, 2000, 4000, 8000, 16000],
    },
    CpuFamily {
        family: "g",
        memory_per_cpu: 4 * GIB,
        dedicated_cpu: true,
        milli_cpu: &[1000, 2000, 4000, 8000, 16000],
    },
    CpuFamily {
        family: "m",
        memory_per_cpu: 8 * GIB,
        dedicated_cpu: true,
        milli_cpu: &[1000, 2000, 4000, 8000, 16000],
    },
];

/// Dysk tymczasowy klasy CPU (FW-241): na vCPU, najmniej `MIN_EPHEMERAL`.
const EPHEMERAL_PER_CPU: u64 = 2 * GIB;
const MIN_EPHEMERAL: u64 = GIB;

const GPU_MODELS: &[GpuModel] = &[
    GpuModel {
        model: "l4",
        card_memory: 24 * GIB,
        milli_cpu_per_card: 8000,
        memory_per_card: 32 * GIB,
        ephemeral_per_card: 200 * GIB,
    },
    GpuModel {
        model: "h100",
        card_memory: 80 * GIB,
        milli_cpu_per_card: 20000,
        memory_per_card: 240 * GIB,
        ephemeral_per_card: 720 * GIB,
    },
];

/// Liczby kart klas GPU, rosnąco.
const GPU_CARDS: &[u64] = &[1, 2, 4, 8];

/// Klasa najmu: granica zasobów jednej komórki (FW-242).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Class {
    /// Nazwa klasy, np. `c-2vcpu-4gb` albo `gpu-h100x1-80gb`.
    pub name: String,
    /// Rodzina: `s`, `c`, `g`, `m` albo `gpu-<model>`; komórka rośnie tylko w jej obrębie.
    pub family: String,
    /// vCPU w tysięcznych.
    pub milli_cpu: u64,
    /// Pamięć w bajtach.
    pub memory: u64,
    /// Dysk tymczasowy w bajtach (FW-241).
    pub ephemeral: u64,
    /// Czy CPU jest dedykowany (fałsz tylko w rodzinie `s`).
    pub dedicated_cpu: bool,
    /// Karty klasy GPU, `None` w klasie CPU.
    pub gpu: Option<Gpu>,
}

/// Zasoby, które operator dokłada podowi komórki poufnej ponad jej klasę (FW-307): daje je swoim
/// kontenerom, spis providera je rezerwuje, a cena najmu je liczy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overhead {
    /// vCPU w tysięcznych.
    pub milli_cpu: u64,
    /// Pamięć w bajtach.
    pub memory: u64,
    /// Dysk tymczasowy w bajtach.
    pub ephemeral: u64,
}

/// Narzut komórki poufnej: `aura-cell` i strażnik zawsze, a łącznik tylko przy usłudze z listą połączeń
/// (`connector`, AF-Q335). Provider poznaje go z zamówienia
/// ([`crate::manifest::CONNECTOR_ATTRIBUTE`]), zanim zobaczy manifest.
pub const fn overhead(connector: bool) -> Overhead {
    let connectors = connector as u64;
    Overhead {
        milli_cpu: 150 + 50 * connectors,
        memory: (128 + 64 * connectors) * MIB,
        ephemeral: (128 + 64 * connectors) * MIB,
    }
}

/// Karty klasy GPU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gpu {
    /// Model kart, np. `h100`.
    pub model: String,
    /// Liczba kart.
    pub cards: u64,
    /// Pamięć jednej karty w bajtach.
    pub card_memory: u64,
}

/// Zasoby jednej komórki tak, jak podaje je najem: vCPU w tysięcznych, pamięć i dysk tymczasowy
/// w bajtach, a dla GPU model i liczba kart.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Resources {
    pub milli_cpu: u64,
    pub memory: u64,
    pub ephemeral: u64,
    pub gpu_model: Option<String>,
    pub gpu_cards: u64,
}

/// Zasoby, które nie są dokładnie zasobami żadnej klasy.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("no class has these resources: {0:?}")]
pub struct NoClass(pub Resources);

impl Class {
    /// Najwyższa cena najmu komórki poufnej tej klasy na localnecie, w uact za blok: tyle, ile bierze jego
    /// provider, razem z narzutem ([`overhead`]). Provider localnetu bierze 1 uact za milicpu i za każdy
    /// MiB pamięci i dysku. `None` w klasie GPU, której localnet nie ma. Cennika innych sieci tu nie ma.
    pub fn localnet_price(&self, connector: bool) -> Option<u64> {
        let over = overhead(connector);
        let bytes = self.memory + over.memory + self.ephemeral + over.ephemeral;
        self.gpu
            .is_none()
            .then(|| self.milli_cpu + over.milli_cpu + bytes / MIB)
    }

    /// Zasoby klasy.
    pub fn resources(&self) -> Resources {
        Resources {
            milli_cpu: self.milli_cpu,
            memory: self.memory,
            ephemeral: self.ephemeral,
            gpu_model: self.gpu.as_ref().map(|g| g.model.clone()),
            gpu_cards: self.gpu.as_ref().map_or(0, |g| g.cards),
        }
    }
}

/// Nazwa spoza listy klas.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("unknown class: {0:?}")]
pub struct UnknownClass(pub String);

/// vCPU w nazwie: `0.25`, `0.5`, `1`, `16`.
fn cpus(milli: u64) -> String {
    let whole = milli / 1000;
    let frac = milli % 1000;
    if frac == 0 {
        return whole.to_string();
    }
    let digits = format!("{frac:03}");
    format!("{whole}.{}", digits.trim_end_matches('0'))
}

/// Pamięć w nazwie: pełne GiB jako `<n>gb`, mniej niż GiB jako `<n>mb` (jednostki binarne).
fn size(bytes: u64) -> String {
    if bytes >= GIB && bytes.is_multiple_of(GIB) {
        return format!("{}gb", bytes / GIB);
    }
    assert!(
        bytes.is_multiple_of(MIB),
        "a class size of {bytes} bytes is not whole MiB"
    );
    format!("{}mb", bytes / MIB)
}

fn build() -> Vec<Class> {
    let mut classes = Vec::new();

    for f in FAMILIES {
        for &milli in f.milli_cpu {
            let memory = milli * f.memory_per_cpu / 1000;
            let ephemeral = (milli * EPHEMERAL_PER_CPU / 1000).max(MIN_EPHEMERAL);
            classes.push(Class {
                name: format!("{}-{}vcpu-{}", f.family, cpus(milli), size(memory)),
                family: f.family.to_owned(),
                milli_cpu: milli,
                memory,
                ephemeral,
                dedicated_cpu: f.dedicated_cpu,
                gpu: None,
            });
        }
    }

    for g in GPU_MODELS {
        for &cards in GPU_CARDS {
            classes.push(Class {
                name: format!("gpu-{}x{cards}-{}", g.model, size(cards * g.card_memory)),
                family: format!("gpu-{}", g.model),
                milli_cpu: cards * g.milli_cpu_per_card,
                memory: cards * g.memory_per_card,
                ephemeral: cards * g.ephemeral_per_card,
                dedicated_cpu: true,
                gpu: Some(Gpu {
                    model: g.model.to_owned(),
                    cards,
                    card_memory: g.card_memory,
                }),
            });
        }
    }

    classes
}

/// Wszystkie klasy: rodziny CPU `s`, `c`, `g`, `m`, potem modele GPU, w rodzinie rosnąco.
pub fn all() -> &'static [Class] {
    static ALL: OnceLock<Vec<Class>> = OnceLock::new();
    ALL.get_or_init(build)
}

/// Klasa o tej nazwie.
pub fn parse(name: &str) -> Result<&'static Class, UnknownClass> {
    all()
        .iter()
        .find(|c| c.name == name)
        .ok_or_else(|| UnknownClass(name.to_owned()))
}

/// Klasa, której zasoby są dokładnie `r`. Zasoby każdej klasy są inne, więc klasa jest co
/// najwyżej jedna.
pub fn matching(r: &Resources) -> Result<&'static Class, NoClass> {
    all()
        .iter()
        .find(|c| &c.resources() == r)
        .ok_or_else(|| NoClass(r.clone()))
}

/// Najmniejsza klasa rodziny, w której budzi się komórka (FW-242).
pub fn smallest(family: &str) -> Option<&'static Class> {
    all().iter().find(|c| c.family == family)
}

/// Czy komórka w klasie `c` mieści się w granicy `bound`: ta sama rodzina i nie więcej zasobów
/// (FW-242).
pub fn within(c: &Class, bound: &Class) -> bool {
    c.family == bound.family && c.milli_cpu <= bound.milli_cpu && c.memory <= bound.memory
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A size of whole GiB is named in gb, any other in mb, so that a size added to the table
    /// later is never rounded in its name.
    #[test]
    fn a_size_is_named_in_gb_only_when_whole_gib() {
        for (bytes, want) in [
            (256 * MIB, "256mb"),
            (GIB, "1gb"),
            (1536 * MIB, "1536mb"),
            (640 * GIB, "640gb"),
        ] {
            assert_eq!(size(bytes), want);
        }

        for (milli, want) in [
            (250, "0.25"),
            (500, "0.5"),
            (1000, "1"),
            (1500, "1.5"),
            (16000, "16"),
        ] {
            assert_eq!(cpus(milli), want);
        }
    }
}
