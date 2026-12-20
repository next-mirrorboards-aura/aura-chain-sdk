// Package light trzyma reguły aury, które lekki klient (FW-296) dzieli z Go: parametry bloku aury
// jako stałe protokołu (FW-300) i ich skrót consensus_hash z nagłówka, oraz wektory skrótów,
// które klient musi policzyć tak samo jak CometBFT (data_hash nagłówka h z transakcji bloku
// i last_results_hash nagłówka h+1 z deterministycznych wyników). Sam klient jest w Rust
// (aura-chain-sdk, moduł light).
package light
