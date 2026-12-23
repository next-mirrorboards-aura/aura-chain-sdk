package attestation

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cosmos/cosmos-sdk/types/bech32"
	mtypes "pkg.akt.dev/go/node/market/v1"
)

// AddressPrefix is the human-readable part of the account addresses of the aura chain.
const AddressPrefix = "akash"

// maxAddressLength bounds an address in the encoding of a lease, whose length is one byte.
const maxAddressLength = 255

// ErrLease is a lease that is not one of the chain: the encoding of report_data takes only those.
var ErrLease = errors.New("attestation: not a lease of the chain")

// EncodeLease is the lease of report_data (FW-279):
//
//	u8 len(owner) || owner || u64be dseq || u32be gseq || u32be oseq || u8 len(provider) || provider
//
// with owner and provider in their bech32 text. Every field has a fixed length or a length before
// it, so two leases never give the same bytes. It takes only a lease the chain takes
// (LeaseID.Validate): owner and provider are distinct canonical addresses of AddressPrefix, dseq,
// gseq and oseq are not 0, and bseq is 0. A lease with another bseq is refused until the chain
// takes one: lifting that is one cut of this encoding, the namespace of a lease and its labels.
func EncodeLease(lease mtypes.LeaseID) ([]byte, error) {
	if err := checkLease(lease); err != nil {
		return nil, err
	}

	out := make([]byte, 0, 1+len(lease.Owner)+8+4+4+1+len(lease.Provider))
	out = append(out, byte(len(lease.Owner)))
	out = append(out, lease.Owner...)
	out = binary.BigEndian.AppendUint64(out, lease.DSeq)
	out = binary.BigEndian.AppendUint32(out, lease.GSeq)
	out = binary.BigEndian.AppendUint32(out, lease.OSeq)
	out = append(out, byte(len(lease.Provider)))
	out = append(out, lease.Provider...)

	return out, nil
}

// ParseLease takes the text owner/dseq/gseq/oseq/provider of a lease (LeaseID.String()), as
// AURA_CELL_LEASE of aura-cell carries it, and only in its one form: five fields, the numbers in
// decimal without a sign or a leading zero, and a lease EncodeLease takes. aura-cell parses it by
// the same rules (the rejected vectors of testdata/report-data.json).
func ParseLease(text string) (mtypes.LeaseID, error) {
	fields := strings.Split(text, "/")
	if len(fields) != 5 {
		return mtypes.LeaseID{}, fmt.Errorf("%w: %d fields, not owner/dseq/gseq/oseq/provider", ErrLease, len(fields))
	}

	dseq, err := parseSeq(fields[1], 64)
	if err != nil {
		return mtypes.LeaseID{}, fmt.Errorf("%w: dseq: %w", ErrLease, err)
	}
	gseq, err := parseSeq(fields[2], 32)
	if err != nil {
		return mtypes.LeaseID{}, fmt.Errorf("%w: gseq: %w", ErrLease, err)
	}
	oseq, err := parseSeq(fields[3], 32)
	if err != nil {
		return mtypes.LeaseID{}, fmt.Errorf("%w: oseq: %w", ErrLease, err)
	}

	lease := mtypes.LeaseID{Owner: fields[0], DSeq: dseq, GSeq: uint32(gseq), OSeq: uint32(oseq), Provider: fields[4]}
	if err := checkLease(lease); err != nil {
		return mtypes.LeaseID{}, err
	}

	return lease, nil
}

// parseSeq takes a decimal number of bits bits, without a sign or a leading zero.
func parseSeq(text string, bits int) (uint64, error) {
	// A first digit from 1 refuses a sign and a leading zero; ParseUint in base 10 every other
	// character.
	if text == "" || text[0] < '1' || text[0] > '9' {
		return 0, fmt.Errorf("%q is not a number from 1 without a leading zero", text)
	}

	return strconv.ParseUint(text, 10, bits)
}

// checkLease says whether lease is one EncodeLease takes.
func checkLease(lease mtypes.LeaseID) error {
	if err := CheckAddress(lease.Owner); err != nil {
		return fmt.Errorf("%w: owner: %w", ErrLease, err)
	}
	if err := CheckAddress(lease.Provider); err != nil {
		return fmt.Errorf("%w: provider: %w", ErrLease, err)
	}

	switch {
	case lease.Owner == lease.Provider:
		return fmt.Errorf("%w: the owner is the provider", ErrLease)
	case lease.DSeq == 0 || lease.GSeq == 0 || lease.OSeq == 0:
		return fmt.Errorf("%w: a sequence is 0", ErrLease)
	case lease.BSeq != 0:
		return fmt.Errorf("%w: bseq %d, the chain takes only 0", ErrLease, lease.BSeq)
	}

	return nil
}

// CheckAddress says whether address is a canonical bech32 address of AddressPrefix: in lowercase,
// with a valid checksum (bech32, not bech32m), 1 to 255 bytes of data, at most 255 characters, and
// the text that encoding its bytes again gives.
func CheckAddress(address string) error {
	if address == "" || len(address) > maxAddressLength {
		return fmt.Errorf("%d characters, not 1 to %d", len(address), maxAddressLength)
	}
	// The decoder refuses characters bech32 has not; the text of the bytes under AddressPrefix, in
	// lowercase, must be the address itself, which refuses another prefix and capitals as well.
	_, data, err := bech32.DecodeAndConvert(address)
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxAddressLength {
		return fmt.Errorf("%d bytes of data, not 1 to %d", len(data), maxAddressLength)
	}
	if again, err := bech32.ConvertAndEncode(AddressPrefix, data); err != nil || again != address {
		return fmt.Errorf("%q is not the canonical text of its bytes under %q", address, AddressPrefix)
	}

	return nil
}
