package catalogv1

import (
	errorsmod "cosmossdk.io/errors"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/services"
)

// MaxDescriptorSetBytes to najdłuższy wpis z kitu, który przyjmuje katalog: 256 KiB. Wpis echo
// ma ok. 17 KB.
const MaxDescriptorSetBytes = 256 * 1024

// MaxEntriesPerPage to najwięcej wpisów na stronie zapytania Entries: wpis ma do 256 KiB.
const MaxEntriesPerPage = 10

// MaxBindingsPerPage to najwięcej wiązań na stronie zapytania Bindings: wiązanie ma kilkaset
// bajtów.
const MaxBindingsPerPage = 100

// CheckEntry sprawdza to, co łańcuch sprawdza przy publikacji (AF-Q180, E4): typ jest pełną
// nazwą usługi (FW-76, FW-77), wpis ma najwyżej MaxDescriptorSetBytes, jest
// FileDescriptorSet, którego pliki z importami tworzą spójny zbiór, i ma usługę typ. Pełny
// wspólny test wejścia do katalogu (FW-42) jest w kicie (aura-kit, conformance); przed
// obcymi wydawcami łańcuch musi go uruchamiać.
func CheckEntry(typ string, descriptorSet []byte) error {
	if !services.IsType(typ) {
		return errorsmod.Wrapf(ErrInvalidType, "%q is not a full service name <publisher>.<product>.v1.<Service>", typ)
	}

	if len(descriptorSet) > MaxDescriptorSetBytes {
		return errorsmod.Wrapf(ErrInvalidDescriptorSet, "%d bytes, at most %d", len(descriptorSet), MaxDescriptorSetBytes)
	}

	var set descriptorpb.FileDescriptorSet
	if err := proto.Unmarshal(descriptorSet, &set); err != nil {
		return errorsmod.Wrapf(ErrInvalidDescriptorSet, "not a FileDescriptorSet: %v", err)
	}

	files, err := protodesc.NewFiles(&set)
	if err != nil {
		return errorsmod.Wrapf(ErrInvalidDescriptorSet, "the files do not resolve: %v", err)
	}

	descriptor, err := files.FindDescriptorByName(protoreflect.FullName(typ))
	if err != nil {
		return errorsmod.Wrapf(ErrInvalidDescriptorSet, "no service %s", typ)
	}

	if _, ok := descriptor.(protoreflect.ServiceDescriptor); !ok {
		return errorsmod.Wrapf(ErrInvalidDescriptorSet, "%s is not a service", typ)
	}

	return nil
}
