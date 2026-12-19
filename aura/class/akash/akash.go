// Package akash przekłada zasoby grupy Akash na klasy standardu (aura/class). Grupa najmu aury
// opisuje klasę samymi zasobami: dokładnie zasobami klasy, jedną repliką, jednym wolumenem
// tymczasowym i co najwyżej jednym modelem karty. Zasoby, które nie są dokładnie jedną klasą, nie
// mają klasy, więc provider nie licytuje ich grupy i nie stawia ich usługi.
package akash

import (
	"fmt"
	"math"
	"strings"

	dtypes "pkg.akt.dev/go/node/deployment/v1beta4"
	attrv1 "pkg.akt.dev/go/node/types/attributes/v1"
	rtypes "pkg.akt.dev/go/node/types/resources/v1beta4"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/class"
)

// gpuModelPrefix poprzedza model karty w atrybucie GPU grupy Akash
// (vendor/nvidia/model/<model>); klasy GPU standardu są kartami NVIDIA.
const gpuModelPrefix = "vendor/nvidia/model/"

// Unit zwraca klasę jednostki zasobów grupy: jednej repliki o zasobach klasy.
func Unit(unit dtypes.ResourceUnit) (class.Class, error) {
	if unit.Count != 1 {
		return class.Class{}, fmt.Errorf("%w: %d replicas, a cell is one", class.ErrNoClass, unit.Count)
	}

	return Resources(unit.Resources)
}

// Resources zwraca klasę, której zasoby są dokładnie r, albo błąd z class.ErrNoClass.
func Resources(r rtypes.Resources) (class.Class, error) {
	var want class.Resources

	if r.CPU == nil || r.Memory == nil {
		return class.Class{}, fmt.Errorf("%w: no CPU or memory", class.ErrNoClass)
	}

	var err error
	if want.MilliCPU, err = value("CPU", r.CPU.Units); err != nil {
		return class.Class{}, err
	}

	if want.Memory, err = value("memory", r.Memory.Quantity); err != nil {
		return class.Class{}, err
	}

	if len(r.Storage) != 1 {
		return class.Class{}, fmt.Errorf("%w: %d volumes, a cell has one ephemeral", class.ErrNoClass, len(r.Storage))
	}

	for _, attr := range r.Storage[0].Attributes {
		if attr.Key != "persistent" || attr.Value != "false" {
			return class.Class{}, fmt.Errorf("%w: the volume has %s=%s, a cell has one ephemeral of the default class", class.ErrNoClass, attr.Key, attr.Value)
		}
	}

	if want.Ephemeral, err = value("ephemeral", r.Storage[0].Quantity); err != nil {
		return class.Class{}, err
	}

	if r.GPU != nil && r.GPU.Units.Value() > 0 {
		cards, err := value("GPU", r.GPU.Units)
		if err != nil {
			return class.Class{}, err
		}

		if len(r.GPU.Attributes) != 1 || r.GPU.Attributes[0].Value != "true" {
			return class.Class{}, fmt.Errorf("%w: GPU attributes %v, a cell names one model", class.ErrNoClass, r.GPU.Attributes)
		}

		// Reszta klucza to model; klucz z pamięcią albo interfejsem karty
		// (…/model/l4/ram/24Gi) nie daje modelu żadnej klasy.
		model, ok := strings.CutPrefix(r.GPU.Attributes[0].Key, gpuModelPrefix)
		if !ok {
			return class.Class{}, fmt.Errorf("%w: GPU attribute %s, a cell names one NVIDIA model", class.ErrNoClass, r.GPU.Attributes[0].Key)
		}

		want.GPUModel, want.GPUCards = model, cards
	} else if r.GPU != nil && len(r.GPU.Attributes) > 0 {
		return class.Class{}, fmt.Errorf("%w: GPU attributes without cards", class.ErrNoClass)
	}

	c, err := class.Match(want)
	if err != nil {
		return class.Class{}, err
	}

	return c, nil
}

// ResourcesOf zwraca zasoby grupy Akash, które opisują klasę c: odwrotność Resources.
func ResourcesOf(c class.Class) rtypes.Resources {
	r := rtypes.Resources{
		CPU:     &rtypes.CPU{Units: rtypes.NewResourceValue(uint64(c.MilliCPU))},
		Memory:  &rtypes.Memory{Quantity: rtypes.NewResourceValue(uint64(c.Memory))},
		Storage: rtypes.Volumes{{Name: "default", Quantity: rtypes.NewResourceValue(uint64(c.Ephemeral))}},
		GPU:     &rtypes.GPU{Units: rtypes.NewResourceValue(0)},
	}

	if c.GPU != nil {
		r.GPU = &rtypes.GPU{
			Units:      rtypes.NewResourceValue(uint64(c.GPU.Cards)),
			Attributes: attrv1.Attributes{{Key: gpuModelPrefix + c.GPU.Model, Value: "true"}},
		}
	}

	return r
}

// value zwraca ilość zasobu jako int64; pustej, ujemnej albo za dużej nie ma w żadnej klasie.
func value(name string, v rtypes.ResourceValue) (int64, error) {
	if v.Val.IsNil() || !v.Val.IsUint64() || v.Val.Uint64() > math.MaxInt64 {
		return 0, fmt.Errorf("%w: %s %s", class.ErrNoClass, name, v.Val)
	}

	return int64(v.Val.Uint64()), nil // nolint: gosec
}
