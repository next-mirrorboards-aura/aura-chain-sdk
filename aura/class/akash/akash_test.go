package akash

import (
	"errors"
	"testing"

	sdkmath "cosmossdk.io/math"
	dtypes "pkg.akt.dev/go/node/deployment/v1beta4"
	attrv1 "pkg.akt.dev/go/node/types/attributes/v1"
	rtypes "pkg.akt.dev/go/node/types/resources/v1beta4"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/class"
)

const gib = 1 << 30

// resourcesOf to zasoby grupy Akash, które opisują klasę c.
func resourcesOf(c class.Class) rtypes.Resources {
	r := rtypes.Resources{
		CPU:     &rtypes.CPU{Units: rtypes.NewResourceValue(uint64(c.MilliCPU))},
		Memory:  &rtypes.Memory{Quantity: rtypes.NewResourceValue(uint64(c.Memory))},
		Storage: rtypes.Volumes{{Name: "default", Quantity: rtypes.NewResourceValue(uint64(c.Ephemeral))}},
		GPU:     &rtypes.GPU{Units: rtypes.NewResourceValue(0)},
	}

	if c.GPU != nil {
		r.GPU = &rtypes.GPU{
			Units:      rtypes.NewResourceValue(uint64(c.GPU.Cards)),
			Attributes: attrv1.Attributes{{Key: "vendor/nvidia/model/" + c.GPU.Model, Value: "true"}},
		}
	}

	return r
}

// Every class of the standard comes back from the resources of a group that describe it.
func TestTheResourcesOfEveryClassGiveItBack(t *testing.T) {
	for _, c := range class.All() {
		got, err := Unit(dtypes.ResourceUnit{Resources: resourcesOf(c), Count: 1})
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if got.Name != c.Name {
			t.Errorf("%s gave %s", c.Name, got.Name)
		}
	}
}

func TestResourcesThatAreNotExactlyOneClassHaveNone(t *testing.T) {
	cpu, err := class.Parse("c-2vcpu-4gb")
	if err != nil {
		t.Fatal(err)
	}
	gpu, err := class.Parse("gpu-l4x1-24gb")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		of     class.Class
		count  uint32
		change func(*rtypes.Resources)
	}{
		{"two replicas", cpu, 2, nil},
		{"no replica", cpu, 0, nil},
		{"no CPU", cpu, 1, func(r *rtypes.Resources) { r.CPU = nil }},
		{"no memory", cpu, 1, func(r *rtypes.Resources) { r.Memory = nil }},
		{"no CPU units", cpu, 1, func(r *rtypes.Resources) { r.CPU.Units = rtypes.ResourceValue{} }},
		{"a CPU of no class", cpu, 1, func(r *rtypes.Resources) { r.CPU.Units = rtypes.NewResourceValue(2001) }},
		{"a memory of no class", cpu, 1, func(r *rtypes.Resources) { r.Memory.Quantity = rtypes.NewResourceValue(4*gib + 1) }},
		{"a memory beyond int64", cpu, 1, func(r *rtypes.Resources) {
			r.Memory.Quantity = rtypes.ResourceValue{Val: sdkmath.NewIntFromUint64(1 << 63)}
		}},
		{"an ephemeral of no class", cpu, 1, func(r *rtypes.Resources) { r.Storage[0].Quantity = rtypes.NewResourceValue(4*gib + 1) }},
		{"no volume", cpu, 1, func(r *rtypes.Resources) { r.Storage = nil }},
		{"two volumes", cpu, 1, func(r *rtypes.Resources) {
			r.Storage = append(r.Storage, rtypes.Storage{Name: "more", Quantity: rtypes.NewResourceValue(gib)})
		}},
		{"a persistent volume", cpu, 1, func(r *rtypes.Resources) {
			r.Storage[0].Attributes = attrv1.Attributes{{Key: "persistent", Value: "true"}, {Key: "class", Value: "beta2"}}
		}},
		{"a volume in RAM", cpu, 1, func(r *rtypes.Resources) {
			r.Storage[0].Attributes = attrv1.Attributes{{Key: "class", Value: "ram"}}
		}},
		{"a GPU attribute without cards", cpu, 1, func(r *rtypes.Resources) {
			r.GPU.Attributes = attrv1.Attributes{{Key: "vendor/nvidia/model/l4", Value: "true"}}
		}},
		{"cards of no model", gpu, 1, func(r *rtypes.Resources) { r.GPU.Attributes = nil }},
		{"cards of two models", gpu, 1, func(r *rtypes.Resources) {
			r.GPU.Attributes = append(r.GPU.Attributes, attrv1.Attribute{Key: "vendor/nvidia/model/h100", Value: "true"})
		}},
		{"a model with its memory", gpu, 1, func(r *rtypes.Resources) {
			r.GPU.Attributes[0].Key = "vendor/nvidia/model/l4/ram/24Gi"
		}},
		{"a model of another vendor", gpu, 1, func(r *rtypes.Resources) { r.GPU.Attributes[0].Key = "vendor/amd/model/l4" }},
		{"any model", gpu, 1, func(r *rtypes.Resources) { r.GPU.Attributes[0].Key = "vendor/nvidia/model/*" }},
		{"a model not true", gpu, 1, func(r *rtypes.Resources) { r.GPU.Attributes[0].Value = "false" }},
		{"cards of a count of no class", gpu, 1, func(r *rtypes.Resources) { r.GPU.Units = rtypes.NewResourceValue(3) }},
		{"a model of no class", gpu, 1, func(r *rtypes.Resources) { r.GPU.Attributes[0].Key = "vendor/nvidia/model/a100" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := resourcesOf(tc.of)
			if tc.change != nil {
				tc.change(&r)
			}

			if c, err := Unit(dtypes.ResourceUnit{Resources: r, Count: tc.count}); !errors.Is(err, class.ErrNoClass) {
				t.Errorf("got %s, %v", c.Name, err)
			}
		})
	}
}

// A volume that says it is not persistent is the ephemeral one.
func TestAVolumeSayingItIsNotPersistentIsEphemeral(t *testing.T) {
	c, err := class.Parse("c-2vcpu-4gb")
	if err != nil {
		t.Fatal(err)
	}

	r := resourcesOf(c)
	r.Storage[0].Attributes = attrv1.Attributes{{Key: "persistent", Value: "false"}}
	if got, err := Resources(r); err != nil || got.Name != c.Name {
		t.Errorf("got %s, %v", got.Name, err)
	}
}
