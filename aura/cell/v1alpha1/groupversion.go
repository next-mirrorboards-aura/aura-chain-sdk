// Package v1alpha1 to API komórek najmów (Cell) w grupie aura.mirrorboards.io: zakłada je provider,
// a pody stawia z nich operator aury.
//
// +kubebuilder:object:generate=true
// +groupName=aura.mirrorboards.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion to grupa i wersja API komórek.
	GroupVersion = schema.GroupVersion{Group: "aura.mirrorboards.io", Version: "v1alpha1"}

	// SchemeBuilder dodaje typy tej wersji do schematu.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme dodaje typy tej wersji do schematu.
	AddToScheme = SchemeBuilder.AddToScheme
)

func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(GroupVersion, &Cell{}, &CellList{})
	metav1.AddToGroupVersion(scheme, GroupVersion)

	return nil
}
