package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/class"
)

// CellSpec to komórka, którą provider zakłada dla usługi najmu.
type CellSpec struct {
	// Class to klasa komórki z listy standardu (aura-chain-sdk, FW-240), np. c-2vcpu-4gb.
	// +kubebuilder:validation:MinLength=1
	Class string `json:"class"`

	// Pool to pula, na której węzłach stoi komórka: pula klasy (class.Class.Pool, FW-239).
	// +kubebuilder:validation:Enum=agents;jobs
	Pool class.Pool `json:"pool"`

	// Confidential mówi, czy komórka jest poufna (TEE, FW-241).
	// +optional
	Confidential bool `json:"confidential,omitempty"`

	// Template to pod usługi zbudowany przez providera. Zasoby kontenerów, selektor i tolerancje
	// puli ustawia operator z klasy i puli.
	Template corev1.PodTemplateSpec `json:"template"`
}

// Typy warunków komórki.
const (
	// ConditionAdmitted mówi, czy operator przyjął szablon komórki. Bez przyjęcia nie ma poda.
	ConditionAdmitted = "Admitted"
	// ConditionPodReady to gotowość poda komórki w Kubernetes: kontenery wystartowały i przeszły
	// swoje sondy. Nie mówi, że komórka przyjmuje wywołania.
	ConditionPodReady = "PodReady"
)

// CellStatus to stan komórki.
type CellStatus struct {
	// ObservedGeneration to generacja spec, którą widział operator.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions to warunki Admitted i PodReady.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// PodName to nazwa poda komórki.
	// +optional
	PodName string `json:"podName,omitempty"`

	// Address to adres IP poda komórki.
	// +optional
	Address string `json:"address,omitempty"`
}

// Cell to komórka najmu: jeden pod jednej usługi najmu w klasie i puli (FW-232).
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=cells,singular=cell,scope=Namespaced
// +kubebuilder:printcolumn:name="Class",type=string,JSONPath=`.spec.class`
// +kubebuilder:printcolumn:name="Pool",type=string,JSONPath=`.spec.pool`
// +kubebuilder:printcolumn:name="Admitted",type=string,JSONPath=`.status.conditions[?(@.type=="Admitted")].status`
// +kubebuilder:printcolumn:name="PodReady",type=string,JSONPath=`.status.conditions[?(@.type=="PodReady")].status`
// +kubebuilder:printcolumn:name="Address",type=string,JSONPath=`.status.address`
type Cell struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   CellSpec   `json:"spec"`
	Status CellStatus `json:"status,omitempty"`
}

// CellList to lista komórek.
//
// +kubebuilder:object:root=true
type CellList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Cell `json:"items"`
}
