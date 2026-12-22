package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Kontener aura-cell, który operator dokłada podowi komórki poufnej, ponad jej klasą (AF-Q219,
// AF-Q225): provider znajduje go po nazwie i pyta o raport atestacji na porcie.
const (
	// CellName to nazwa kontenera aura-cell; kontener najemcy jej nie nosi.
	CellName = "aura-cell"
	// CellPort to port, na którym aura-cell podaje raporty (stała PORT kratki aura-cell).
	CellPort int32 = 8790
	// CellMilliCPU, CellMemory i CellEphemeral to zasoby aura-cell, z prośbami równymi limitom
	// (QoS Guaranteed): operator je stawia, a spis providera rezerwuje je ponad klasą komórki.
	CellMilliCPU  int64 = 100
	CellMemory    int64 = 64 << 20
	CellEphemeral int64 = 64 << 20
	// CellBinary to binarka aura-cell w jej obrazie.
	CellBinary = "/usr/local/bin/aura-cell"
)

// CellStarted to polecenie sondy startu aura-cell: sprawdza, że oba porty trzyma nadzorca aura-cell
// i że oboje jego dzieci żyją. Operator daje ją aura-cell, a provider pyta o raport tylko aura-cell,
// która ma dokładnie tę sondę i ją przeszła (Started): inna sonda nie mówi, że port jest jej.
func CellStarted() []string {
	return []string{CellBinary, "started"}
}

// CellSpec to komórka, którą provider zakłada dla usługi najmu. Poufność komórki jest stała: wynika
// z zamówienia najmu na łańcuchu, a od niej zależy nazwa poda komórki (AF-Q223).
// +kubebuilder:validation:XValidation:rule="(has(self.confidential) && self.confidential) == (has(oldSelf.confidential) && oldSelf.confidential)",message="the confidentiality of a cell is fixed"
// +kubebuilder:validation:XValidation:rule="has(self.guard) == (has(self.confidential) && self.confidential)",message="a cell has the envelope of its guard exactly when its class has aura-cell"
type CellSpec struct {
	// Class to klasa komórki z listy standardu (aura-chain-sdk, FW-240), np. c-2vcpu-4gb.
	// +kubebuilder:validation:MinLength=1
	Class string `json:"class"`

	// Confidential mówi, czy komórka jest poufna (TEE, FW-241).
	// +optional
	Confidential bool `json:"confidential,omitempty"`

	// Template to pod usługi zbudowany przez providera. Rozmieszczenie (pulę klasy, model GPU,
	// sprzęt TEE) ustawia operator z klasy i poufności.
	Template corev1.PodTemplateSpec `json:"template"`

	// Guard to jawna koperta strażnika komórki (FW-306): zmienne z GuardEnvelopeNames (najemcy
	// z env usługi w manifeście, punkty łańcuchów od providera), które operator daje aura-cell,
	// a nie kontenerowi najemcy. Ma ją dokładnie komórka, której klasa ma
	// aura-cell, czyli do K17 S5.7 komórka poufna: bez aura-cell usługa działałaby bez strażnika
	// (FW-307), a aura-cell bez koperty miałby strażnika, który nie wstaje.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=21
	Guard []GuardVar `json:"guard,omitempty"`
}

// Typy warunków komórki.
const (
	// ConditionAdmitted mówi, czy operator przyjął szablon komórki. Bez przyjęcia nie ma poda.
	ConditionAdmitted = "Admitted"
	// ConditionPodReady to gotowość poda komórki w Kubernetes: kontenery wystartowały i przeszły
	// swoje sondy. Nie mówi, że komórka przyjmuje wywołania.
	ConditionPodReady = "PodReady"
	// ConditionPodScheduled mówi, czy pod komórki jest umieszczony na węźle i jeszcze działa
	// (nie skończył się ani nie odchodzi). Provider liczy z niego umieszczone pody najmu i nie
	// czyta podów sam.
	ConditionPodScheduled = "PodScheduled"
	// ConditionAuraCellNotReady jest True, gdy kontener aura-cell poda komórki wystartował (sonda
	// startu), a nie przechodzi sondy gotowości: strażnik nie ma klucza stanu, nie żyje, nie
	// powiedział swojego stanu albo jest innego najmu. Który to przypadek, mówi `/info` komórki;
	// status poda go nie niesie. Komunikat warunku podaje UID poda. Provider nie liczy takiej
	// komórki jako złej przy sprawdzaniu najmu (nadawca stanu dostarcza klucz, K17 S7.3).
	ConditionAuraCellNotReady = "AuraCellNotReady"
)

// CellStatus to stan komórki.
type CellStatus struct {
	// ObservedGeneration to generacja spec, którą widział operator.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions to warunki Admitted, PodReady i PodScheduled.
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

// Cell to komórka najmu: jeden pod jednej usługi najmu w klasie, na węzłach puli klasy (FW-232,
// FW-239).
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=cells,singular=cell,scope=Namespaced
// +kubebuilder:printcolumn:name="Class",type=string,JSONPath=`.spec.class`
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
