package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Kontener aura-cell, który operator dokłada podowi komórki poufnej, ponad jej klasą (AF-Q219,
// AF-Q225): provider znajduje go po nazwie i pyta o raport atestacji na porcie.
const (
	// CellName to nazwa kontenera aura-cell; kontener najemcy jej nie nosi.
	CellName = "aura-cell"
	// CellPort to port, na którym aura-cell podaje raporty (stała PORT kratki aura-cell).
	CellPort int32 = 8790
	// ProbePort to port sond kubeleta aura-cell na adresie poda (stała PROBE_PORT aura-cell), wiązany
	// dual-stack na [::] przez nadzorcę aura-cell: na nim aura-cell odpowiada zwykłym HTTP/1.1 na
	// sondy startu i gotowości (CellStartupProbe, CellReadinessProbe). Kontener najemcy go nie
	// deklaruje. Numer poniżej 1024 chroni port dopiero z sysctl kroku K17 S5.6
	// (ip_unprivileged_port_start); do tego czasu operator wymaga dwóch sukcesów sondy gotowości.
	ProbePort int32 = 792
	// CellBinary to binarka aura-cell w jej obrazie.
	CellBinary = "/usr/local/bin/aura-cell"
	// CellLinkVolume i CellLinkPath to wolumen z gniazdem, przez które aura-cell podaje strażnikowi
	// port strażnika i klucz stanu, i jego ścieżka w obu kontenerach (stała CELL_SOCKET aura-cell).
	// aura-cell montuje go z zapisem, strażnik tylko do odczytu, a kontener najemcy nigdy.
	CellLinkVolume       = "aura-cell-link"
	CellLinkPath         = "/run/aura-cell"
	CellLinkSize   int64 = 1 << 20
)

// Ścieżki HTTP sond kubeleta aura-cell na ProbePort. Na ProbeStartedPath aura-cell odpowiada 200,
// gdy jego serwer przyjmuje TLS na porcie komórki, a polityka sieci poda już działa: pod nie
// dochodzi ani do serwera nazw, ani do API klastra, ani do kubeleta swojego węzła. Na strażnika nie czeka, bo kubelet uruchamia go dopiero po tej
// sondzie, więc żaden kontener po aura-cell nie startuje w otwartej sieci. Na ProbeGuardedPath odpowiada 200, gdy ma łącze ze strażnikiem, a 503
// w przeciwnym razie. Na ProbeReadyPath odpowiada 200 `ok`, gdy do tego strażnik ma klucz stanu
// i powiedział swój stan, a 503 ze zdaniem, na którym kroku stanął.
const (
	ProbeStartedPath = "/started"
	ProbeGuardedPath = "/guarded"
	ProbeReadyPath   = "/ready"
)

// CellStartupProbe to sonda startu aura-cell: GET ProbeStartedPath na liczbowym ProbePort, HTTP,
// bez hosta i nagłówków, co sekundę, z limitem 2 s i progiem 60 porażek. Kontener strażnika startuje
// dopiero po niej. Kubelet wymaga progu sukcesu 1 dla sondy startu. Operator daje ją
// aura-cell, a polityka podów Kata przypina dokładnie ten kształt. Każde wywołanie zwraca nową
// wartość.
func CellStartupProbe() *corev1.Probe {
	return cellProbe(ProbeStartedPath, 1, 60, 1)
}

// GuardStartupProbe to sonda startu kontenera strażnika: GET ProbeGuardedPath na ProbePort, na
// którym odpowiada aura-cell, w kształcie CellStartupProbe. Kontener najemcy startuje dopiero po
// niej, a sonda nie czeka na klucz stanu strażnika: komórka, która czeka na nadawcę sekretów, żyje
// dowolnie długo. Każde wywołanie zwraca nową wartość.
func GuardStartupProbe() *corev1.Probe {
	return cellProbe(ProbeGuardedPath, 1, 60, 1)
}

// CellReadinessProbe to sonda gotowości aura-cell: GET ProbeReadyPath na liczbowym ProbePort, HTTP,
// bez hosta i nagłówków, co 2 s, z limitem 2 s, progiem 2 porażek i progiem 2 sukcesów. Dwa
// sukcesy w odstępie okresu dają kubeletowi czas, by zobaczył restart kontenera aura-cell, zanim
// uzna go za gotowy. Każde wywołanie zwraca nową wartość.
func CellReadinessProbe() *corev1.Probe {
	return cellProbe(ProbeReadyPath, 2, 2, 2)
}

// cellProbe to sonda HTTP aura-cell na ProbePort z limitem 2 s.
func cellProbe(path string, period, failures, successes int32) *corev1.Probe {
	return &corev1.Probe{
		ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{
			Path:   path,
			Port:   intstr.FromInt32(ProbePort),
			Scheme: corev1.URISchemeHTTP,
		}},
		TimeoutSeconds:   2,
		PeriodSeconds:    period,
		SuccessThreshold: successes,
		FailureThreshold: failures,
	}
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
	// +kubebuilder:validation:MaxItems=24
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
