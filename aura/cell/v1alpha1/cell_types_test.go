package v1alpha1_test

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// The probes of aura-cell are HTTP GETs of the kubelet on the numeric probe port, with every field
// the API server would default set, so that a pod read back from the API server equals them.
func TestTheProbesOfAuraCellAreHTTPOnTheProbePort(t *testing.T) {
	get := func(path string) corev1.ProbeHandler {
		return corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{
			Path: path, Port: intstr.FromInt32(792), Scheme: corev1.URISchemeHTTP,
		}}
	}

	for name, c := range map[string]struct {
		got, want *corev1.Probe
	}{
		"startup": {v1alpha1.CellStartupProbe(), &corev1.Probe{
			ProbeHandler: get("/started"), TimeoutSeconds: 2, PeriodSeconds: 1, SuccessThreshold: 1, FailureThreshold: 60,
		}},
		"startup of the guard": {v1alpha1.GuardStartupProbe(), &corev1.Probe{
			ProbeHandler: get("/guarded"), TimeoutSeconds: 2, PeriodSeconds: 1, SuccessThreshold: 1, FailureThreshold: 60,
		}},
		"startup of the connector": {v1alpha1.ConnectorStartupProbe(), &corev1.Probe{
			ProbeHandler: get("/connected"), TimeoutSeconds: 2, PeriodSeconds: 1, SuccessThreshold: 1, FailureThreshold: 60,
		}},
		"readiness": {v1alpha1.CellReadinessProbe(), &corev1.Probe{
			ProbeHandler: get("/ready"), TimeoutSeconds: 2, PeriodSeconds: 2, SuccessThreshold: 2, FailureThreshold: 2,
		}},
	} {
		if !equality.Semantic.DeepEqual(c.got, c.want) {
			t.Errorf("%s: %+v %+v, want %+v %+v", name, c.got, c.got.HTTPGet, c.want, c.want.HTTPGet)
		}
		if c.got.HTTPGet.Port.Type != intstr.Int || c.got.HTTPGet.Host != "" || len(c.got.HTTPGet.HTTPHeaders) != 0 {
			t.Errorf("%s: the port %+v, the host %q, the headers %v", name, c.got.HTTPGet.Port, c.got.HTTPGet.Host, c.got.HTTPGet.HTTPHeaders)
		}
	}
}

// The two containers of a cell are the same here and in aura-cell, which checks its own constants
// against the same file.
func TestTheContainersOfACellAreThoseOfTheFile(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/cell/containers.json")
	if err != nil {
		t.Fatal(err)
	}

	type container struct {
		Name    string   `json:"name"`
		Command []string `json:"command"`
	}
	type containers struct {
		Description   string    `json:"description"`
		Cell          container `json:"cell"`
		Guard         container `json:"guard"`
		Connector     container `json:"connector"`
		GuardUser     int64     `json:"guard_user"`
		ConnectorUser int64     `json:"connector_user"`
		ProgramUser   int64     `json:"program_user"`
		LinkPath      string    `json:"link_path"`
		KeysSocket    string    `json:"connector_keys_socket"`
		Socket        string    `json:"connector_socket"`
		CellPort      int32     `json:"cell_port"`
		GuardPort     int32     `json:"guard_port"`
		ProbePort     int32     `json:"probe_port"`
		Started       string    `json:"started"`
		Guarded       string    `json:"guarded"`
		Connected     string    `json:"connected"`
		Ready         string    `json:"ready"`
	}

	var file containers
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		t.Fatal(err)
	}

	want := containers{
		Description:   file.Description,
		Cell:          container{v1alpha1.CellName, []string{v1alpha1.CellBinary}},
		Guard:         container{v1alpha1.GuardName, v1alpha1.GuardCommand()},
		Connector:     container{v1alpha1.ConnectorName, v1alpha1.ConnectorCommand()},
		GuardUser:     v1alpha1.GuardUser,
		ConnectorUser: v1alpha1.ConnectorUser,
		ProgramUser:   v1alpha1.ProgramUser,
		LinkPath:      v1alpha1.CellLinkPath,
		KeysSocket:    v1alpha1.ConnectorKeysSocket,
		Socket:        v1alpha1.ConnectorSocket,
		CellPort:      v1alpha1.CellPort,
		GuardPort:     v1alpha1.GuardPort,
		ProbePort:     v1alpha1.ProbePort,
		Started:       v1alpha1.ProbeStartedPath,
		Guarded:       v1alpha1.ProbeGuardedPath,
		Connected:     v1alpha1.ProbeConnectedPath,
		Ready:         v1alpha1.ProbeReadyPath,
	}
	if !reflect.DeepEqual(file, want) {
		t.Errorf("the file %+v, want %+v", file, want)
	}
}

// Each call gives a new probe: a caller that changes the one it got changes no other.
func TestEachCallGivesANewProbe(t *testing.T) {
	for name, probe := range map[string]func() *corev1.Probe{
		"startup": v1alpha1.CellStartupProbe, "startup of the guard": v1alpha1.GuardStartupProbe,
		"startup of the connector": v1alpha1.ConnectorStartupProbe, "readiness": v1alpha1.CellReadinessProbe,
	} {
		first := probe()
		first.HTTPGet.Path = "/other"
		first.PeriodSeconds = 9
		if second := probe(); second.HTTPGet.Path == "/other" || second.PeriodSeconds == 9 {
			t.Errorf("%s: a change of one probe reaches the next %+v", name, second)
		}
	}
}
