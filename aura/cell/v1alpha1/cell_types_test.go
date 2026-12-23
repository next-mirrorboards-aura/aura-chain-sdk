package v1alpha1_test

import (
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

	if v1alpha1.ProbePort != 792 || v1alpha1.ProbeStartedPath != "/started" || v1alpha1.ProbeReadyPath != "/ready" {
		t.Errorf("the probe port %d, the paths %q %q", v1alpha1.ProbePort, v1alpha1.ProbeStartedPath, v1alpha1.ProbeReadyPath)
	}
}

// Each call gives a new probe: a caller that changes the one it got changes no other.
func TestEachCallGivesANewProbe(t *testing.T) {
	for name, probe := range map[string]func() *corev1.Probe{
		"startup": v1alpha1.CellStartupProbe, "readiness": v1alpha1.CellReadinessProbe,
	} {
		first := probe()
		first.HTTPGet.Path = "/other"
		first.PeriodSeconds = 9
		if second := probe(); second.HTTPGet.Path == "/other" || second.PeriodSeconds == 9 {
			t.Errorf("%s: a change of one probe reaches the next %+v", name, second)
		}
	}
}
