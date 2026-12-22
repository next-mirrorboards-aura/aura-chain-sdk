package rest

import (
	"fmt"

	mtypes "pkg.akt.dev/go/node/market/v1"
)

const (
	DeploymentPathPrefix = "/deployment/{dseq}"
	LeasePathPrefix      = "/lease/{dseq}/{gseq}/{oseq}"
)

func VersionPath() string {
	return "version"
}

func StatusPath() string {
	return "status"
}

func ValidatePath() string {
	return "validate"
}

func LeasePath(id mtypes.LeaseID) string {
	return fmt.Sprintf("lease/%d/%d/%d", id.DSeq, id.GSeq, id.OSeq)
}

func SubmitManifestPath(dseq uint64) string {
	return fmt.Sprintf("deployment/%d/manifest", dseq)
}

func GetManifestPath(id mtypes.LeaseID) string {
	return fmt.Sprintf("%s/manifest", LeasePath(id))
}

func AttestationQuotePath(id mtypes.LeaseID) string {
	return fmt.Sprintf("%s/attestation/quote", LeasePath(id))
}

func LeaseStatusPath(id mtypes.LeaseID) string {
	return fmt.Sprintf("%s/status", LeasePath(id))
}

func LeaseShellPath(lID mtypes.LeaseID) string {
	return fmt.Sprintf("%s/shell", LeasePath(lID))
}

func LeaseEventsPath(id mtypes.LeaseID) string {
	return fmt.Sprintf("%s/kubeevents", LeasePath(id))
}

func ServiceStatusPath(id mtypes.LeaseID, service string) string {
	return fmt.Sprintf("%s/service/%s/status", LeasePath(id), service)
}

func ServiceLogsPath(id mtypes.LeaseID) string {
	return fmt.Sprintf("%s/logs", LeasePath(id))
}

// AttestationSecretsPath is the route of a package of secrets for the aura-cell of a lease
// (K17 S7.3); the service, pod and run go in the query.
func AttestationSecretsPath(id mtypes.LeaseID) string {
	return fmt.Sprintf("%s/attestation/secrets", LeasePath(id))
}

// LeaseCellsPath is the stream of the cells of a lease (cell.CellEvent) over a websocket.
func LeaseCellsPath(id mtypes.LeaseID) string {
	return fmt.Sprintf("%s/cells", LeasePath(id))
}
