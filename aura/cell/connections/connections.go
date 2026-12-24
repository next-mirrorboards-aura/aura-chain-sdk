// Package connections holds the list of the connections of a service: whom its program may call and
// with which methods (FW-182, AF-Q330). The list is in the envelope of the cell as Variable, so the
// hash of the configuration that binds the service covers it, and a person approves it in x deploy.
// The provider opens the network only to the services it names. The one form of the list and its
// rules are aura_chain_sdk::cell::connections in Rust; both read testdata/cell/connections.json from
// an independent generator.
//
// A service without connections has no Variable at all and no connector (AF-Q335), so an empty list is
// refused: the variable is there exactly when the connector is.
package connections

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// Variable is the variable of the envelope that holds the list; a service without connections has none.
const Variable = "AURA_CONNECTOR_LIST"

const (
	// MostConnections bounds the connections of a service.
	MostConnections = 32
	// MostMethods bounds the methods of one connection.
	MostMethods = 64
	// MostBytes bounds the list.
	MostBytes = 16 * 1024
	// MostMethodBytes bounds the path of a method.
	MostMethodBytes = 256

	mostLabelBytes = 32
	minNameBytes   = 3
)

// Connection is one connection, with its fields in the order of the list.
type Connection struct {
	// Methods are full paths, such as /aura.xs3.v1.Bucket/GetObject.
	Methods []string `json:"methods"`
	// Name is the name the program calls the connection by.
	Name string `json:"name"`
	// Resource is the number of the resource the connection is about, nil for the whole service.
	Resource *uint64 `json:"resource,omitempty"`
	// Service is the number of the identity of the called service.
	Service uint64 `json:"service"`
	// Target is the full name of the called service; the signature of a call covers it.
	Target string `json:"target"`
}

var (
	// ErrShape is a text that is not JSON of the shape of the list.
	ErrShape = errors.New("the list of connections is not JSON of its shape")
	// ErrForm is a list that is not written in its one form.
	ErrForm = errors.New("the list of connections is not written in its one form")
	// ErrRules is a list that breaks a rule of its connections.
	ErrRules = errors.New("the list of connections breaks a rule")
)

var (
	label  = regexp.MustCompile(`^[a-z](?:-?[a-z0-9])*$`)
	method = regexp.MustCompile(`^/[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+/[A-Za-z_][A-Za-z0-9_]*$`)
)

// Decode returns the connections of the value of Variable; it takes only the one form of the list.
func Decode(text string) ([]Connection, error) {
	if len(text) > MostBytes {
		return nil, fmt.Errorf("%w: it has %d bytes, more than %d", ErrRules, len(text), MostBytes)
	}

	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	var list []Connection
	if err := decoder.Decode(&list); err != nil {
		return nil, ErrShape
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrShape
	}
	if list == nil {
		return nil, ErrShape
	}
	if err := check(list); err != nil {
		return nil, err
	}

	var form bytes.Buffer
	encoder := json.NewEncoder(&form)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(list); err != nil {
		return nil, ErrShape
	}
	if strings.TrimSuffix(form.String(), "\n") != text {
		return nil, ErrForm
	}

	return list, nil
}

// Services returns the numbers of the services of list, each once, in order.
func Services(list []Connection) []uint64 {
	services := make([]uint64, 0, len(list))
	for _, connection := range list {
		services = append(services, connection.Service)
	}
	slices.Sort(services)

	return slices.Compact(services)
}

func check(list []Connection) error {
	if len(list) == 0 {
		return fmt.Errorf("%w: it is empty, and a service without connections has no %s", ErrRules, Variable)
	}
	if len(list) > MostConnections {
		return fmt.Errorf("%w: it has %d connections, more than %d", ErrRules, len(list), MostConnections)
	}
	for index, connection := range list {
		if why := connection.breaks(); why != "" {
			return fmt.Errorf("%w: connection %q: %s", ErrRules, connection.Name, why)
		}
		if index > 0 && list[index-1].Name >= connection.Name {
			return fmt.Errorf("%w: connection %q: the names must be different and in order", ErrRules, connection.Name)
		}
	}

	return nil
}

// breaks says which rule the connection breaks, or nothing.
func (connection Connection) breaks() string {
	switch {
	case !isLabel(connection.Name):
		return "its name is not a label"
	case !isName(connection.Target):
		return "its target is not the full name of an identity"
	case connection.Service == 0:
		return "its service has no number"
	case connection.Resource != nil && *connection.Resource == 0:
		return "its resource has no number"
	case len(connection.Methods) == 0 || len(connection.Methods) > MostMethods:
		return "it must name from 1 to 64 methods"
	}
	for index, path := range connection.Methods {
		if len(path) > MostMethodBytes || !method.MatchString(path) {
			return "a method is not a path /package.Service/Method"
		}
		if index > 0 && connection.Methods[index-1] >= path {
			return "its methods must be different and in order"
		}
	}

	return ""
}

func isLabel(text string) bool {
	return len(text) <= mostLabelBytes && label.MatchString(text)
}

// isName says whether text is the full name of an identity (FW-101).
func isName(text string) bool {
	owner, rest, nested := strings.Cut(text, "/")

	return len(owner) >= minNameBytes && isLabel(owner) && (!nested || isLabel(rest))
}
