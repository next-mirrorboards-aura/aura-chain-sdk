package policyv1

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"
)

// The bounds of the format v1 of a policy, the same as those of the decoder of aura-policy (Rust).
const (
	// MaxPolicyBytes is the longest encoded policy; a longer one is not read.
	MaxPolicyBytes = 65536
	// MaxRules is the most rules of a policy.
	MaxRules = 64
	// MaxEntries is the most entries of one list of a rule.
	MaxEntries = 256
	// MaxNameBytes is the longest name of a method or an event in bytes.
	MaxNameBytes = 256
	// MaxRoleLength is the longest role.
	MaxRoleLength = 32
	// AnyoneRole is the built-in role of every caller; in a policy only the subject Anyone says it.
	AnyoneRole = "anyone"
)

// The codes of PolicyError, the same as those of aura-policy and of the vectors
// (testdata/policy/vectors.json). Go has no "memory": the decoder of Rust keeps it as a guard that
// no input within MaxPolicyBytes reaches.
const (
	CodeTooLarge     = "too_large"
	CodeMalformed    = "malformed"
	CodeUnknownField = "unknown_field"
	CodeNonCanonical = "non_canonical"
	CodeZero         = "zero"
	CodeRuleCount    = "rule_count"
	CodeEffect       = "effect"
	CodeNoSubject    = "no_subject"
	CodeEntryCount   = "entry_count"
	CodeZeroIdentity = "zero_identity"
	CodeDuplicate    = "duplicate"
	CodeRole         = "role"
	CodeMethod       = "method"
	CodeEvent        = "event"
	CodeNoAction     = "no_action"
)

// PolicyError says why a policy is not one of the format v1. It carries no content of the
// policy, which is sealed (FW-255): only the number of the rule, -1 when it is not about a rule.
type PolicyError struct {
	Code string
	Rule int
}

func (e *PolicyError) Error() string {
	if e.Rule < 0 {
		return "aura.policy.v1: " + e.Code
	}

	return fmt.Sprintf("aura.policy.v1: %s in rule %d", e.Code, e.Rule)
}

func refuse(code string) error { return &PolicyError{Code: code, Rule: -1} }

func refuseRule(code string, rule int) error { return &PolicyError{Code: code, Rule: rule} }

// CheckPolicy reads a policy from the bytes of aura.policy.v1.ActionPolicy and checks its shape
// as the decoder of aura-policy does, with the same code for every input (FW-71): first the size,
// then a walk of the wire format in the order of the bytes (unknown fields, wire types, lengths,
// UTF-8), where the first fault wins as in the one pass of the Rust decoder, then the canonical
// encoding (Marshal of what the bytes decode to is the bytes), then the rules of shape. Only after
// the walk do the bytes go to the generated Unmarshal.
func CheckPolicy(policy []byte) (*ActionPolicy, error) {
	if len(policy) > MaxPolicyBytes {
		return nil, refuse(CodeTooLarge)
	}

	w := walker{b: policy}
	if err := w.message(&policySchema, len(policy)); err != nil {
		return nil, err
	}

	var message ActionPolicy
	if err := message.Unmarshal(policy); err != nil {
		return nil, refuse(CodeMalformed)
	}
	again, err := message.Marshal()
	if err != nil || !bytes.Equal(again, policy) {
		return nil, refuse(CodeNonCanonical)
	}

	if err := checkShape(&message); err != nil {
		return nil, err
	}

	return &message, nil
}

// kind is how the walk reads a known field.
type kind uint8

const (
	kindVarint kind = iota
	kindMessage
	kindString
	// kindPackedUint64 is a repeated uint64: packed (length-delimited) or one varint.
	kindPackedUint64
)

type field struct {
	kind    kind
	message *schema
}

// schema is a message of aura.policy.v1 by the numbers of its fields.
type schema map[uint32]field

var (
	allSchema         = schema{}
	namesSchema       = schema{1: {kind: kindString}}
	identitiesSchema  = schema{1: {kind: kindPackedUint64}}
	whatSchema        = schema{1: {kind: kindVarint}, 2: {kindMessage, &allSchema}, 3: {kindMessage, &namesSchema}, 4: {kindMessage, &allSchema}, 5: {kindMessage, &namesSchema}}
	ruleSchema        = schema{1: {kind: kindVarint}, 2: {kindMessage, &identitiesSchema}, 3: {kindMessage, &identitiesSchema}, 4: {kindMessage, &namesSchema}, 5: {kindMessage, &allSchema}, 6: {kindMessage, &whatSchema}}
	policySchema      = schema{1: {kind: kindVarint}, 2: {kind: kindVarint}, 3: {kind: kindVarint}, 4: {kindMessage, &ruleSchema}}
	wireVarint        = uint64(0)
	wireLengthDelimit = uint64(2)
)

// walker reads the wire format as the decoder of aura-policy (buffa) does: one pass over the whole
// buffer, so a field of a message that runs past its end reads the bytes after it, and the end is
// checked only after the field.
type walker struct {
	b   []byte
	pos int
}

func (w *walker) varint() (uint64, error) {
	var value uint64
	for i := 0; i < 10; i++ {
		if w.pos >= len(w.b) {
			return 0, refuse(CodeMalformed)
		}
		c := w.b[w.pos]
		w.pos++
		if i < 9 {
			value |= uint64(c&0x7f) << (7 * i)
			if c < 0x80 {
				return value, nil
			}

			continue
		}
		// The tenth byte carries only the top bit of 64.
		if c > 1 {
			return 0, refuse(CodeMalformed)
		}

		return value | uint64(c)<<63, nil
	}

	return 0, refuse(CodeMalformed)
}

// length reads the length of a length-delimited field and checks that the buffer holds it.
func (w *walker) length() (int, error) {
	n, err := w.varint()
	if err != nil {
		return 0, err
	}
	if n > uint64(len(w.b)-w.pos) {
		return 0, refuse(CodeMalformed)
	}

	return int(n), nil
}

// message walks the fields of s until the position reaches end.
func (w *walker) message(s *schema, end int) error {
	for w.pos < end {
		tag, err := w.varint()
		if err != nil {
			return err
		}
		wire, number := tag&7, tag>>3
		if tag > math.MaxUint32 || wire > 5 || number == 0 {
			return refuse(CodeMalformed)
		}

		f, known := (*s)[uint32(number)]
		if !known {
			return refuse(CodeUnknownField)
		}

		switch f.kind {
		case kindVarint:
			if wire != wireVarint {
				return refuse(CodeUnknownField)
			}
			if _, err := w.varint(); err != nil {
				return err
			}
		case kindMessage:
			if wire != wireLengthDelimit {
				return refuse(CodeUnknownField)
			}
			n, err := w.length()
			if err != nil {
				return err
			}
			inner := w.pos + n
			if err := w.message(f.message, inner); err != nil {
				return err
			}
			if w.pos != inner {
				return refuse(CodeMalformed)
			}
		case kindString:
			if wire != wireLengthDelimit {
				return refuse(CodeUnknownField)
			}
			n, err := w.length()
			if err != nil {
				return err
			}
			text := w.b[w.pos : w.pos+n]
			w.pos += n
			if !utf8.Valid(text) {
				return refuse(CodeMalformed)
			}
		case kindPackedUint64:
			switch wire {
			case wireVarint:
				if _, err := w.varint(); err != nil {
					return err
				}
			case wireLengthDelimit:
				n, err := w.length()
				if err != nil {
					return err
				}
				packed := walker{b: w.b[w.pos : w.pos+n]}
				for packed.pos < len(packed.b) {
					if _, err := packed.varint(); err != nil {
						return err
					}
				}
				w.pos += n
			default:
				return refuse(CodeUnknownField)
			}
		}
	}

	return nil
}

// checkShape checks the rules of shape in the order of aura-policy.
func checkShape(policy *ActionPolicy) error {
	switch {
	case policy.Id == 0, policy.Owner == 0, policy.Version == 0:
		return refuse(CodeZero)
	case len(policy.Rules) == 0 || len(policy.Rules) > MaxRules:
		return refuse(CodeRuleCount)
	}

	for index, rule := range policy.Rules {
		if err := checkRule(index, rule); err != nil {
			return err
		}
	}

	return nil
}

func checkRule(index int, rule *Rule) error {
	if rule.Effect != Effect_EFFECT_ALLOW && rule.Effect != Effect_EFFECT_DENY {
		return refuseRule(CodeEffect, index)
	}

	switch who := rule.Who.(type) {
	case nil:
		return refuseRule(CodeNoSubject, index)
	case *Rule_Identities:
		if err := identities(index, who.Identities.GetIds()); err != nil {
			return err
		}
	case *Rule_Namespaces:
		if err := identities(index, who.Namespaces.GetIds()); err != nil {
			return err
		}
	case *Rule_Participants:
		if err := names(index, who.Participants.GetRoles(), IsRole, CodeRole); err != nil {
			return err
		}
	case *Rule_Anyone:
	}

	what := rule.GetWhat()
	called, subscribed := false, false
	switch call := what.GetCall().(type) {
	case *What_CallAll:
		called = true
	case *What_CallMethods:
		called = true
		if err := names(index, call.CallMethods.GetNames(), IsMethod, CodeMethod); err != nil {
			return err
		}
	}
	switch subscribe := what.GetSubscribe().(type) {
	case *What_SubscribeAll:
		subscribed = true
	case *What_SubscribeEvents:
		subscribed = true
		if err := names(index, subscribe.SubscribeEvents.GetNames(), IsEvent, CodeEvent); err != nil {
			return err
		}
	}
	if !what.GetWake() && !called && !subscribed {
		return refuseRule(CodeNoAction, index)
	}

	return nil
}

func entries(index, count int) error {
	if count == 0 || count > MaxEntries {
		return refuseRule(CodeEntryCount, index)
	}

	return nil
}

func identities(index int, ids []uint64) error {
	if err := entries(index, len(ids)); err != nil {
		return err
	}

	seen := make(map[uint64]struct{}, len(ids))
	for _, id := range ids {
		if id == 0 {
			return refuseRule(CodeZeroIdentity, index)
		}
		if _, twice := seen[id]; twice {
			return refuseRule(CodeDuplicate, index)
		}
		seen[id] = struct{}{}
	}

	return nil
}

func names(index int, list []string, syntax func(string) bool, code string) error {
	if err := entries(index, len(list)); err != nil {
		return err
	}

	seen := make(map[string]struct{}, len(list))
	for _, name := range list {
		if !syntax(name) {
			return refuseRule(code, index)
		}
		if _, twice := seen[name]; twice {
			return refuseRule(CodeDuplicate, index)
		}
		seen[name] = struct{}{}
	}

	return nil
}

// IsRole says whether role is a role of an object (FW-277): 1 to MaxRoleLength lowercase ASCII
// letters, digits and single hyphens, from a letter, not ending in a hyphen, and not AnyoneRole.
func IsRole(role string) bool {
	if role == "" || len(role) > MaxRoleLength || role[0] < 'a' || role[0] > 'z' {
		return false
	}
	for i := 0; i < len(role); i++ {
		c := role[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}

	return !strings.HasSuffix(role, "-") && !strings.Contains(role, "--") && role != AnyoneRole
}

// IsMethod says whether name is the full gRPC path of a method, /package.Service/Method, of at
// most MaxNameBytes bytes (FW-277).
func IsMethod(name string) bool {
	path, ok := strings.CutPrefix(name, "/")
	if !ok {
		return false
	}
	service, method, ok := strings.Cut(path, "/")

	return ok && len(name) <= MaxNameBytes && isFullName(service) && isIdentifier(method)
}

// IsEvent says whether name is the full proto name of an event, package.Event, of at most
// MaxNameBytes bytes (FW-277).
func IsEvent(name string) bool {
	return len(name) <= MaxNameBytes && isFullName(name)
}

func isFullName(name string) bool {
	parts := strings.Split(name, ".")
	for _, part := range parts {
		if !isIdentifier(part) {
			return false
		}
	}

	return len(parts) >= 2
}

func isIdentifier(part string) bool {
	if part == "" {
		return false
	}
	for i := 0; i < len(part); i++ {
		c := part[i]
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		if !letter && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}

	return true
}
