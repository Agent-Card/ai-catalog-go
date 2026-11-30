// Copyright AI-Catalog Contributors (https://github.com/Agent-Card/ai-catalog-go)
// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

// Package identity implements the identifier rules of the AI Catalog
// did:web Publisher Profile.
package identity

import (
	"net/netip"
	"regexp"
	"strings"
)

const (
	urnAIRPrefix = "urn:air:"
	didWebPrefix = "did:web:"
)

// domain matches a lowercase ASCII DNS name; an IDN is accepted in A-label form.
var domain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// Publisher returns the {publisher} component of a
// urn:air:{publisher}:{name}[:{kind}] identifier.
func Publisher(identifier string) (string, bool) {
	rest, ok := strings.CutPrefix(identifier, urnAIRPrefix)
	if !ok {
		return "", false
	}

	publisher, _, _ := strings.Cut(rest, ":")

	return publisher, publisher != ""
}

// Name returns the {name} component of a urn:air:{publisher}:{name}[:{kind}]
// identifier, verbatim.
func Name(identifier string) (string, bool) {
	rest, ok := strings.CutPrefix(identifier, urnAIRPrefix)
	if !ok {
		return "", false
	}

	_, afterPublisher, ok := strings.Cut(rest, ":")
	if !ok {
		return "", false
	}

	name, _, _ := strings.Cut(afterPublisher, ":")

	return name, name != ""
}

// DNS length limits: 253 characters per name, 63 per label.
const (
	maxNameLen  = 253
	maxLabelLen = 63
)

// ValidPublisher reports whether publisher can be the domain of a root did:web
// DID: lowercase ASCII within the DNS length limits, with no port, IP address
// or trailing root dot.
func ValidPublisher(publisher string) bool {
	if len(publisher) > maxNameLen || !domain.MatchString(publisher) {
		return false
	}

	for label := range strings.SplitSeq(publisher, ".") {
		if len(label) > maxLabelLen {
			return false
		}
	}

	_, err := netip.ParseAddr(publisher)

	return err != nil
}

// DID returns the did:web identity an issuer must use for publisher.
func DID(publisher string) string {
	return didWebPrefix + publisher
}

// RootDIDWeb reports whether value is a root did:web DID: a lowercase ASCII
// domain with no port, path or IP address.
func RootDIDWeb(value string) bool {
	publisher, ok := strings.CutPrefix(value, didWebPrefix)

	return ok && ValidPublisher(publisher)
}
