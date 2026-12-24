package saml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrXMLForbiddenDoctype is returned when an inbound SAML payload contains
// a <!DOCTYPE ... > declaration. SAML 2.0 documents MUST NOT carry one
// (saml-core §1.3.1); allowing them is the foothold for XXE and billion-
// laughs entity-expansion attacks.
var ErrXMLForbiddenDoctype = errors.New("saml xml: DOCTYPE declarations are forbidden")

// maxSAMLRequestXML bounds a decoded SAMLRequest. These endpoints are open to
// anyone, so the bound is set by what real messages need and not by what the
// server could hold: a request is about 1 KB, a signed one with its certificate
// 3-6 KB, and one carrying a chain of RSA-4096 certificates still under 20 KB.
// crewjam's own limit, 10 MB, guards only its later re-parse.
const maxSAMLRequestXML = 64 << 10

var errSAMLRequestTooLarge = errors.New("SAMLRequest too large")

// decodeSAMLBase64 accepts the base64 alphabets SPs are known to send, padded
// or not, and refuses a message over maxSAMLRequestXML.
func decodeSAMLBase64(encoded string) ([]byte, error) {
	if len(encoded) > 2*maxSAMLRequestXML { // base64 is 4/3, plus line breaks
		return nil, errSAMLRequestTooLarge
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		decoded, err := enc.DecodeString(encoded)
		if err != nil {
			continue
		}
		if len(decoded) > maxSAMLRequestXML {
			return nil, errSAMLRequestTooLarge
		}
		return decoded, nil
	}
	return nil, errors.New("SAMLRequest is not base64")
}

// decodeSAMLRequest undoes the transport encoding of a SAMLRequest and returns
// its XML. The HTTP-Redirect binding deflates (saml-bindings §3.4.4.1) and
// HTTP-POST does not (§3.5.4); a payload that does not inflate is taken as XML.
//
// Neither step produces more than maxSAMLRequestXML: a small payload can inflate
// to gigabytes, so the stream is cut off rather than measured afterwards.
func decodeSAMLRequest(encoded string) ([]byte, error) {
	decoded, err := decodeSAMLBase64(encoded)
	if err != nil {
		return nil, err
	}
	inflated, ierr := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(decoded)), maxSAMLRequestXML+1))
	if len(inflated) > maxSAMLRequestXML {
		return nil, errSAMLRequestTooLarge
	}
	if ierr == nil && len(inflated) > 0 {
		return inflated, nil
	}
	return decoded, nil
}

// samlRequestHead is what MXID reads from an AuthnRequest or LogoutRequest.
// Each field is empty when the message lacks it. The last three are read from a
// LogoutRequest only (see checkCurrent), and unparsed: a malformed time is no
// reason to refuse the message.
type samlRequestHead struct {
	ID     string `xml:"ID,attr"`
	Issuer string `xml:"Issuer"`

	IssueInstant string `xml:"IssueInstant,attr"`
	NotOnOrAfter string `xml:"NotOnOrAfter,attr"`
	Destination  string `xml:"Destination,attr"`
}

func parseSAMLRequestHead(xmlBytes []byte) (samlRequestHead, error) {
	var head samlRequestHead
	if err := safeXMLDecode(xmlBytes, &head); err != nil {
		return samlRequestHead{}, err
	}
	head.Issuer = strings.TrimSpace(head.Issuer)
	return head, nil
}

// parseLogoutRequestHead is parseSAMLRequestHead for a message that must be a
// LogoutRequest. Every path to a sign-out goes through it, with the bytes that
// were verified: an SP signs other messages with the same key, and one of those
// is not a wish to sign the user out.
//
// Errors carry no text from the message, as they are logged.
func parseLogoutRequestHead(xmlBytes []byte) (samlRequestHead, error) {
	var root struct{ XMLName xml.Name }
	if err := safeXMLDecode(xmlBytes, &root); err != nil {
		return samlRequestHead{}, errors.New("LogoutRequest is not usable XML")
	}
	if root.XMLName != (xml.Name{Space: samlProtocolNS, Local: "LogoutRequest"}) {
		return samlRequestHead{}, errors.New("message is not a LogoutRequest")
	}
	head, err := parseSAMLRequestHead(xmlBytes)
	if err != nil {
		return samlRequestHead{}, errors.New("LogoutRequest is not usable XML")
	}
	return head, nil
}

// safeXMLDecode is the single XML entry point for inbound SAML payloads.
//
// Defenses layered here:
//   - Strict tokenizer: rejects malformed XML rather than silently
//     skipping (Go default).
//   - Pre-scan rejects any <!DOCTYPE: the cheapest XXE / billion-laughs
//     mitigation. Go's encoding/xml refuses to resolve external entities
//     out of the box, but a DOCTYPE with internal entities can still
//     trigger O(2^n) expansion through nested <!ENTITY ... > references.
//   - Empty Entity map: defense in depth against the same expansion
//     attack — even if the DOCTYPE check were bypassed, undefined
//     entities make the parser error rather than expand.
//   - CharsetReader=nil: refuse anything not utf-8, preventing
//     charset-smuggling tricks.
//
// Use this everywhere xml.Unmarshal would have been used on attacker-
// controlled bytes. Trusted bytes (e.g. our own metadata we just
// generated) do not need it.
func safeXMLDecode(payload []byte, dst any) error {
	if containsDoctype(payload) {
		return ErrXMLForbiddenDoctype
	}
	dec := xml.NewDecoder(bytes.NewReader(payload))
	dec.Strict = true
	dec.Entity = map[string]string{}
	dec.CharsetReader = nil
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("saml xml: %w", err)
	}
	return nil
}

// containsDoctype performs a quick case-insensitive scan rather than a
// real tokenize. It covers the whole payload: the prologue a DOCTYPE sits in may
// be padded to any length. Callers bound the payload. We accept a few false positives (e.g. the string DOCTYPE
// appearing inside a base64-encoded blob nested in the XML) — the
// inbound shape is small attacker-controlled XML, not arbitrary data.
func containsDoctype(payload []byte) bool {
	return strings.Contains(strings.ToLower(string(payload)), "<!doctype")
}
