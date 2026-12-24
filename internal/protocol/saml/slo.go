package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/beevik/etree"
	crewjam "github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

// rsaSHA256SigAlg is the HTTP-Redirect binding SigAlg URI for RSA-SHA256.
const rsaSHA256SigAlg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"

// sha256DigestAlg is the only digest accepted in an enveloped XML signature.
const sha256DigestAlg = "http://www.w3.org/2001/04/xmlenc#sha256"

const samlProtocolNS = "urn:oasis:names:tc:SAML:2.0:protocol"

// randomHex returns n random bytes as a hex string, for SAML message IDs.
func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// redirectParams are the query parameters of a signed redirect-binding message.
var redirectParams = []string{"SAMLRequest", "RelayState", "SigAlg", "Signature"}

// parseRawRedirectParam returns the raw, still-percent-encoded value of key from
// a redirect-binding query string, preserving the exact bytes the SP signed.
// url.ParseQuery would percent-decode (and reorder) the value, breaking the
// byte-for-byte signature recomputation, so we scan the raw pairs instead.
//
// It matches on the DECODED parameter name, as every reader of the query does,
// and a name carried more than once is an error, never "absent": which copy
// counts is the ambiguity an attacker would use, and a copy left out of the
// signed string is one nobody authenticated.
func parseRawRedirectParam(rawQuery, key string) (value string, found bool, err error) {
	seen := false
	for _, pair := range strings.Split(rawQuery, "&") {
		rawName, v, hasValue := strings.Cut(pair, "=")
		name, uerr := url.QueryUnescape(rawName)
		if uerr != nil || name != key {
			continue
		}
		if seen {
			return "", false, fmt.Errorf("repeated %s", key)
		}
		seen, value, found = true, v, hasValue
	}
	return value, found, nil
}

// rsaPublicKeyFromCertPEM parses a PEM X.509 certificate and returns its RSA
// public key.
func rsaPublicKeyFromCertPEM(certPEM string) (*rsa.PublicKey, error) {
	der, err := pemCertBytes(certPEM)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse SP cert: %w", err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("SP cert public key is not RSA")
	}
	return pub, nil
}

// verifiedRedirect holds the decoded values a redirect-binding signature was
// checked over. relayState is empty when none was sent.
type verifiedRedirect struct {
	samlRequest string
	relayState  string
	// query is the signed string and its signature, as sent: verifying it again
	// gives the same result.
	query string
}

// verifyRedirectSignature authenticates an incoming HTTP-Redirect binding SAML
// message (an SP-initiated LogoutRequest) against the SP's configured signing
// certificate. Per SAML bindings §3.4.4.1 the SP signs the octet string
// {SAMLRequest, RelayState?, SigAlg} in that canonical order using the exact
// percent-encoding it transmitted, so the signed string is reconstructed from
// the raw query pairs (not url.ParseQuery, which would decode/reorder them).
// Only RSA-SHA256 is accepted — the single SigAlg this IdP advertises and signs.
//
// The caller must act on the returned values and not read the query again.
func verifyRedirectSignature(rawQuery, certPEM string) (verifiedRedirect, error) {
	raw := map[string]string{} // absent parameters have no entry
	for _, key := range redirectParams {
		v, ok, err := parseRawRedirectParam(rawQuery, key)
		if err != nil {
			return verifiedRedirect{}, err
		}
		if ok {
			raw[key] = v
		} else if key != "RelayState" {
			return verifiedRedirect{}, fmt.Errorf("missing %s", key)
		}
	}
	decoded := map[string]string{}
	for key, v := range raw {
		d, err := url.QueryUnescape(v)
		if err != nil {
			return verifiedRedirect{}, fmt.Errorf("%s is not percent-encoded", key)
		}
		decoded[key] = d
	}

	sig, err := base64.StdEncoding.DecodeString(decoded["Signature"])
	if err != nil {
		return verifiedRedirect{}, fmt.Errorf("base64 Signature: %w", err)
	}
	if decoded["SigAlg"] != rsaSHA256SigAlg {
		// The value is the sender's and unbounded; this error is logged.
		return verifiedRedirect{}, fmt.Errorf("unsupported SigAlg")
	}

	// Canonical signed order: SAMLRequest, RelayState (if sent), SigAlg.
	signed := "SAMLRequest=" + raw["SAMLRequest"]
	if rs, ok := raw["RelayState"]; ok {
		signed += "&RelayState=" + rs
	}
	signed += "&SigAlg=" + raw["SigAlg"]

	pub, err := rsaPublicKeyFromCertPEM(certPEM)
	if err != nil {
		return verifiedRedirect{}, err
	}
	sum := sha256.Sum256([]byte(signed))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return verifiedRedirect{}, err
	}
	return verifiedRedirect{
		samlRequest: decoded["SAMLRequest"],
		relayState:  decoded["RelayState"],
		query:       signed + "&Signature=" + raw["Signature"],
	}, nil
}

const (
	// maxLogoutRequestAge is how long after it was issued a signed LogoutRequest
	// may still act by itself, whatever lifetime it gives itself.
	maxLogoutRequestAge = 5 * time.Minute
	// maxLogoutClockSkew is how far the SP's clock may be ahead or behind.
	maxLogoutClockSkew = 2 * time.Minute
)

// checkCurrent reports why a verified LogoutRequest is not a wish of the SP for
// this endpoint at this moment, or nil. Anything missing or unreadable counts
// against it, except Destination, which is only compared when present, as for an
// AuthnRequest.
//
// Errors carry no text from the message, as they are logged.
func (r samlRequestHead) checkCurrent(now time.Time, sloURL string) error {
	expires, err := time.Parse(time.RFC3339, r.NotOnOrAfter)
	if err != nil {
		return errors.New("NotOnOrAfter missing or unreadable")
	}
	issued, err := time.Parse(time.RFC3339, r.IssueInstant)
	if err != nil {
		return errors.New("IssueInstant missing or unreadable")
	}
	switch {
	case !now.Before(expires.Add(maxLogoutClockSkew)):
		return errors.New("NotOnOrAfter has passed")
	case now.Sub(issued) > maxLogoutRequestAge:
		return errors.New("IssueInstant is too long ago")
	case issued.Sub(now) > maxLogoutClockSkew:
		return errors.New("IssueInstant is in the future")
	case r.Destination != "" && r.Destination != sloURL:
		return errors.New("Destination is not this endpoint")
	}
	return nil
}

// verifyPostSignature authenticates an HTTP-POST binding LogoutRequest by its
// enveloped XML signature against the SP's registered certificate. The returned
// fields are read from the very bytes that were digested, so nothing outside the
// signature can reach the handler. The caller must act on them and not on what
// was posted.
//
// Errors are logged, so none carries text from the message.
func verifyPostSignature(encoded, certPEM string) (samlRequestHead, error) {
	raw, err := decodeSAMLBase64(encoded)
	if err != nil {
		return samlRequestHead{}, err
	}
	if containsDoctype(raw) {
		return samlRequestHead{}, ErrXMLForbiddenDoctype
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil || doc.Root() == nil {
		return samlRequestHead{}, errors.New("LogoutRequest is not well-formed XML")
	}
	root := doc.Root()
	if err := checkEnvelopedSignature(root); err != nil {
		return samlRequestHead{}, err
	}

	der, err := pemCertBytes(certPEM)
	if err != nil {
		return samlRequestHead{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return samlRequestHead{}, fmt.Errorf("parse SP cert: %w", err)
	}
	// dsig enforces this too; checked here so the log says what to fix.
	if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return samlRequestHead{}, errors.New("SP cert is outside its validity period")
	}

	signed, err := dsig.NewDefaultValidationContext(
		&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}}).Validate(root)
	if err != nil {
		return samlRequestHead{}, errors.New("XML signature does not verify against the SP cert")
	}
	out := etree.NewDocument()
	out.SetRoot(signed.Copy())
	xmlBytes, err := out.WriteToBytes()
	if err != nil {
		return samlRequestHead{}, errors.New("serialize the signed LogoutRequest")
	}
	return parseLogoutRequestHead(xmlBytes)
}

// checkEnvelopedSignature admits only the one signature shape SAML allows
// (saml-core §5.4): a single Signature, directly under root, with a single
// reference to root's own ID. dsig alone would search the whole tree for a
// signature and accept SHA-1. Names are matched in any namespace, which can
// only refuse more. The Signature's KeyInfo is dropped: the key is the
// registered certificate, whatever the message says.
func checkEnvelopedSignature(root *etree.Element) error {
	sigs := root.FindElements(".//Signature")
	if len(sigs) == 0 {
		return errors.New("LogoutRequest is not signed")
	}
	if len(sigs) != 1 || sigs[0].Parent() != root {
		return errors.New("unexpected signature placement")
	}
	sig := sigs[0]
	for _, keyInfo := range sig.SelectElements("KeyInfo") {
		sig.RemoveChild(keyInfo)
	}

	id, ok := soleAttr(root, "ID")
	if !ok || id == "" {
		return errors.New("LogoutRequest has no ID")
	}
	for _, want := range []struct{ tag, attr, value string }{
		{"Reference", "URI", "#" + id},
		{"SignatureMethod", "Algorithm", rsaSHA256SigAlg},
		{"DigestMethod", "Algorithm", sha256DigestAlg},
		{"CanonicalizationMethod", "Algorithm", dsig.CanonicalXML10ExclusiveAlgorithmId.String()},
	} {
		els := sig.FindElements(".//" + want.tag)
		if len(els) != 1 {
			return fmt.Errorf("signature must have exactly one %s", want.tag)
		}
		if v, ok := soleAttr(els[0], want.attr); !ok || v != want.value {
			return fmt.Errorf("unsupported signature %s", want.tag)
		}
	}
	var enveloped, excC14N int
	for _, tr := range sig.FindElements(".//Transform") {
		alg, _ := soleAttr(tr, "Algorithm")
		switch dsig.AlgorithmID(alg) {
		case dsig.EnvelopedSignatureAltorithmId:
			enveloped++
		case dsig.CanonicalXML10ExclusiveAlgorithmId:
			excC14N++
		default:
			return errors.New("unsupported signature Transform")
		}
	}
	if enveloped != 1 || excC14N != 1 {
		return errors.New("unsupported signature Transforms")
	}
	return nil
}

// soleAttr returns the attribute named key. The rule for a repeated name, under
// whatever prefixes, is to refuse the element: parsers disagree on which one
// counts, so the one checked here may not be the one read later. A namespace
// declaration for a prefix called key counts as well.
func soleAttr(el *etree.Element, key string) (string, bool) {
	var value string
	n := 0
	for _, a := range el.Attr {
		if a.Key == key {
			value = a.Value
			n++
		}
	}
	return value, n == 1
}

// buildLogoutResponseRedirect assembles a SAML LogoutResponse for an SP-initiated
// SLO and returns the SP SLS URL carrying the HTTP-Redirect binding query
// (SAMLResponse + RelayState + SigAlg + Signature).
//
// crewjam/saml has no IdP-side SLO helper (it only models the SP side), so we
// build the LogoutResponse from its schema type by hand. Per the redirect
// binding (SAML bindings §3.4.4.1) the signature covers the URL-encoded query
// octet string — NOT an enveloped XML signature — so the response XML itself is
// sent unsigned/deflated and the RSA-SHA256 signature is appended as a query
// param. This is why no goxmldsig is needed here.
func buildLogoutResponseRedirect(destination, issuer, inResponseTo, relayState string, key *rsa.PrivateKey) (string, error) {
	resp := crewjam.LogoutResponse{
		ID:           fmt.Sprintf("id-%s", randomHex(20)),
		InResponseTo: inResponseTo,
		Version:      "2.0",
		IssueInstant: time.Now().UTC(),
		Destination:  destination,
		Issuer: &crewjam.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  issuer,
		},
		Status: crewjam.Status{
			StatusCode: crewjam.StatusCode{Value: crewjam.StatusSuccess},
		},
	}

	doc := etree.NewDocument()
	doc.SetRoot(resp.Element())
	xmlBytes, err := doc.WriteToBytes()
	if err != nil {
		return "", fmt.Errorf("marshal LogoutResponse: %w", err)
	}

	q, err := signRedirectQuery("SAMLResponse", xmlBytes, relayState, key)
	if err != nil {
		return "", err
	}

	sep := "?"
	if strings.Contains(destination, "?") {
		sep = "&"
	}
	return destination + sep + q, nil
}

// deflateBase64 applies the HTTP-Redirect binding payload encoding: raw DEFLATE
// (no zlib header) followed by standard base64. Shared by the LogoutResponse and
// LogoutRequest redirect builders.
func deflateBase64(xmlBytes []byte) (string, error) {
	var deflated bytes.Buffer
	fw, _ := flate.NewWriter(&deflated, flate.DefaultCompression)
	if _, err := fw.Write(xmlBytes); err != nil {
		return "", err
	}
	if err := fw.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(deflated.Bytes()), nil
}

// signRedirectQuery builds the signed HTTP-Redirect binding query string for a
// SAML message. paramName is "SAMLResponse" (IdP answering an SP) or
// "SAMLRequest" (IdP-initiated LogoutRequest). Per SAML bindings §3.4.4.1 the
// RSA-SHA256 signature covers the URL-encoded octet string {paramName,
// RelayState?, SigAlg} in that exact order — NOT an enveloped XML signature — so
// the SP can recompute it byte-for-byte. The returned query already includes the
// trailing Signature param.
func signRedirectQuery(paramName string, xmlBytes []byte, relayState string, key *rsa.PrivateKey) (string, error) {
	encoded, err := deflateBase64(xmlBytes)
	if err != nil {
		return "", err
	}

	q := paramName + "=" + url.QueryEscape(encoded)
	if relayState != "" {
		q += "&RelayState=" + url.QueryEscape(relayState)
	}
	q += "&SigAlg=" + url.QueryEscape(rsaSHA256SigAlg)

	sum := sha256.Sum256([]byte(q))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", fmt.Errorf("sign %s: %w", paramName, err)
	}
	q += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
	return q, nil
}

// buildLogoutRequestRedirect assembles an IdP-initiated SAML LogoutRequest and
// returns the SP SLO URL carrying the HTTP-Redirect binding query (SAMLRequest +
// SigAlg + Signature). It addresses one specific SP session via NameID +
// SessionIndex (captured at SSO time and stored in the SessionIndexStore).
//
// crewjam/saml models only the SP side of SLO, so — as with the LogoutResponse
// builder above — the LogoutRequest XML is hand-built from its schema type and
// signed via the redirect-binding query signature rather than an enveloped XML
// signature.
func buildLogoutRequestRedirect(destination, issuer, nameID, nameIDFormat, sessionIndex string, key *rsa.PrivateKey) (string, error) {
	if nameIDFormat == "" {
		nameIDFormat = NameIDEmail
	}
	req := crewjam.LogoutRequest{
		ID:           fmt.Sprintf("id-%s", randomHex(20)),
		Version:      "2.0",
		IssueInstant: time.Now().UTC(),
		Destination:  destination,
		Issuer: &crewjam.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  issuer,
		},
		NameID: &crewjam.NameID{
			Format: nameIDFormat,
			Value:  nameID,
		},
		SessionIndex: &crewjam.SessionIndex{Value: sessionIndex},
	}

	doc := etree.NewDocument()
	doc.SetRoot(req.Element())
	xmlBytes, err := doc.WriteToBytes()
	if err != nil {
		return "", fmt.Errorf("marshal LogoutRequest: %w", err)
	}

	q, err := signRedirectQuery("SAMLRequest", xmlBytes, "", key)
	if err != nil {
		return "", err
	}

	sep := "?"
	if strings.Contains(destination, "?") {
		sep = "&"
	}
	return destination + sep + q, nil
}
