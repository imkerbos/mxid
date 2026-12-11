package resourceserver

import "github.com/imkerbos/mxid/pkg/errcode"

// Generic codes only: the SPA shows the server message for these, and none of
// these refusals has a localized sentence of its own.
var (
	codeNotFound = errcode.Code{HTTP: 404, Num: errcode.NumNotFound}
	codeInvalid  = errcode.Code{HTTP: 400, Num: errcode.NumInvalidInput}
	codeConflict = errcode.Code{HTTP: 409, Num: errcode.NumConflict}
)

func init() {
	errcode.Bind(ErrNotFound, codeNotFound)
	errcode.Bind(ErrInvalidIdentifier, codeInvalid)
	errcode.Bind(ErrInvalidName, codeInvalid)
	errcode.Bind(ErrUnknownInAllowlist, codeInvalid)
	errcode.Bind(ErrIdentifierTaken, codeConflict)
	errcode.Bind(ErrCollidesWithClient, codeConflict)
	errcode.Bind(ErrInUse, codeConflict)
	errcode.Bind(ErrInvalidScope, codeInvalid)
	errcode.Bind(ErrScopeTaken, codeConflict)
}
