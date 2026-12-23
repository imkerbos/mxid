package user

import "github.com/imkerbos/mxid/pkg/errcode"

// Business codes for the user domain, declared next to the sentinels they map.
// Numeric values are the frozen API contract (unchanged from the former
// handleServiceError switch); response.MapError does the lookup.
var (
	codeUserNotFound    = errcode.Code{HTTP: 404, Num: 40401}
	codeInvalidPassword = errcode.Code{HTTP: 400, Num: 40002}
	// 40005 (NOT 40003): 40003 is the frontend's global totpCodeReused
	// localization — binding password-reuse there made it render "TOTP code
	// reused". 40005 is non-localized, so the frontend shows the real message.
	codePasswordReused     = errcode.Code{HTTP: 400, Num: 40005}
	codeWeakPassword       = errcode.Code{HTTP: 400, Num: 40004}
	codeLicenseQuota       = errcode.Code{HTTP: 402, Num: 40201}
	codeUsernameExists     = errcode.Code{HTTP: 409, Num: 40901}
	codeEmailExists        = errcode.Code{HTTP: 409, Num: 40902}
	codePhoneExists        = errcode.Code{HTTP: 409, Num: 40903}
	codeLastSuperAdmin     = errcode.Code{HTTP: 409, Num: 40904}
	codeMFAAlreadyExists   = errcode.Code{HTTP: 409, Num: 40901}
	codeMFAFactorNotFound  = errcode.Code{HTTP: 404, Num: errcode.NumNotFound}
	codePasswordAlreadySet = errcode.Code{HTTP: 409, Num: 40905}
	// One per policy rule. All still wrap ErrWeakPassword, so handlers matching
	// the umbrella keep working; errcode.Lookup returns the narrower binding.
	codePasswordTooShort    = errcode.Code{HTTP: 400, Num: errcode.NumPasswordTooShort}
	codePasswordNeedUpper   = errcode.Code{HTTP: 400, Num: errcode.NumPasswordNeedUpper}
	codePasswordNeedLower   = errcode.Code{HTTP: 400, Num: errcode.NumPasswordNeedLower}
	codePasswordNeedDigit   = errcode.Code{HTTP: 400, Num: errcode.NumPasswordNeedDigit}
	codePasswordNeedSpecial = errcode.Code{HTTP: 400, Num: errcode.NumPasswordNeedSpecial}
	// Restoring a soft-deleted identity binding can fail two ways: the
	// external account was claimed by another live binding in the meantime,
	// or the binding wasn't actually deleted.
	codeExternalIDTaken      = errcode.Code{HTTP: 409, Num: errcode.NumExternalIDTaken}
	codeIdentityAlreadyBound = errcode.Code{HTTP: 409, Num: errcode.NumIdentityAlreadyBound}
	// A deleted-account login refusal is not a resource conflict; it's a
	// straight access refusal, so 403 rather than the 409 family its
	// neighbours above use for restore-time conflicts.
	codeExternalUserDeleted = errcode.Code{HTTP: 403, Num: errcode.NumExternalUserDeleted}
	// Restoring a binding onto a soft-deleted account is a state conflict the
	// administrator can resolve (restore the account, then the binding), so it
	// joins the 409 restore-time family rather than the 403 login refusal above.
	codeIdentityOwnerDeleted = errcode.Code{HTTP: 409, Num: errcode.NumIdentityOwnerDeleted}
)

func init() {
	errcode.Bind(ErrUserNotFound, codeUserNotFound)
	errcode.Bind(ErrDetailNotFound, codeUserNotFound)
	errcode.Bind(ErrIdentityNotFound, codeUserNotFound)
	errcode.Bind(ErrInvalidPassword, codeInvalidPassword)
	errcode.Bind(ErrPasswordReused, codePasswordReused)
	errcode.Bind(ErrWeakPassword, codeWeakPassword)
	errcode.Bind(ErrPasswordTooShort, codePasswordTooShort)
	errcode.Bind(ErrPasswordNeedUpper, codePasswordNeedUpper)
	errcode.Bind(ErrPasswordNeedLower, codePasswordNeedLower)
	errcode.Bind(ErrPasswordNeedDigit, codePasswordNeedDigit)
	errcode.Bind(ErrPasswordNeedSpecial, codePasswordNeedSpecial)
	errcode.Bind(ErrLicenseQuotaExceeded, codeLicenseQuota)
	errcode.Bind(ErrUsernameExists, codeUsernameExists)
	errcode.Bind(ErrEmailExists, codeEmailExists)
	errcode.Bind(ErrPhoneExists, codePhoneExists)
	errcode.Bind(ErrLastSuperAdmin, codeLastSuperAdmin)
	errcode.Bind(ErrMFAAlreadyExists, codeMFAAlreadyExists)
	errcode.Bind(ErrMFAFactorNotFound, codeMFAFactorNotFound)
	errcode.Bind(ErrPasswordAlreadySet, codePasswordAlreadySet)
	errcode.Bind(ErrExternalIDTaken, codeExternalIDTaken)
	errcode.Bind(ErrIdentityAlreadyBound, codeIdentityAlreadyBound)
	errcode.Bind(ErrExternalUserDeleted, codeExternalUserDeleted)
	errcode.Bind(ErrIdentityOwnerDeleted, codeIdentityOwnerDeleted)
}
