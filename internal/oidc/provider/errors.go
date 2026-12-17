package provider

import (
	"fmt"
	"net/http"
)

// Error is an OAuth 2.0 error response (RFC 6749, section 5.2).
type Error struct {
	Code        string
	Description string
	status      int
}

// Status is the HTTP status of the response: 401 for invalid_client and 400 for the rest,
// unless another one was set.
func (e *Error) Status() int {
	switch {
	case e.status != 0:
		return e.status
	case e.Code == "invalid_client":
		return http.StatusUnauthorized
	default:
		return http.StatusBadRequest
	}
}

func newError(code, format string, args ...any) *Error {
	return &Error{Code: code, Description: fmt.Sprintf(format, args...)}
}

func ErrInvalidRequest(format string, args ...any) *Error {
	return newError("invalid_request", format, args...)
}

func ErrInvalidClient(format string, args ...any) *Error {
	return newError("invalid_client", format, args...)
}

func ErrInvalidGrant(format string, args ...any) *Error {
	return newError("invalid_grant", format, args...)
}

func ErrInvalidScope(format string, args ...any) *Error {
	return newError("invalid_scope", format, args...)
}

func ErrUnauthorizedClient(format string, args ...any) *Error {
	return newError("unauthorized_client", format, args...)
}

func ErrUnsupportedGrantType(format string, args ...any) *Error {
	return newError("unsupported_grant_type", format, args...)
}

func ErrAccessDenied(format string, args ...any) *Error {
	return newError("access_denied", format, args...)
}

func ErrUnsupportedResponseType(format string, args ...any) *Error {
	return newError("unsupported_response_type", format, args...)
}

func errServer(err error) *Error {
	return &Error{Code: "server_error", Description: err.Error(), status: http.StatusInternalServerError}
}
