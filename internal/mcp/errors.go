// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import "fmt"

// The JSON-RPC error codes the server answers with.
const (
	// CodeParseError says that the message was not JSON.
	CodeParseError = -32700
	// CodeInvalidRequest says that the message was not a request the
	// protocol allows.
	CodeInvalidRequest = -32600
	// CodeMethodNotFound says that the server does not serve the method.
	CodeMethodNotFound = -32601
	// CodeInvalidParams says that the arguments cannot be used.
	CodeInvalidParams = -32602
	// CodeInternalError says that the server failed unexpectedly.
	CodeInternalError = -32603
	// CodeToolFailed says that a tool could not do its work.
	CodeToolFailed = -32000
	// CodeRefused says that the server declined to run a tool.
	CodeRefused = -32001
	// CodeUnavailable says that the daemon could not be reached.
	CodeUnavailable = -32002
	// CodeUnauthorized says that the client is not allowed to do this.
	CodeUnauthorized = -32003
)

// The origins an error message can come from. The origin tells the operator
// reading the trail whether the wording came from the server or from the
// caller that asked.
const (
	// OriginServer means the message was written by the server.
	OriginServer = "server"
	// OriginCaller means the message carries text the caller supplied.
	OriginCaller = "caller"
)

// Error is the error the server carries through the protocol. Every failure
// the client can see is one of these, so that the code, and not the wording
// of the message, tells the client what went wrong.
type Error struct {
	// Code is the JSON-RPC error code.
	Code int
	// Message explains the failure in a sentence.
	Message string
	// Origin says whether the message was written by the server or carries
	// text the caller supplied. It is not put on the wire.
	Origin string `json:"-"`
}

// Error returns the message.
func (e *Error) Error() string {
	return fmt.Sprintf("%d: %s", e.Code, e.Message)
}

// newError builds an error with a code and a formatted message.
func newError(code int, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// parseError says that a message could not be read.
func parseError(format string, args ...any) *Error {
	return newError(CodeParseError, format, args...)
}

// invalidRequest says that a message was not a request the protocol allows.
func invalidRequest(format string, args ...any) *Error {
	return newError(CodeInvalidRequest, format, args...)
}

// methodNotFound says that the server does not serve a method.
func methodNotFound(method string) *Error {
	return newError(CodeMethodNotFound, "the server does not serve the method %q", method)
}

// invalidParams says that the arguments of a call cannot be used.
func invalidParams(format string, args ...any) *Error {
	return newError(CodeInvalidParams, format, args...)
}

// internalError says that the server failed unexpectedly.
func internalError(format string, args ...any) *Error {
	return newError(CodeInternalError, format, args...)
}

// toolFailed says that a tool could not do its work.
func toolFailed(format string, args ...any) *Error {
	return newError(CodeToolFailed, format, args...)
}

// refused says that the server declined to run a tool.
func refused(format string, args ...any) *Error {
	return newError(CodeRefused, format, args...)
}

// unavailable says that the daemon could not be reached.
func unavailable(format string, args ...any) *Error {
	return newError(CodeUnavailable, format, args...)
}

// unauthorized says that the client is not allowed to do what it asked.
func unauthorized(format string, args ...any) *Error {
	return newError(CodeUnauthorized, format, args...)
}

// asError turns any error into an *Error, so that every failure carries a
// code on the wire.
func asError(err error) *Error {
	if err == nil {
		return nil
	}
	if coded, ok := err.(*Error); ok {
		return coded
	}
	return internalError("%s", err.Error())
}
