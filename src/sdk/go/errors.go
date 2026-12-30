package appmesh

import "fmt"

// APIError is returned for non-2xx server responses.
// Use errors.As to access its StatusCode and Message.
type APIError struct {
	StatusCode int    // HTTP status code from the server response
	Message    string // response body
	Op         string // operation description, e.g. "delete app"

	text string // pre-formatted message; format is compatibility-frozen, do not change
}

// Error returns the pre-formatted message for this API error.
func (e *APIError) Error() string {
	return e.text
}

func newAPIError(op string, statusCode int, body string) *APIError {
	return &APIError{
		StatusCode: statusCode,
		Message:    body,
		Op:         op,
		text:       fmt.Sprintf("%s failed with status %d: %s", op, statusCode, body),
	}
}

func newAPIErrorText(op string, statusCode int, body string, text string) *APIError {
	return &APIError{StatusCode: statusCode, Message: body, Op: op, text: text}
}
