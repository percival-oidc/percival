package middlewares

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRecoveryMiddleware(t *testing.T) {
	tests := []struct {
		handler        http.HandlerFunc
		name           string
		expectedStatus int
	}{
		{
			name:           "recovers from panic and returns 500",
			handler:        func(http.ResponseWriter, *http.Request) { panic("test panic") },
			expectedStatus: http.StatusInternalServerError,
		},
		{
			name:           "normal handler passes through",
			handler:        func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) },
			expectedStatus: http.StatusOK,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			RecoveryMiddleware(tt.handler).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
			if w.Code != tt.expectedStatus {
				t.Errorf("status: got %d, want %d", w.Code, tt.expectedStatus)
			}
		})
	}
}

func TestRecoveryMiddleware_RepanicsAbortHandler(t *testing.T) {
	defer func() {
		if r := recover(); r != http.ErrAbortHandler { //nolint:errorlint // compared by identity
			t.Errorf("expected http.ErrAbortHandler to be re-panicked, got %v", r)
		}
	}()
	handler := RecoveryMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
}
