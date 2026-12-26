package guiapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPreflightAllowsDelete(t *testing.T) {
	w := httptest.NewRecorder()
	cors(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodOptions, "/api/v1/activity", nil))
	if got := w.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(got, "DELETE") {
		t.Fatalf("allowed methods = %q", got)
	}
}
