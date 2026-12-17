package health

import (
	"encoding/json"
	"net/http"
)

type statusResponse struct {
	Status string `json:"status"`
}

func writeStatus(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(statusResponse{Status: "ok"}) //nolint:errcheck
}

func Livez(w http.ResponseWriter, _ *http.Request) {
	writeStatus(w)
}

func Readyz(w http.ResponseWriter, _ *http.Request) {
	writeStatus(w)
}
