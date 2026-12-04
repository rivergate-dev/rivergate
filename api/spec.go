// Package api embeds the versioned public REST contract.
package api

import (
	"embed"
	"net/http"
)

//go:embed openapi.yaml
var files embed.FS

func OpenAPIHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	data, err := files.ReadFile("openapi.yaml")
	if err != nil {
		http.Error(w, "OpenAPI document unavailable", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(data)
}
