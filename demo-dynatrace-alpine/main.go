package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"time"
)

type response struct {
	Status  string `json:"status"`
	Variant string `json:"variant"`
	Message string `json:"message,omitempty"`
	Upstream string `json:"upstream,omitempty"`
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func writeJSON(w http.ResponseWriter, code int, payload response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func main() {
	port := envOrDefault("PORT", "8080")
	variant := envOrDefault("VARIANT", "unknown")
	targetURL := envOrDefault("TARGET_URL", "http://127.0.0.1:"+port+"/hello")

	client := &http.Client{Timeout: 5 * time.Second}
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, response{Status: "ok", Variant: variant})
	})

	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, response{
			Status:  "ok",
			Variant: variant,
			Message: "hello from go alpine demo",
		})
	})

	mux.HandleFunc("/chain", func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, response{Status: "error", Variant: variant, Message: err.Error()})
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, response{Status: "error", Variant: variant, Message: err.Error()})
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		writeJSON(w, http.StatusOK, response{
			Status:   "ok",
			Variant:  variant,
			Message:  "chained call succeeded",
			Upstream: string(body),
		})
	})

	addr := ":" + port
	log.Printf("starting %s on %s", variant, addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}
