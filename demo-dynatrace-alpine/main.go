package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const (
	defaultPort              = "8080"
	clientTimeout            = 5 * time.Second
	readHeaderTimeout        = 5 * time.Second
	readTimeout              = 10 * time.Second
	writeTimeout             = 10 * time.Second
	idleTimeout              = 60 * time.Second
	shutdownTimeout          = 5 * time.Second
	maxUpstreamResponseBytes = 1 << 20 // 1 MiB
)

type response struct {
	Status   string `json:"status"`
	Variant  string `json:"variant"`
	Message  string `json:"message,omitempty"`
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
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		log.Printf("failed to encode JSON response: %v", err)
	}
}

func main() {
	port := envOrDefault("PORT", defaultPort)
	variant := envOrDefault("VARIANT", "unknown")
	targetURL := envOrDefault("TARGET_URL", "http://127.0.0.1:"+port+"/hello")

	client := &http.Client{Timeout: clientTimeout}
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

		body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamResponseBytes))
		if err != nil {
			writeJSON(w, http.StatusBadGateway, response{Status: "error", Variant: variant, Message: err.Error()})
			return
		}
		if resp.StatusCode >= http.StatusBadRequest {
			writeJSON(w, http.StatusBadGateway, response{
				Status:   "error",
				Variant:  variant,
				Message:  "upstream returned error status",
				Upstream: string(body),
			})
			return
		}

		writeJSON(w, http.StatusOK, response{
			Status:   "ok",
			Variant:  variant,
			Message:  "chained call succeeded",
			Upstream: string(body),
		})
	})

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           mux,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("starting %s on %s", variant, srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("shutting down %s", variant)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("graceful shutdown error: %v", err)
	}
}
