package main

import (
	"database/sql"

	"fmt"
	"log"
	"net/http"
	"os"
	"sync/atomic"

	"github.com/bokonist/chirpy/internal/database"
	"github.com/joho/godotenv"
	_ "github.com/lib/pq"
)

type apiConfig struct {
	fileserverHits atomic.Int32
	db             *database.Queries
	secret         string
}

func (cfg *apiConfig) middlewareMetricsInc(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		cfg.fileserverHits.Add(1)
		next.ServeHTTP(w, req)
	})
}

func middlewareMaxBytes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next.ServeHTTP(w, r)
	})
}

func (cfg *apiConfig) handleHits(w http.ResponseWriter, req *http.Request) {

	w.Header().Add("Content-Type", "text/html; charset=utf-8")

	hits := cfg.fileserverHits.Load()
	response := fmt.Sprintf(
		`<html> <body> <h1>Welcome, Chirpy Admin</h1> <p>Chirpy has been visited %d times!</p> </body></html>`, hits)

	w.WriteHeader(http.StatusOK)
	_, err := w.Write([]byte(response))
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		return
	}
}

func handleHealth(w http.ResponseWriter, req *http.Request) {
	w.Header().Add("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	_, err := w.Write([]byte("OK"))
	if err != nil {

		log.Printf("operation failed: %v\n", err)
		return
	}

}

func main() {
	err := godotenv.Load(".env")
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		return
	}
	dbUrl := os.Getenv("DB_URL")
	secret := os.Getenv("JWTSECRET")
	db, err := sql.Open("postgres", dbUrl)

	mux := http.NewServeMux()
	const port = ":8080"
	cfg := apiConfig{
		db:     database.New(db),
		secret: secret,
	}
	server := &http.Server{
		Handler: middlewareMaxBytes(mux),
		Addr:    port,
	}

	mux.Handle("/app/", http.StripPrefix("/app/", cfg.middlewareMetricsInc(http.FileServer(http.Dir(".")))))

	mux.Handle("GET /admin/metrics", http.HandlerFunc(cfg.handleHits))
	mux.Handle("POST /admin/reset", http.HandlerFunc(cfg.handleReset))

	mux.Handle("GET /api/chirps", http.HandlerFunc(cfg.handleGetChirps))
	mux.Handle("GET /api/chirps/{chirpID}", http.HandlerFunc(cfg.handleGetChirps))
	mux.Handle("DELETE /api/chirps/{chirpID}", http.HandlerFunc(cfg.handleDeleteChirps))
	mux.Handle("POST /api/chirps", http.HandlerFunc(cfg.handleCreateChirp))

	mux.Handle("POST /api/login", http.HandlerFunc(cfg.handleLogin))
	mux.Handle("POST /api/users", http.HandlerFunc(cfg.handleCreateUser))
	mux.Handle("PUT /api/users", http.HandlerFunc(cfg.handleUpdateUser))
	mux.Handle("POST /api/refresh", http.HandlerFunc(cfg.handleRefreshToken))
	mux.Handle("POST /api/revoke", http.HandlerFunc(cfg.handleRevokeToken))

	mux.Handle("POST /api/polka/webhooks", http.HandlerFunc(cfg.handlePolkaPayment))

	mux.HandleFunc("GET /api/healthz", handleHealth)

	err = server.ListenAndServe()
	if err != nil && err != http.ErrServerClosed {
		log.Printf("operation failed: %v\n", err)
		log.Fatal(err)
	}

}
