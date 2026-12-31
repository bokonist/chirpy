package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bokonist/chirpy/internal/auth"
	"github.com/bokonist/chirpy/internal/database"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

type ChirpResp struct {
	ID        uuid.UUID `json:"id"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	UserID    uuid.UUID `json:"user_id"`
}
type ChirpReq struct {
	Body   string    `json:"body"`
	UserID uuid.UUID `json:"user_id"`
}

func (cfg *apiConfig) handleDeleteChirps(w http.ResponseWriter, req *http.Request) {
	bearerToken, err := auth.GetBearerToken(req.Header)
	if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusUnauthorized)
		log.Printf("operation failed: %v\n", err)
		return
	}
	userID, err := auth.ValidateJWT(bearerToken, cfg.secret)
	if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusUnauthorized)
		log.Printf("operation failed: %v\n", err)
		return
	}

	chirpID := req.PathValue("chirpID")
	chirpUUID, err := uuid.Parse(chirpID)
	if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusBadRequest)
		log.Printf("operation failed: %v\n", err)
		return
	}
	chirpInfo, err := cfg.db.GetChirp(req.Context(), chirpUUID)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, `{"error": "chirp not found"}`, http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}

	if chirpInfo.UserID != userID {

		http.Error(w, `{"error": "chirp does not belong to user"}`, http.StatusForbidden)
		return
	}

	deleteChirpParams := database.DeleteChirpParams{
		ID:     chirpUUID,
		UserID: userID,
	}
	err = cfg.db.DeleteChirp(req.Context(), deleteChirpParams)

	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "Chirp not found/already deleted", http.StatusNotFound)
		return
	} else if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		log.Printf("operation failed: %v\n", err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
func (cfg *apiConfig) handleGetChirps(w http.ResponseWriter, req *http.Request) {
	chirpIDstring := req.PathValue("chirpID")
	author_id := req.URL.Query().Get("author_id")
	sortPref := req.URL.Query().Get("sort")
	responseBytes := []byte{}
	if author_id != "" {

		userID, err := uuid.Parse(author_id)
		if err != nil {
			http.Error(w, "Invalid user ID", http.StatusBadRequest)
			return
		}

		chirpsDBResp, err := cfg.db.GetChirpsById(req.Context(), userID)
		if err != nil {
			http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
			log.Printf("operation failed: %v\n", err)
			return
		}

		response := make([]ChirpResp, len(chirpsDBResp))
		for i, chirp := range chirpsDBResp {
			response[i] = ChirpResp{
				ID:        chirp.ID,
				Body:      chirp.Body,
				CreatedAt: chirp.CreatedAt,
				UpdatedAt: chirp.UpdatedAt,
				UserID:    chirp.UserID,
			}
		}
		sort.Slice(response, func(i, j int) bool {
			if sortPref == "asc" {
				return response[i].CreatedAt.Before(response[j].CreatedAt)
			}
			return response[i].CreatedAt.After(response[j].CreatedAt)
		})

		responseBytes, _ = json.Marshal(response)
	} else if chirpIDstring != "" {
		chirpID, err := uuid.Parse(req.PathValue("chirpID"))
		if err != nil {
			http.Error(w, "Invalid chirp ID", http.StatusBadRequest)
			return
		}
		chirpsDBResp, err := cfg.db.GetChirp(req.Context(), chirpID)

		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.Error(w, "Chirp not found", http.StatusNotFound)
				return
			}
			http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
			log.Printf("operation failed: %v\n", err)
			return
		}

		response := ChirpResp{
			ID:        chirpsDBResp.ID,
			Body:      chirpsDBResp.Body,
			CreatedAt: chirpsDBResp.CreatedAt,
			UpdatedAt: chirpsDBResp.UpdatedAt,
			UserID:    chirpsDBResp.UserID,
		}

		responseBytes, _ = json.Marshal(response)
	} else {
		chirpsDBResp, err := cfg.db.GetChirps(req.Context())
		if err != nil {
			http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
			log.Printf("operation failed: %v\n", err)
			return
		}

		response := make([]ChirpResp, len(chirpsDBResp))
		for i, chirp := range chirpsDBResp {
			response[i] = ChirpResp{
				ID:        chirp.ID,
				Body:      chirp.Body,
				CreatedAt: chirp.CreatedAt,
				UpdatedAt: chirp.UpdatedAt,
				UserID:    chirp.UserID,
			}
		}
		sort.Slice(response, func(i, j int) bool {
			if sortPref == "asc" {
				return response[i].CreatedAt.Before(response[j].CreatedAt)
			}
			return response[i].CreatedAt.After(response[j].CreatedAt)
		})
		responseBytes, _ = json.Marshal(response)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(responseBytes)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
	}
}
func (cfg *apiConfig) handleCreateChirp(w http.ResponseWriter, req *http.Request) {

	token, err := auth.GetBearerToken(req.Header)
	if err != nil {
		http.Error(w, `{"error": "Unauthorized"}`, http.StatusUnauthorized)
		log.Printf("operation failed: %v\n", err)

		return
	}
	UserID, err := auth.ValidateJWT(token, cfg.secret)
	if err != nil {

		http.Error(w, `{"error": "Something went wrong"}`, http.StatusUnauthorized)
		return
	}

	decoder := json.NewDecoder(req.Body)
	var data ChirpReq
	err = decoder.Decode(&data)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusBadRequest)
		return
	} else {
		if len(data.Body) > 140 {
			log.Printf("operation failed: chirp too long %v\n", err)
			http.Error(w, `{"error": "Something went wrong"}`, http.StatusBadRequest)
			return
		}
	}

	profaneList := map[string]struct{}{
		"kerfuffle": {},
		"sharbert":  {},
		"fornax":    {},
	}
	words := strings.Fields(data.Body)
	clean := data.Body
	for _, word := range words {
		if _, ok := profaneList[strings.ToLower(word)]; ok {
			clean = strings.ReplaceAll(clean, word, "****")
		}
	}
	// fmt.Printf("\nvar: %+v\n", clean)
	// cleanResponse := fmt.Sprintf(`{"cleaned_body": "%v"}`, clean)
	w.Header().Set("Content-Type", "application/json")
	chirpInfo := database.CreateChirpParams{
		Body:   clean,
		UserID: UserID,
	}
	chirpResponse, err := cfg.db.CreateChirp(req.Context(), chirpInfo)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}
	chirpResponseJSON := ChirpResp{
		ID:        chirpResponse.ID,
		Body:      chirpResponse.Body,
		CreatedAt: chirpResponse.CreatedAt,
		UpdatedAt: chirpResponse.UpdatedAt,
		UserID:    UserID,
	}
	chirpResponseBytes, err := json.Marshal(chirpResponseJSON)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
	_, err = w.Write(chirpResponseBytes)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
	}

}
