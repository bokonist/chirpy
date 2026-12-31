package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/bokonist/chirpy/internal/auth"
	"github.com/bokonist/chirpy/internal/database"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

type UserReq struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Token    string `json:"token"`
}
type UserResponse struct {
	ID           uuid.UUID `json:"id"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	Email        string    `json:"email"`
	Token        string    `json:"token"`
	RefreshToken string    `json:"refresh_token"`
}
type RefreshTokenResp struct {
	Token string `json:"token"`
}

func (cfg *apiConfig) handleRevokeToken(w http.ResponseWriter, req *http.Request) {

	bearerToken, err := auth.GetBearerToken(req.Header)
	if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusUnauthorized)
		log.Printf("operation failed: %v\n", err)
		return
	}
	err = cfg.db.RevokeRefreshToken(req.Context(), bearerToken)
	if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		log.Printf("operation failed: %v\n", err)
		return
	} else {
		w.WriteHeader(http.StatusNoContent)
	}

}
func (cfg *apiConfig) handleRefreshToken(w http.ResponseWriter, req *http.Request) {
	bearerToken, err := auth.GetBearerToken(req.Header)
	if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusUnauthorized)
		log.Printf("operation failed: %v\n", err)
		return
	}

	userInfo, err := cfg.db.GetUserFromRefreshToken(req.Context(), bearerToken)
	if errors.Is(err, sql.ErrNoRows) {
		// No rows found
		http.Error(w, "Not found", http.StatusUnauthorized)
		return
	}
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if userInfo.ExpiresAt.Before(time.Now()) || userInfo.RevokedAt.Valid {
		http.Error(w, "Revoked/Expired token", http.StatusUnauthorized)
		return
	}

	tokenString, err := auth.MakeJWT(userInfo.UserID, cfg.secret, time.Hour)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}
	refreshTokenResp := RefreshTokenResp{
		Token: tokenString,
	}

	response, err := json.Marshal(refreshTokenResp)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(response)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}
}
func (cfg *apiConfig) handleReset(w http.ResponseWriter, req *http.Request) {

	w.Header().Add("Content-Type", "application/json; charset=utf-8")

	if os.Getenv("PLATFORM") != "dev" {
		w.WriteHeader(http.StatusForbidden)
		_, err := w.Write([]byte{})
		if err != nil {

			log.Printf("operation failed: %v\n", err)
			return
		}
		return
	}

	cfg.fileserverHits.Store(0)
	_, err := w.Write([]byte{})
	if err != nil {

		log.Printf("operation failed: %v\n", err)
		return
	}
	err = cfg.db.ResetUsers(req.Context())
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	_, err = w.Write([]byte{})
	if err != nil {

		log.Printf("operation failed: %v\n", err)
		return
	}

}

func (cfg *apiConfig) handleLogin(w http.ResponseWriter, req *http.Request) {

	decoder := json.NewDecoder(req.Body)
	var data UserReq
	err := decoder.Decode(&data)

	if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusBadRequest)
		log.Printf("operation failed: %v\n", err)
		return
	}

	userInfo, err := cfg.db.GetUserByEmail(req.Context(), data.Email)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "Incorrect email or password", http.StatusUnauthorized)
			return
		}
		log.Printf("operation failed: %v\n", err)
		return
	}
	if ok, _ := auth.CheckPasswordHash(data.Password, userInfo.HashedPassword); !ok {
		http.Error(w, "Incorrect email or password", http.StatusUnauthorized)
		return
	}

	tokenString, err := auth.MakeJWT(userInfo.ID, cfg.secret, time.Hour)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}
	refreshToken := auth.MakeRefreshToken()
	refreshTokenParams := database.CreateRefreshTokenParams{
		Token:     refreshToken,
		UserID:    userInfo.ID,
		ExpiresAt: time.Now().Add(time.Hour * 24 * 60),
		RevokedAt: sql.NullTime{},
	}
	refreshTokenInfo, err := cfg.db.CreateRefreshToken(req.Context(), refreshTokenParams)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}
	userResponse := UserResponse{
		ID:           userInfo.ID,
		CreatedAt:    userInfo.CreatedAt,
		UpdatedAt:    userInfo.UpdatedAt,
		Email:        userInfo.Email,
		Token:        tokenString,
		RefreshToken: refreshTokenInfo.Token,
	}

	response, err := json.Marshal(userResponse)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(response)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}
}

/*
		Add a PUT /api/users endpoint so that users can update their own (but not others') email and password. It requires:

	    An access token in the header

	    A new password and email in the request body

Hash the password, then update the hashed password and the email for the authenticated user in the database. Respond with a 200 if everything is successful and the newly updated User resource (omitting the password, of course).

If the access token is malformed or missing, respond with a 401 status code.
*/

func (cfg *apiConfig) handleUpdateUser(w http.ResponseWriter, req *http.Request) {
	bearerToken, err := auth.GetBearerToken(req.Header)
	if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusUnauthorized)
		log.Printf("operation failed: %v\n", err)
		return
	}

	decoder := json.NewDecoder(req.Body)
	var data UserReq
	err = decoder.Decode(&data)
	if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusBadRequest)
		log.Printf("operation failed: %v\n", err)
		return
	}

	hashedPassword, err := auth.HashPassword(data.Password)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Could not create user"}`, http.StatusInternalServerError)
		return
	}
}
func (cfg *apiConfig) handleCreateUser(w http.ResponseWriter, req *http.Request) {

	decoder := json.NewDecoder(req.Body)
	var data UserReq
	err := decoder.Decode(&data)
	if err != nil {
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusBadRequest)
		log.Printf("operation failed: %v\n", err)
		return
	}

	hashedPassword, err := auth.HashPassword(data.Password)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Could not create user"}`, http.StatusInternalServerError)
		return
	}
	userParams := database.CreateUserParams{
		Email:          data.Email,
		HashedPassword: hashedPassword,
	}
	userInfo, err := cfg.db.CreateUser(req.Context(), userParams)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Could not create user"}`, http.StatusInternalServerError)
		return
	}
	userResponse := UserResponse{
		ID:        userInfo.ID,
		CreatedAt: userInfo.CreatedAt,
		UpdatedAt: userInfo.UpdatedAt,
		Email:     userInfo.Email,
	}

	response, err := json.Marshal(userResponse)
	fmt.Printf("var: %+v\n", userParams)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, err = w.Write(response)
	if err != nil {
		log.Printf("operation failed: %v\n", err)
		http.Error(w, `{"error": "Something went wrong"}`, http.StatusInternalServerError)
		return
	}
}
