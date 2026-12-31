package auth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/golang-jwt/jwt/v4"
	"github.com/google/uuid"
)

func HashPassword(password string) (string, error) {
	// Hash the password using the argon2id.CreateHash function.
	return argon2id.CreateHash(password, argon2id.DefaultParams)
}

func CheckPasswordHash(password, hash string) (bool, error) {
	// Use the argon2id.ComparePasswordAndHash function to compare the password that the user entered in the HTTP request
	// with the password that is stored in the database.
	if match, err := argon2id.ComparePasswordAndHash(password, hash); match {
		return true, nil
	} else {
		return false, err
	}
}

func MakeRefreshToken() string {
	randomBytes := make([]byte, 32)
	rand.Read(randomBytes)
	return hex.EncodeToString(randomBytes)
}
func GetBearerToken(headers http.Header) (string, error) {
	parts := strings.Fields(headers.Get("Authorization"))
	if len(parts) != 2 || parts[0] != "Bearer" || len(parts[1]) <= 0 {
		return "", errors.New("invalid authorization header/no bearer token")
	}
	return parts[1], nil
}
func GetAPIKey(headers http.Header) (string, error) {
	parts := strings.Fields(headers.Get("Authorization"))
	if len(parts) != 2 || parts[0] != "ApiKey" || len(parts[1]) <= 0 {
		return "", errors.New("invalid authorization header/no api key")
	}
	return parts[1], nil
}
func MakeJWT(userID uuid.UUID, tokenSecret string, expiresIn time.Duration) (string, error) {
	claims := jwt.RegisteredClaims{
		Issuer:    "chirpy-access",
		IssuedAt:  jwt.NewNumericDate(time.Now()),
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(expiresIn)),
		Subject:   userID.String(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	fmt.Printf("var: %+v\n", token)
	return token.SignedString([]byte(tokenSecret))
}
func ValidateJWT(tokenString, tokenSecret string) (uuid.UUID, error) {
	/*
			   	Use the jwt.ParseWithClaims function to validate the signature of the JWT and extract the claims into a *jwt.Token struct.
		The keyFunc callback must return the same key type ([]byte) used when the token was signed. An error will be returned if the token is invalid or has expired.

			   If all is well with the token, use the token.Claims interface to get access to the user's id from the claims (which should be stored in the Subject field).
		Return the id as a uuid.UUID.
	*/
	extractedClaims := &jwt.RegisteredClaims{}
	keyfunc := func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodHS256 {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(tokenSecret), nil
	}
	token, err := jwt.ParseWithClaims(tokenString, extractedClaims, keyfunc)
	if err != nil {
		return uuid.Nil, err
	}
	if !token.Valid {
		return uuid.Nil, errors.New("invalid token")
	}
	userID := extractedClaims.Subject
	// issuer := extractedClaims.Issuer
	// expiresAt := extractedClaims.ExpiresAt

	uuidUser, err := uuid.Parse(userID)
	if err != nil {
		return uuid.Nil, err
	}
	return uuidUser, nil
}
