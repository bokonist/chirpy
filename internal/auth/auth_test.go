package auth

import (
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/google/uuid"
)

func TestBearerToken(t *testing.T) {
	tests := map[string]struct {
		input     http.Header
		wantErr   bool
		wantToken string
	}{
		"correct header": {
			input:     http.Header{"Authorization": []string{"Bearer mytoken"}},
			wantErr:   false,
			wantToken: "mytoken",
		},

		"incorrect fieldname": {
			input:     http.Header{"Authorization": []string{"incorrentFieldBearer mytoken"}},
			wantErr:   true,
			wantToken: "",
		},

		"missing tokenvalue": {
			input:     http.Header{"Authorization": []string{"Bearer"}},
			wantErr:   true,
			wantToken: "",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			token, err := GetBearerToken(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("header has no proper Bearer")
				return
			}
			if token != tc.wantToken {
				t.Fatalf("FAIL: Expected: %v, Got: %v", tc.wantToken, token)
				return
			}
		})
	}
}
func TestMakeJWT(t *testing.T) {
	type params struct {
		userID      uuid.UUID
		tokenSecret string
		expiresIn   time.Duration
	}
	tests := map[string]struct {
		input       params
		wantErr     bool
		wantSubject string
		wantIssuer  string
	}{
		"creates valid JWT": {
			input: params{
				userID:      uuid.New(),
				tokenSecret: "testtokensecret",
				expiresIn:   time.Minute * 5,
			},
			wantErr:     false,
			wantSubject: "",
			wantIssuer:  "chirpy-access",
		},

		"reates valid JWT": {
			input: params{
				userID:      uuid.New(),
				tokenSecret: "testtokensecret",
				expiresIn:   time.Minute * 5,
			},
			wantErr:     false,
			wantSubject: "",
			wantIssuer:  "chirpy-access",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			tokenString, err := MakeJWT(tc.input.userID, tc.input.tokenSecret, tc.input.expiresIn)
			if (err != nil) != tc.wantErr {
				t.Fatalf("MakeJWT() error = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			claims := &jwt.RegisteredClaims{}
			token, err := jwt.ParseWithClaims(
				tokenString,
				claims,
				func(t *jwt.Token) (any, error) { return []byte(tc.input.tokenSecret), nil })

			if err != nil {
				t.Fatalf("could not parse token: %v", err)
			}

			if !token.Valid {
				t.Fatal("expected valid token, got invalid")
			}

			if claims.Subject != tc.input.userID.String() {
				t.Errorf("Subject = %v, want %v", claims.Subject, tc.input.userID)
			}

			if claims.Issuer != tc.wantIssuer {
				t.Errorf("Issuer = %v, want %v", claims.Issuer, tc.wantIssuer)
			}
		})
	}
}

func TestValidateJWT(t *testing.T) {
	type params struct {
		tokenSecret      string
		validationSecret string
		userID           uuid.UUID
		expiresIn        time.Duration
	}
	tests := map[string]struct {
		input   params
		wantErr bool
	}{
		"valid token": {
			input: params{
				tokenSecret:      "mytestsecret",
				validationSecret: "mytestsecret",
				userID:           uuid.New(),
				expiresIn:        time.Second * 30,
			},
			wantErr: false,
		},

		"expired token": {
			input: params{
				tokenSecret:      "mytestsecret",
				validationSecret: "mytestsecret",
				userID:           uuid.New(),
				expiresIn:        -time.Second * 30,
			},
			wantErr: true,
		},
		"wrong secret": {
			input: params{
				tokenSecret:      "mytestsecret",
				validationSecret: "wrongsecret",
				userID:           uuid.New(),
				expiresIn:        time.Second * 30,
			},
			wantErr: true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			token, err := MakeJWT(tc.input.userID, tc.input.tokenSecret, tc.input.expiresIn)
			if err != nil {
				t.Fatalf("MakeJWT() error = %v", err)
			}

			resultUID, err := ValidateJWT(token, tc.input.validationSecret)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateJWT() error = %v, wantErr %v", err, tc.wantErr)
			}

			if err == nil && resultUID != tc.input.userID {
				t.Fatalf("UUIDs don't match: got %v, want %v", resultUID, tc.input.userID)
			}
		})
	}
}

func TestCheckPasswordHash(t *testing.T) {
	// First, we need to create some hashed passwords for testing
	password1 := "correctPassword123!"
	password2 := "anotherPassword456!"
	hash1, _ := HashPassword(password1)
	hash2, _ := HashPassword(password2)

	tests := []struct {
		name          string
		password      string
		hash          string
		wantErr       bool
		matchPassword bool
	}{
		{
			name:          "Correct password",
			password:      password1,
			hash:          hash1,
			wantErr:       false,
			matchPassword: true,
		},
		{
			name:          "Incorrect password",
			password:      "wrongPassword",
			hash:          hash1,
			wantErr:       false,
			matchPassword: false,
		},
		{
			name:          "Password doesn't match different hash",
			password:      password1,
			hash:          hash2,
			wantErr:       false,
			matchPassword: false,
		},
		{
			name:          "Empty password",
			password:      "",
			hash:          hash1,
			wantErr:       false,
			matchPassword: false,
		},
		{
			name:          "Invalid hash",
			password:      password1,
			hash:          "invalidhash",
			wantErr:       true,
			matchPassword: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			match, err := CheckPasswordHash(tt.password, tt.hash)
			if (err != nil) != tt.wantErr {
				t.Errorf("CheckPasswordHash() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && match != tt.matchPassword {
				t.Errorf("CheckPasswordHash() expects %v, got %v", tt.matchPassword, match)
			}
		})
	}
}
